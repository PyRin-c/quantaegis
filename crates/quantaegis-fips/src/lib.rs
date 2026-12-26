//! **`QuantAegis` FIPS 140-3 Level 1 Cryptographic Module Core** (`quantaegis-fips`).
//!
//! Pure-Rust, `#![no_std]` (`alloc`), `#![forbid(unsafe_code)]`, zero-external-dependency
//! core implementing the FIPS 140-3 Level 1 module state machine, opaque SSP handle table,
//! IG D.U Case 4 non-root `HMAC_DRBG(SHA-256)` bridge, `hazmat`-free CAST engine, PCTs, and
//! approved cryptographic services.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(any(feature = "std", test))]
extern crate std;

mod cast;
mod cast_vectors;
mod drbg_bridge;
mod handles;
mod services_hash;
mod services_kem;
mod services_sig;
mod traits;

use quantaegis_core::ct::ct_eq_slice;
use quantaegis_core::{Error, Result, Zeroize};
use quantaegis_drbg::{HmacDrbgSha256, HmacSha256, Sha256};
use quantaegis_sha3::{Sha3_256, Sha3_512, Shake128, Shake256};

use crate::cast::CastTracker;
pub use crate::cast::PqcCastSlot;
use crate::drbg_bridge::OperationalDrbg;
use crate::handles::HandleTable;
pub use crate::handles::{KeyAlgorithm, KeyHandle, KeyUsage};
pub use crate::services_kem::{KemKeyUsage, MlKemParam};
pub use crate::services_sig::{MlDsaParam, SlhDsaParam};
pub use crate::traits::{
    DEFAULT_MAX_HANDLES, DEFAULT_PERIODIC_SELF_TEST_INTERVAL, FipsConfig, IntegrityVerifier,
    MAX_ALLOWED_HANDLES, ParentRbgSource, REQUIRED_PARENT_SECURITY_STRENGTH_BITS,
};

/// Canonical FIPS 140-3 module name reported by [`FipsModule::show_version`].
pub const MODULE_NAME: &str = "QuantAegis FIPS 140-3 Cryptographic Module";

/// Crate semantic version reported by [`FipsModule::show_version`].
pub const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Target FIPS 140-3 security level (`1`).
pub const TARGET_SECURITY_LEVEL: u8 = 1;

/// RBG construction profile descriptor (`CMVP IG D.U Case 4`).
pub const RBG_PROFILE: &str = "SP 800-90C RBGC (CMVP IG D.U Case 4, non-root HMAC_DRBG(SHA-256))";

/// Fixed 256-bit `HMAC-SHA-256` software integrity key (`FIPS 140-3 AS05.05` / `CMVP IG 10.2.A`).
///
/// Shared canonically between `xtask fips-seal` and `quantaegis-fips-cdylib` so the sealed binary
/// and runtime ELF verifier always compute the exact same MAC. Per FIPS 140-3 software integrity
/// guidance, this embedded integrity MAC key is a public non-secret check key (not a CSP/SSP).
pub const MODULE_INTEGRITY_HMAC_KEY: [u8; 32] = *b"QuantAegis-FIPS140-3-IntegrityK1";

/// Finite state of [`FipsModule`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FipsModuleState {
    /// Newly constructed; no pre-operational self-tests have executed yet.
    Uninitialized,
    /// Executing pre-operational self-tests (`HMAC` CAST -> integrity -> base CASTs -> DRBG init).
    PreOpSelfTest,
    /// Operational in FIPS 140-3 Approved-Only mode.
    OperationalApproved,
    /// Explicitly zeroized via [`FipsModule::zeroize_all`]; requires explicit [`FipsModule::init`]
    /// to re-enter operational mode.
    Zeroized,
    /// Permanently locked after a self-test, integrity, PCT, or parent-RBG/DRBG failure.
    ///
    /// Within a [`FipsModule`] instance this lockout is irreversible (`init()`, `zeroize_all()`,
    /// `perform_self_test()`, and all cryptographic services return [`Error::ModuleInErrorState`]).
    /// The deployable FIPS 140-3 module boundary (e.g., `libquantaegis_fips.so`) MUST own a single
    /// singleton [`FipsModule`] instance per loaded module / process so no replacement instance can
    /// be created without process restart or module reload.
    ErrorState,
}

/// Approved security service indicator (`CMVP IG 2.4.C`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ServiceIndicator {
    /// Service executes in FIPS 140-3 Approved-Only mode.
    Approved {
        /// Governing NIST standard(s) for this service.
        standard: &'static str,
    },
}

/// Snapshot returned by the mandatory Show Status service (`FipsModule::show_status`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ModuleStatus {
    /// Current module FSM state.
    pub state: FipsModuleState,
    /// Whether the module is currently operational in Approved-Only mode.
    pub approved_mode: bool,
    /// Number of currently active module-owned SSP handles.
    pub active_handles: usize,
}

/// Metadata returned by the mandatory Show Version service (`FipsModule::show_version`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ModuleVersion {
    /// Canonical module name.
    pub name: &'static str,
    /// Module version string.
    pub version: &'static str,
    /// Target FIPS 140-3 security level (`1`).
    pub security_level: u8,
    /// RBG construction profile.
    pub rbg_profile: &'static str,
}

/// Internal test-only fault-injection target (compiled out in all non-test builds).
#[cfg(test)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum FaultTarget {
    None,
    HmacCast,
    IntegrityCheck,
    Sha256Cast,
    Fips202Cast,
    DrbgCast,
    PqcCast(PqcCastSlot),
    /// Corrupts 1 bit of the expected golden digest inside the real CAST comparison path.
    CorruptGoldenDigest(PqcCastSlot),
    MlKemPct,
    MlKemPctUnwind,
    MlDsaPct,
    SlhDsaPct,
    KemCommitGate,
    PeriodicSelfTest,
}

/// `#![no_std]` fail-closed scope guard that latches [`FipsModuleState::ErrorState`] and wipes all
/// SSPs (and releases any persistent parent RBGC session) on any early return OR panic unwind
/// unless explicitly disarmed after success.
pub(crate) struct FailClosedGuard<'a, P: ParentRbgSource> {
    pub(crate) state: &'a mut FipsModuleState,
    pub(crate) handles: &'a mut HandleTable,
    pub(crate) drbg: &'a mut OperationalDrbg,
    pub(crate) parent_rbg: &'a mut P,
    pub(crate) cast_tracker: &'a mut CastTracker,
    pub(crate) ops_since_periodic: &'a mut u64,
    armed: bool,
}

impl<'a, P: ParentRbgSource> FailClosedGuard<'a, P> {
    #[inline]
    pub(crate) fn arm(
        state: &'a mut FipsModuleState,
        handles: &'a mut HandleTable,
        drbg: &'a mut OperationalDrbg,
        parent_rbg: &'a mut P,
        cast_tracker: &'a mut CastTracker,
        ops_since_periodic: &'a mut u64,
    ) -> Self {
        Self {
            state,
            handles,
            drbg,
            parent_rbg,
            cast_tracker,
            ops_since_periodic,
            armed: true,
        }
    }

    #[inline]
    pub(crate) fn disarm(mut self) {
        self.armed = false;
    }
}

impl<P: ParentRbgSource> Drop for FailClosedGuard<'_, P> {
    fn drop(&mut self) {
        if self.armed {
            *self.state = FipsModuleState::ErrorState;
            *self.ops_since_periodic = 0;
            self.cast_tracker.reset();
            self.handles.zeroize_all();
            self.drbg.zeroize();
            self.parent_rbg.reset_parent();
        }
    }
}

/// FIPS 140-3 cryptographic module owning FSM state, operational DRBG, handle table, and all SSPs.
///
/// # Boundary Lifetime Invariant
/// Each [`FipsModule`] instance enforces irreversible per-instance [`FipsModuleState::ErrorState`]
/// lockout. A deployable FIPS 140-3 module boundary (such as Phase 3's `libquantaegis_fips.so`)
/// MUST own a single singleton [`FipsModule`] for the lifetime of the loaded module / process and
/// MUST NOT expose raw instance reconstruction after entering `ErrorState`.
pub struct FipsModule<I: IntegrityVerifier, P: ParentRbgSource> {
    state: FipsModuleState,
    config: FipsConfig,
    drbg: OperationalDrbg,
    handles: HandleTable,
    cast_tracker: CastTracker,
    integrity: I,
    parent_rbg: P,
    ops_since_periodic: u64,
    #[cfg(test)]
    fault: FaultTarget,
}

impl<I: IntegrityVerifier, P: ParentRbgSource> FipsModule<I, P> {
    /// Fallibly constructs a new module in [`FipsModuleState::Uninitialized`].
    ///
    /// Call [`Self::init`] before invoking any cryptographic service.
    pub fn new(integrity: I, parent_rbg: P, config: FipsConfig) -> Result<Self> {
        config.validate()?;
        let drbg = OperationalDrbg::try_uninitialized()?;
        let handles = HandleTable::try_with_capacity(config.max_handles)?;
        Ok(Self {
            state: FipsModuleState::Uninitialized,
            config,
            drbg,
            handles,
            cast_tracker: CastTracker::new(),
            integrity,
            parent_rbg,
            ops_since_periodic: 0,
            #[cfg(test)]
            fault: FaultTarget::None,
        })
    }

    /// Runs the pre-operational self-test sequence and initializes the operational Case 4 DRBG.
    ///
    /// Enforced order (`AS05.05` / `IG 10.2.A` / `IG D.U Case 4`):
    /// 1. `HmacSha256::self_test()` (256-bit key + 131-byte key CAST, strictly before integrity)
    /// 2. `IntegrityVerifier::verify_integrity()`
    /// 3. Base algorithm CASTs (`SHA-256`, `SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256`)
    /// 4. Disposable `HmacDrbgSha256::self_test()`
    /// 5. Operational non-root DRBG initialization via 48-byte SSP input (256-bit strength) from
    ///    `ParentRbgSource`
    ///
    /// Conditional PQC CASTs execute on-demand prior to first operational use of each parameter
    /// set (or exhaustively via [`Self::perform_full_self_test`]).
    ///
    /// Returns [`Error::ModuleInErrorState`] if permanently locked in [`FipsModuleState::ErrorState`].
    /// Any error or panic unwind during pre-operational self-testing immediately wipes all SSPs and
    /// permanently latches [`FipsModuleState::ErrorState`]. Calling `init()` from
    /// [`FipsModuleState::Zeroized`] re-runs the full pre-operational sequence from scratch. Calling
    /// `init()` when already [`FipsModuleState::OperationalApproved`] is a no-op returning `Ok(())`.
    pub fn init(&mut self) -> Result<()> {
        match self.state {
            FipsModuleState::ErrorState => return Err(Error::ModuleInErrorState),
            FipsModuleState::OperationalApproved => return Ok(()),
            FipsModuleState::Uninitialized
            | FipsModuleState::Zeroized
            | FipsModuleState::PreOpSelfTest => {}
        }

        self.state = FipsModuleState::PreOpSelfTest;
        #[cfg(test)]
        let fault = self.fault;
        let guard = FailClosedGuard::arm(
            &mut self.state,
            &mut self.handles,
            &mut self.drbg,
            &mut self.parent_rbg,
            &mut self.cast_tracker,
            &mut self.ops_since_periodic,
        );

        run_base_self_tests_with(
            &mut self.integrity,
            #[cfg(test)]
            fault,
        )?;
        guard.drbg.init_from_parent(guard.parent_rbg)?;
        guard.cast_tracker.reset();
        *guard.ops_since_periodic = 0;
        *guard.state = FipsModuleState::OperationalApproved;
        guard.disarm();
        Ok(())
    }

    /// Mandatory Show Status management service.
    #[inline]
    pub const fn show_status(&self) -> ModuleStatus {
        ModuleStatus {
            state: self.state,
            approved_mode: matches!(self.state, FipsModuleState::OperationalApproved),
            active_handles: self.handles.active_count(),
        }
    }

    /// Mandatory Show Version management service.
    #[inline]
    pub const fn show_version(&self) -> ModuleVersion {
        ModuleVersion {
            name: MODULE_NAME,
            version: MODULE_VERSION,
            security_level: TARGET_SECURITY_LEVEL,
            rbg_profile: RBG_PROFILE,
        }
    }

    /// Mandatory Zeroize management service: immediately zeroizes all module-owned SSPs (every
    /// key handle and the operational DRBG), clears conditional CAST state, and transitions to
    /// [`FipsModuleState::Zeroized`].
    ///
    /// If the module is already in [`FipsModuleState::ErrorState`], it still ensures all SSPs are
    /// zeroized, remains permanently locked in `ErrorState`, and returns
    /// [`Error::ModuleInErrorState`].
    pub fn zeroize_all(&mut self) -> Result<()> {
        let was_error = self.state == FipsModuleState::ErrorState;
        if !was_error {
            self.state = FipsModuleState::Zeroized;
        }
        self.ops_since_periodic = 0;
        self.cast_tracker.reset();
        self.handles.zeroize_all();
        self.drbg.zeroize();
        self.parent_rbg.reset_parent();
        if was_error {
            return Err(Error::ModuleInErrorState);
        }
        Ok(())
    }

    /// Destroys and zeroizes a single module-owned key handle without affecting the operational
    /// DRBG or other active handles.
    ///
    /// Passing an invalid, stale, foreign-instance, or mismatched handle returns
    /// [`Error::PolicyViolation`] while keeping the module in
    /// [`FipsModuleState::OperationalApproved`].
    pub fn destroy_handle(&mut self, handle: KeyHandle) -> Result<()> {
        self.require_operational()?;
        self.handles.destroy(handle)
    }

    /// Mandatory Perform Self-Test (on-demand) management service.
    ///
    /// Runs `HmacSha256::self_test()` -> `IntegrityVerifier::verify_integrity()` -> base CASTs ->
    /// disposable `HmacDrbgSha256::self_test()`, and immediately re-verifies every PQC parameter
    /// set whose conditional CAST has previously run in this operational lifecycle (any un-used
    /// PQC parameter set remains unmarked and will execute its CAST prior to first use).
    ///
    /// On success, preserves the operational DRBG state and all active handles; on any error or
    /// panic unwind, permanently enters [`FipsModuleState::ErrorState`] and zeroizes all SSPs.
    pub fn perform_self_test(&mut self) -> Result<()> {
        self.require_operational()?;
        let previously_passed = self.cast_tracker;
        #[cfg(test)]
        let fault = self.fault;
        let guard = FailClosedGuard::arm(
            &mut self.state,
            &mut self.handles,
            &mut self.drbg,
            &mut self.parent_rbg,
            &mut self.cast_tracker,
            &mut self.ops_since_periodic,
        );

        run_base_self_tests_with(
            &mut self.integrity,
            #[cfg(test)]
            fault,
        )?;
        guard.cast_tracker.reset();
        for slot in PqcCastSlot::ALL {
            if previously_passed.is_passed(slot) {
                run_pqc_cast_checked(
                    slot,
                    #[cfg(test)]
                    fault,
                )?;
                guard.cast_tracker.mark_passed(slot);
            }
        }
        *guard.ops_since_periodic = 0;
        guard.disarm();
        Ok(())
    }

    /// Exhaustive on-demand self-test running all base self-tests, integrity verification,
    /// disposable DRBG CAST, AND all 12 PQC parameter-set CASTs immediately.
    ///
    /// On success, preserves the operational DRBG state and all active handles; on any error or
    /// panic unwind, permanently enters [`FipsModuleState::ErrorState`] and zeroizes all SSPs.
    pub fn perform_full_self_test(&mut self) -> Result<()> {
        self.require_operational()?;
        #[cfg(test)]
        let fault = self.fault;
        let guard = FailClosedGuard::arm(
            &mut self.state,
            &mut self.handles,
            &mut self.drbg,
            &mut self.parent_rbg,
            &mut self.cast_tracker,
            &mut self.ops_since_periodic,
        );

        run_base_self_tests_with(
            &mut self.integrity,
            #[cfg(test)]
            fault,
        )?;
        guard.cast_tracker.reset();
        for slot in PqcCastSlot::ALL {
            run_pqc_cast_checked(
                slot,
                #[cfg(test)]
                fault,
            )?;
            guard.cast_tracker.mark_passed(slot);
        }
        *guard.ops_since_periodic = 0;
        guard.disarm();
        Ok(())
    }

    /// Ensures the conditional CAST for `slot` has passed in the current operational lifecycle.
    ///
    /// If not yet passed, executes the CAST under [`FailClosedGuard`]; on failure or unwind, wipes
    /// all SSPs and permanently latches [`FipsModuleState::ErrorState`].
    pub(crate) fn ensure_pqc_cast(&mut self, slot: PqcCastSlot) -> Result<()> {
        self.require_operational()?;
        if self.cast_tracker.is_passed(slot) {
            return Ok(());
        }
        #[cfg(test)]
        let fault = self.fault;
        let guard = FailClosedGuard::arm(
            &mut self.state,
            &mut self.handles,
            &mut self.drbg,
            &mut self.parent_rbg,
            &mut self.cast_tracker,
            &mut self.ops_since_periodic,
        );
        run_pqc_cast_checked(
            slot,
            #[cfg(test)]
            fault,
        )?;
        guard.cast_tracker.mark_passed(slot);
        guard.disarm();
        Ok(())
    }

    /// Gate invoked at the start of every approved cryptographic service before input validation.
    ///
    /// Verifies [`FipsModuleState::OperationalApproved`], runs the crate's mandatory
    /// operation-count periodic self-test whenever `ops_since_periodic` reaches
    /// `periodic_self_test_interval`, and increments the service-entry counter.
    pub(crate) fn enter_approved_service(&mut self) -> Result<()> {
        self.require_operational()?;
        if self.ops_since_periodic >= self.config.periodic_self_test_interval {
            self.run_periodic_self_test()?;
        }
        self.ops_since_periodic = self.ops_since_periodic.saturating_add(1);
        Ok(())
    }

    /// Mandatory periodic self-test triggered automatically by [`Self::enter_approved_service`]
    /// once [`FipsConfig::periodic_self_test_interval`] approved service entries have occurred.
    ///
    /// Preserves operational DRBG and active handles on pass; wipes everything and latches
    /// per-instance [`FipsModuleState::ErrorState`] on failure or unwind.
    fn run_periodic_self_test(&mut self) -> Result<()> {
        #[cfg(test)]
        if self.fault == FaultTarget::PeriodicSelfTest {
            self.enter_error_state();
            return Err(Error::SelfTestFailed);
        }
        self.perform_self_test()
    }

    /// Draws `dest.len()` random bytes from the operational Case 4 DRBG under [`FailClosedGuard`].
    ///
    /// Any DRBG error, parent RBGC error, short write, or panic unwind during mandatory reseed
    /// immediately zeroizes `dest` (including any partial prefix already written), wipes ALL
    /// active handles and the operational DRBG, and permanently latches
    /// [`FipsModuleState::ErrorState`].
    pub(crate) fn fill_drbg_fail_closed(&mut self, dest: &mut [u8]) -> Result<()> {
        struct ZeroizeSliceGuard<'a> {
            slice: &'a mut [u8],
            armed: bool,
        }
        impl Drop for ZeroizeSliceGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.slice.zeroize();
                }
            }
        }

        self.require_operational()?;
        let mut dest_guard = ZeroizeSliceGuard {
            slice: dest,
            armed: true,
        };
        let guard = FailClosedGuard::arm(
            &mut self.state,
            &mut self.handles,
            &mut self.drbg,
            &mut self.parent_rbg,
            &mut self.cast_tracker,
            &mut self.ops_since_periodic,
        );
        guard.drbg.fill_bytes(guard.parent_rbg, dest_guard.slice)?;
        guard.disarm();
        dest_guard.armed = false;
        Ok(())
    }

    #[inline]
    pub(crate) fn require_operational(&self) -> Result<()> {
        match self.state {
            FipsModuleState::OperationalApproved => Ok(()),
            FipsModuleState::ErrorState => Err(Error::ModuleInErrorState),
            FipsModuleState::Uninitialized
            | FipsModuleState::PreOpSelfTest
            | FipsModuleState::Zeroized => Err(Error::SelfTestFailed),
        }
    }

    #[cfg(test)]
    pub(crate) fn enter_error_state(&mut self) {
        self.state = FipsModuleState::ErrorState;
        self.ops_since_periodic = 0;
        self.cast_tracker.reset();
        self.handles.zeroize_all();
        self.drbg.zeroize();
        self.parent_rbg.reset_parent();
    }

    #[cfg(test)]
    pub(crate) fn inject_fault(&mut self, target: FaultTarget) {
        self.fault = target;
    }
}

fn run_base_self_tests_with<I: IntegrityVerifier>(
    integrity: &mut I,
    #[cfg(test)] fault: FaultTarget,
) -> Result<()> {
    // 1. IG 10.2.A: HMAC-SHA-256 CAST MUST pass before integrity verification.
    #[cfg(test)]
    if fault == FaultTarget::HmacCast {
        return Err(Error::SelfTestFailed);
    }
    HmacSha256::self_test()?;

    // 2. AS05.05: Software integrity verification.
    #[cfg(test)]
    if fault == FaultTarget::IntegrityCheck {
        return Err(Error::SelfTestFailed);
    }
    integrity
        .verify_integrity()
        .map_err(|_| Error::SelfTestFailed)?;

    // 3. Base hash / XOF CASTs (FIPS 180-4 & FIPS 202).
    #[cfg(test)]
    if fault == FaultTarget::Sha256Cast {
        return Err(Error::SelfTestFailed);
    }
    Sha256::self_test()?;

    #[cfg(test)]
    if fault == FaultTarget::Fips202Cast {
        return Err(Error::SelfTestFailed);
    }
    self_test_fips202()?;

    // 4. Disposable SP 800-90A DRBG CAST (does NOT touch operational DRBG).
    #[cfg(test)]
    if fault == FaultTarget::DrbgCast {
        return Err(Error::SelfTestFailed);
    }
    HmacDrbgSha256::self_test()?;
    Ok(())
}

fn run_pqc_cast_checked(slot: PqcCastSlot, #[cfg(test)] fault: FaultTarget) -> Result<()> {
    #[cfg(test)]
    if fault == FaultTarget::PqcCast(slot) {
        return Err(Error::SelfTestFailed);
    }
    #[cfg(test)]
    let corrupt_golden = fault == FaultTarget::CorruptGoldenDigest(slot);
    cast::run_pqc_cast(
        slot,
        #[cfg(test)]
        corrupt_golden,
    )
}

impl<I: IntegrityVerifier, P: ParentRbgSource> Drop for FipsModule<I, P> {
    fn drop(&mut self) {
        self.state = FipsModuleState::ErrorState;
        self.ops_since_periodic = 0;
        self.cast_tracker.reset();
        self.handles.zeroize_all();
        self.drbg.zeroize();
        self.parent_rbg.reset_parent();
    }
}

/// Pre-operational CAST for all four FIPS 202 primitives (`SHA3-256`, `SHA3-512`, `SHAKE128`,
/// `SHAKE256`) using both NIST 0-bit (`""`) and `"abc"` official vectors verified in constant time.
#[inline(never)]
pub(crate) fn self_test_fips202() -> Result<()> {
    // NIST FIPS 202 empty-input (0-bit) vectors.
    const EXP_EMPTY_SHA3_256: [u8; 32] = [
        0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66, 0x51, 0xc1, 0x47, 0x56, 0xa0, 0x61, 0xd6,
        0x62, 0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa, 0x82, 0xd8, 0x0a, 0x4b, 0x80, 0xf8,
        0x43, 0x4a,
    ];
    const EXP_EMPTY_SHA3_512: [u8; 64] = [
        0xa6, 0x9f, 0x73, 0xcc, 0xa2, 0x3a, 0x9a, 0xc5, 0xc8, 0xb5, 0x67, 0xdc, 0x18, 0x5a, 0x75,
        0x6e, 0x97, 0xc9, 0x82, 0x16, 0x4f, 0xe2, 0x58, 0x59, 0xe0, 0xd1, 0xdc, 0xc1, 0x47, 0x5c,
        0x80, 0xa6, 0x15, 0xb2, 0x12, 0x3a, 0xf1, 0xf5, 0xf9, 0x4c, 0x11, 0xe3, 0xe9, 0x40, 0x2c,
        0x3a, 0xc5, 0x58, 0xf5, 0x00, 0x19, 0x9d, 0x95, 0xb6, 0xd3, 0xe3, 0x01, 0x75, 0x85, 0x86,
        0x28, 0x1d, 0xcd, 0x26,
    ];
    const EXP_EMPTY_SHAKE128: [u8; 32] = [
        0x7f, 0x9c, 0x2b, 0xa4, 0xe8, 0x8f, 0x82, 0x7d, 0x61, 0x60, 0x45, 0x50, 0x76, 0x05, 0x85,
        0x3e, 0xd7, 0x3b, 0x80, 0x93, 0xf6, 0xef, 0xbc, 0x88, 0xeb, 0x1a, 0x6e, 0xac, 0xfa, 0x66,
        0xef, 0x26,
    ];
    const EXP_EMPTY_SHAKE256: [u8; 32] = [
        0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13, 0x23, 0x3b, 0x3f, 0xeb, 0x74, 0x3e, 0xeb,
        0x24, 0x3f, 0xcd, 0x52, 0xea, 0x62, 0xb8, 0x1b, 0x82, 0xb5, 0x0c, 0x27, 0x64, 0x6e, 0xd5,
        0x76, 0x2f,
    ];

    // NIST FIPS 202 "abc" vectors.
    const EXP_ABC_SHA3_256: [u8; 32] = [
        0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2, 0x04, 0x5c, 0x17, 0x2d, 0x6b, 0xd3, 0x90,
        0xbd, 0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d, 0x52, 0x5b, 0x46, 0xbf, 0xe2, 0x45, 0x11, 0x43,
        0x15, 0x32,
    ];
    const EXP_ABC_SHA3_512: [u8; 64] = [
        0xb7, 0x51, 0x85, 0x0b, 0x1a, 0x57, 0x16, 0x8a, 0x56, 0x93, 0xcd, 0x92, 0x4b, 0x6b, 0x09,
        0x6e, 0x08, 0xf6, 0x21, 0x82, 0x74, 0x44, 0xf7, 0x0d, 0x88, 0x4f, 0x5d, 0x02, 0x40, 0xd2,
        0x71, 0x2e, 0x10, 0xe1, 0x16, 0xe9, 0x19, 0x2a, 0xf3, 0xc9, 0x1a, 0x7e, 0xc5, 0x76, 0x47,
        0xe3, 0x93, 0x40, 0x57, 0x34, 0x0b, 0x4c, 0xf4, 0x08, 0xd5, 0xa5, 0x65, 0x92, 0xf8, 0x27,
        0x4e, 0xec, 0x53, 0xf0,
    ];
    const EXP_ABC_SHAKE128: [u8; 32] = [
        0x58, 0x81, 0x09, 0x2d, 0xd8, 0x18, 0xbf, 0x5c, 0xf8, 0xa3, 0xdd, 0xb7, 0x93, 0xfb, 0xcb,
        0xa7, 0x40, 0x97, 0xd5, 0xc5, 0x26, 0xa6, 0xd3, 0x5f, 0x97, 0xb8, 0x33, 0x51, 0x94, 0x0f,
        0x2c, 0xc8,
    ];
    const EXP_ABC_SHAKE256: [u8; 32] = [
        0x48, 0x33, 0x66, 0x60, 0x13, 0x60, 0xa8, 0x77, 0x1c, 0x68, 0x63, 0x08, 0x0c, 0xc4, 0x11,
        0x4d, 0x8d, 0xb4, 0x45, 0x30, 0xf8, 0xf1, 0xe1, 0xee, 0x4f, 0x94, 0xea, 0x37, 0xe7, 0x8b,
        0x57, 0x39,
    ];

    // Keep each streaming reader in its own frame. All eight comparisons run.
    #[inline(never)]
    fn shake128_sample(input: &[u8]) -> [u8; 32] {
        let mut out = [0; 32];
        let mut state = Shake128::new();
        state.update(input);
        state.finalize_xof().squeeze(&mut out);
        out
    }

    #[inline(never)]
    fn shake256_sample(input: &[u8]) -> [u8; 32] {
        let mut out = [0; 32];
        let mut state = Shake256::new();
        state.update(input);
        state.finalize_xof().squeeze(&mut out);
        out
    }

    let ok = ct_eq_slice(&Sha3_256::digest(b""), &EXP_EMPTY_SHA3_256)
        & ct_eq_slice(&Sha3_512::digest(b""), &EXP_EMPTY_SHA3_512)
        & ct_eq_slice(&shake128_sample(b""), &EXP_EMPTY_SHAKE128)
        & ct_eq_slice(&shake256_sample(b""), &EXP_EMPTY_SHAKE256)
        & ct_eq_slice(&Sha3_256::digest(b"abc"), &EXP_ABC_SHA3_256)
        & ct_eq_slice(&Sha3_512::digest(b"abc"), &EXP_ABC_SHA3_512)
        & ct_eq_slice(&shake128_sample(b"abc"), &EXP_ABC_SHAKE128)
        & ct_eq_slice(&shake256_sample(b"abc"), &EXP_ABC_SHAKE256);

    if ok.into_bool() {
        Ok(())
    } else {
        Err(Error::SelfTestFailed)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod internal_fault_and_unit_tests {
    use alloc::boxed::Box;

    use super::*;
    use crate::drbg_bridge::OneShotDrbgRng;
    use crate::handles::StoredKey;
    use quantaegis_core::{CryptoRng, Kem, SecretBytes};
    use quantaegis_ml_kem::MlKem768;

    struct MockIntegrity {
        fail: bool,
        panic_on_call: bool,
        calls: usize,
    }

    impl MockIntegrity {
        fn ok() -> Self {
            Self {
                fail: false,
                panic_on_call: false,
                calls: 0,
            }
        }
    }

    impl IntegrityVerifier for MockIntegrity {
        fn verify_integrity(&mut self) -> Result<()> {
            self.calls += 1;
            assert!(!self.panic_on_call, "injected integrity verifier unwind");
            if self.fail {
                Err(Error::SelfTestFailed)
            } else {
                Ok(())
            }
        }
    }

    struct MockParentRbg {
        fail_after: usize,
        panic_after: usize,
        short_write: bool,
        calls: usize,
        last_len: usize,
        last_strength: u16,
        counter: u8,
    }

    impl MockParentRbg {
        fn ok() -> Self {
            Self {
                fail_after: usize::MAX,
                panic_after: usize::MAX,
                short_write: false,
                calls: 0,
                last_len: 0,
                last_strength: 0,
                counter: 1,
            }
        }
    }

    impl ParentRbgSource for MockParentRbg {
        fn fill_seed(
            &mut self,
            dest: &mut [u8],
            requested_security_strength_bits: u16,
        ) -> Result<usize> {
            self.calls += 1;
            self.last_len = dest.len();
            self.last_strength = requested_security_strength_bits;
            assert!(self.calls <= self.panic_after, "injected parent RBG unwind");
            if requested_security_strength_bits < REQUIRED_PARENT_SECURITY_STRENGTH_BITS {
                return Err(Error::RngFailure);
            }
            if self.calls > self.fail_after {
                return Err(Error::RngFailure);
            }
            for b in dest.iter_mut() {
                *b = self.counter;
                self.counter = self.counter.wrapping_add(1);
            }
            if self.short_write {
                Ok(dest.len().saturating_sub(1))
            } else {
                Ok(dest.len())
            }
        }
    }

    struct TestSeedRng(u8);
    impl CryptoRng for TestSeedRng {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
            for b in dest.iter_mut() {
                *b = self.0;
                self.0 = self.0.wrapping_add(17);
            }
            Ok(())
        }
    }

    #[test]
    fn fsm_init_zeroize_reinit_and_permanent_error_lockout() {
        let mut m = FipsModule::new(
            MockIntegrity::ok(),
            MockParentRbg::ok(),
            FipsConfig::default(),
        )
        .expect("valid config");

        assert_eq!(m.show_status().state, FipsModuleState::Uninitialized);
        assert!(!m.show_status().approved_mode);
        assert_eq!(m.show_version().security_level, 1);

        assert_eq!(m.init(), Ok(()));
        assert_eq!(m.show_status().state, FipsModuleState::OperationalApproved);
        assert!(m.show_status().approved_mode);
        assert_eq!(m.integrity.calls, 1);
        assert_eq!(m.parent_rbg.calls, 1);
        assert_eq!(m.parent_rbg.last_len, 48);
        assert_eq!(
            m.parent_rbg.last_strength,
            REQUIRED_PARENT_SECURITY_STRENGTH_BITS
        );
        assert!(m.drbg.is_initialized());

        // Insert a handle, activate ML-KEM-768 CAST, run on-demand self-test -> preserved.
        let h = m
            .handles
            .insert(
                KeyUsage::HmacSha256,
                StoredKey::HmacSha256(Box::new(SecretBytes::new([0x42u8; 32]))),
            )
            .expect("insert handle");
        assert_eq!(m.ensure_pqc_cast(PqcCastSlot::MlKem768), Ok(()));
        assert!(m.cast_tracker.is_passed(PqcCastSlot::MlKem768));
        assert_eq!(m.show_status().active_handles, 1);
        assert_eq!(m.perform_self_test(), Ok(()));
        assert_eq!(m.integrity.calls, 2);
        assert_eq!(m.show_status().active_handles, 1);
        assert!(m.drbg.is_initialized());
        assert!(m.cast_tracker.is_passed(PqcCastSlot::MlKem768));

        // Zeroize all -> transitions to Zeroized, invalidates handles, clears DRBG & CAST tracker.
        assert_eq!(m.zeroize_all(), Ok(()));
        assert_eq!(m.show_status().state, FipsModuleState::Zeroized);
        assert_eq!(m.show_status().active_handles, 0);
        assert!(!m.drbg.is_initialized());
        assert!(!m.cast_tracker.is_passed(PqcCastSlot::MlKem768));
        assert_eq!(m.destroy_handle(h), Err(Error::SelfTestFailed));

        // Explicit init() from Zeroized re-runs full pre-op sequence and recovers.
        assert_eq!(m.init(), Ok(()));
        assert_eq!(m.show_status().state, FipsModuleState::OperationalApproved);
        assert_eq!(m.integrity.calls, 3);
        assert_eq!(m.parent_rbg.calls, 2);
        assert_eq!(m.destroy_handle(h), Err(Error::PolicyViolation));

        // Integrity failure on on-demand self-test latches ErrorState permanently.
        m.integrity.fail = true;
        assert_eq!(m.perform_self_test(), Err(Error::SelfTestFailed));
        assert_eq!(m.show_status().state, FipsModuleState::ErrorState);
        assert!(!m.drbg.is_initialized());

        m.integrity.fail = false;
        assert_eq!(m.init(), Err(Error::ModuleInErrorState));
        assert_eq!(m.zeroize_all(), Err(Error::ModuleInErrorState));
        assert_eq!(m.show_status().state, FipsModuleState::ErrorState);
    }

    #[test]
    fn fault_injection_on_every_base_and_pqc_cast_locks_module_and_wipes_ssps() {
        // 1. Pre-op base CAST faults during init()
        for target in [
            FaultTarget::HmacCast,
            FaultTarget::IntegrityCheck,
            FaultTarget::Sha256Cast,
            FaultTarget::Fips202Cast,
            FaultTarget::DrbgCast,
        ] {
            let mut m = FipsModule::new(
                MockIntegrity::ok(),
                MockParentRbg::ok(),
                FipsConfig::default(),
            )
            .expect("valid config");
            m.inject_fault(target);
            assert_eq!(m.init(), Err(Error::SelfTestFailed), "target={target:?}");
            assert_eq!(m.show_status().state, FipsModuleState::ErrorState);
            assert!(!m.drbg.is_initialized());
            // HMAC fault must abort BEFORE touching integrity verifier!
            if target == FaultTarget::HmacCast {
                assert_eq!(m.integrity.calls, 0);
            }
            // Permanent lockout even after clearing fault.
            m.inject_fault(FaultTarget::None);
            assert_eq!(m.init(), Err(Error::ModuleInErrorState));
        }

        // 2. Conditional PQC CAST fault on EVERY ONE of the 12 parameter sets wipes live handle + DRBG.
        for slot in PqcCastSlot::ALL {
            let mut m = FipsModule::new(
                MockIntegrity::ok(),
                MockParentRbg::ok(),
                FipsConfig::default(),
            )
            .expect("valid config");
            m.init().expect("init");
            let h = m
                .handles
                .insert(
                    KeyUsage::HmacSha256,
                    StoredKey::HmacSha256(Box::new(SecretBytes::new([0x55u8; 32]))),
                )
                .expect("live handle");
            m.inject_fault(FaultTarget::PqcCast(slot));
            assert_eq!(
                m.ensure_pqc_cast(slot),
                Err(Error::SelfTestFailed),
                "slot={slot:?}"
            );
            assert_eq!(m.show_status().state, FipsModuleState::ErrorState);
            assert_eq!(m.show_status().active_handles, 0);
            assert!(!m.drbg.is_initialized());
            assert_eq!(m.destroy_handle(h), Err(Error::ModuleInErrorState));
        }

        // 3. On-demand perform_self_test() re-runs previously activated PQC CASTs and catches faults!
        let mut m = FipsModule::new(
            MockIntegrity::ok(),
            MockParentRbg::ok(),
            FipsConfig::default(),
        )
        .expect("valid config");
        m.init().expect("init");
        m.ensure_pqc_cast(PqcCastSlot::MlDsa65)
            .expect("initial CAST");
        let _h = m
            .handles
            .insert(
                KeyUsage::HmacSha256,
                StoredKey::HmacSha256(Box::new(SecretBytes::new([0x77u8; 32]))),
            )
            .expect("live handle");
        m.inject_fault(FaultTarget::PqcCast(PqcCastSlot::MlDsa65));
        assert_eq!(m.perform_self_test(), Err(Error::SelfTestFailed));
        assert_eq!(m.show_status().state, FipsModuleState::ErrorState);
        assert_eq!(m.show_status().active_handles, 0);
        assert!(!m.drbg.is_initialized());
    }

    #[test]
    fn golden_digest_corruption_in_full_self_test_and_fresh_self_test_behavior() {
        // Real golden-digest corruption late in perform_full_self_test() exercises the actual
        // comparison path, clears earlier pass bits, wipes live handles & DRBG, and locks ErrorState.
        let mut m_full = FipsModule::new(
            MockIntegrity::ok(),
            MockParentRbg::ok(),
            FipsConfig::default(),
        )
        .expect("valid config");
        m_full.init().expect("init");
        let h_live = m_full
            .handles
            .insert(
                KeyUsage::HmacSha256,
                StoredKey::HmacSha256(Box::new(SecretBytes::new([0x88u8; 32]))),
            )
            .expect("live handle");
        m_full.inject_fault(FaultTarget::CorruptGoldenDigest(PqcCastSlot::MlDsa87));
        assert_eq!(m_full.perform_full_self_test(), Err(Error::SelfTestFailed));
        assert_eq!(m_full.show_status().state, FipsModuleState::ErrorState);
        assert_eq!(m_full.show_status().active_handles, 0);
        assert!(!m_full.drbg.is_initialized());
        for slot in PqcCastSlot::ALL {
            assert!(!m_full.cast_tracker.is_passed(slot));
        }
        assert_eq!(
            m_full.destroy_handle(h_live),
            Err(Error::ModuleInErrorState)
        );

        // 5. Fresh-instance perform_self_test() re-runs base tests and leaves all 12 PQC slots pending.
        let mut m_fresh = FipsModule::new(
            MockIntegrity::ok(),
            MockParentRbg::ok(),
            FipsConfig::default(),
        )
        .expect("valid config");
        m_fresh.init().expect("init");
        assert_eq!(m_fresh.perform_self_test(), Ok(()));
        for slot in PqcCastSlot::ALL {
            assert!(!m_fresh.cast_tracker.is_passed(slot));
        }
    }

    #[test]
    fn startup_integrity_short_write_or_parent_rbg_failure_locks_module() {
        let mut m_int = FipsModule::new(
            MockIntegrity {
                fail: true,
                panic_on_call: false,
                calls: 0,
            },
            MockParentRbg::ok(),
            FipsConfig::default(),
        )
        .expect("valid config");
        assert_eq!(m_int.init(), Err(Error::SelfTestFailed));
        assert_eq!(m_int.show_status().state, FipsModuleState::ErrorState);
        assert_eq!(m_int.parent_rbg.calls, 0);

        let mut m_rbg = FipsModule::new(
            MockIntegrity::ok(),
            MockParentRbg {
                fail_after: 0,
                ..MockParentRbg::ok()
            },
            FipsConfig::default(),
        )
        .expect("valid config");
        assert_eq!(m_rbg.init(), Err(Error::RngFailure));
        assert_eq!(m_rbg.show_status().state, FipsModuleState::ErrorState);
        assert!(!m_rbg.drbg.is_initialized());

        let mut m_short = FipsModule::new(
            MockIntegrity::ok(),
            MockParentRbg {
                short_write: true,
                ..MockParentRbg::ok()
            },
            FipsConfig::default(),
        )
        .expect("valid config");
        assert_eq!(m_short.init(), Err(Error::RngFailure));
        assert_eq!(m_short.show_status().state, FipsModuleState::ErrorState);
        assert!(!m_short.drbg.is_initialized());
    }

    #[test]
    fn unwinding_integrity_verifier_fails_closed_during_init_and_self_test() {
        let mut m_init = FipsModule::new(
            MockIntegrity {
                fail: false,
                panic_on_call: true,
                calls: 0,
            },
            MockParentRbg::ok(),
            FipsConfig::default(),
        )
        .expect("valid config");
        let unwind_init = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = m_init.init();
        }));
        assert!(unwind_init.is_err());
        assert_eq!(m_init.show_status().state, FipsModuleState::ErrorState);
        assert!(!m_init.drbg.is_initialized());
        m_init.integrity.panic_on_call = false;
        assert_eq!(m_init.init(), Err(Error::ModuleInErrorState));

        let mut m_st = FipsModule::new(
            MockIntegrity::ok(),
            MockParentRbg::ok(),
            FipsConfig::default(),
        )
        .expect("valid config");
        m_st.init().expect("init succeeds");
        let h = m_st
            .handles
            .insert(
                KeyUsage::HmacSha256,
                StoredKey::HmacSha256(Box::new(SecretBytes::new([0x99u8; 32]))),
            )
            .expect("live handle");
        assert_eq!(m_st.show_status().active_handles, 1);

        m_st.integrity.panic_on_call = true;
        let unwind_st = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = m_st.perform_self_test();
        }));
        assert!(unwind_st.is_err());
        assert_eq!(m_st.show_status().state, FipsModuleState::ErrorState);
        assert_eq!(m_st.show_status().active_handles, 0);
        assert!(!m_st.drbg.is_initialized());
        assert_eq!(m_st.destroy_handle(h), Err(Error::ModuleInErrorState));
    }

    #[test]
    fn handle_table_enforces_identity_algorithm_usage_and_ephemeral_scoping() {
        let mut rng = TestSeedRng(1);
        let (_, dk_stat) = MlKem768::keygen(&mut rng).expect("ml-kem-768 keygen");
        let (_, dk_eph1) = MlKem768::keygen(&mut rng).expect("ml-kem-768 keygen");
        let (_, dk_eph2) = MlKem768::keygen(&mut rng).expect("ml-kem-768 keygen");

        let mut table_a = HandleTable::try_with_capacity(2).expect("table_a");
        let mut table_b = HandleTable::try_with_capacity(2).expect("table_b");

        assert_eq!(
            table_a.insert(
                KeyUsage::MlKemEphemeral,
                StoredKey::HmacSha256(Box::new(SecretBytes::new([0x11u8; 32]))),
            ),
            Err(Error::PolicyViolation)
        );
        assert_eq!(table_a.active_count(), 0);

        let h_stat = table_a
            .insert(
                KeyUsage::MlKemStatic,
                StoredKey::MlKem768(Box::new(dk_stat), KemKeyUsage::Static),
            )
            .expect("slot 0");
        assert_eq!(h_stat.algorithm(), KeyAlgorithm::MlKem768);
        let h_eph = table_a
            .insert(
                KeyUsage::MlKemEphemeral,
                StoredKey::MlKem768(Box::new(dk_eph1), KemKeyUsage::Ephemeral),
            )
            .expect("slot 1");

        let (_, dk_b) = MlKem768::keygen(&mut rng).expect("ml-kem-768 keygen");
        let _h_b = table_b
            .insert(
                KeyUsage::MlKemStatic,
                StoredKey::MlKem768(Box::new(dk_b), KemKeyUsage::Static),
            )
            .expect("table_b slot 0");
        assert!(
            table_b
                .get(h_stat, KeyAlgorithm::MlKem768, KeyUsage::MlKemStatic)
                .is_err()
        );
        assert_eq!(table_b.destroy(h_stat), Err(Error::PolicyViolation));

        assert_eq!(
            table_a.insert(
                KeyUsage::HmacSha256,
                StoredKey::HmacSha256(Box::new(SecretBytes::new([3u8; 32]))),
            ),
            Err(Error::PolicyViolation)
        );

        assert!(
            table_a
                .get(h_eph, KeyAlgorithm::MlKem768, KeyUsage::MlKemStatic)
                .is_err()
        );
        assert!(
            table_a
                .consume_ephemeral(h_stat, KeyAlgorithm::MlKem768, |_| Ok(()))
                .is_err()
        );

        let consumed_alg = table_a
            .consume_ephemeral(h_eph, KeyAlgorithm::MlKem768, |k| Ok(k.algorithm()))
            .expect("single-use consume succeeds");
        assert_eq!(consumed_alg, KeyAlgorithm::MlKem768);
        assert!(
            table_a
                .consume_ephemeral(h_eph, KeyAlgorithm::MlKem768, |_| Ok(()))
                .is_err()
        );

        let h_new = table_a
            .insert(
                KeyUsage::MlKemEphemeral,
                StoredKey::MlKem768(Box::new(dk_eph2), KemKeyUsage::Ephemeral),
            )
            .expect("reuses slot 1 with bumped generation");
        assert_ne!(h_new, h_eph);
        assert!(
            table_a
                .consume_ephemeral(h_eph, KeyAlgorithm::MlKem768, |_| Ok(()))
                .is_err()
        );
        assert!(
            table_a
                .consume_ephemeral(h_new, KeyAlgorithm::MlKem768, |_| Ok(()))
                .is_ok()
        );
    }

    #[test]
    fn drbg_bridge_auto_reseeds_and_adapter_is_terminal_after_failure() {
        let mut parent = MockParentRbg {
            fail_after: 2,
            ..MockParentRbg::ok()
        };
        let mut drbg = OperationalDrbg::try_uninitialized().expect("alloc drbg");
        drbg.init_from_parent(&mut parent).expect("48 B init");
        assert_eq!(parent.calls, 1);
        assert_eq!(parent.last_len, 48);
        assert_eq!(parent.last_strength, REQUIRED_PARENT_SECURITY_STRENGTH_BITS);

        let mut buf = alloc::vec![0u8; 16_384];
        drbg.fill_bytes(&mut parent, &mut buf)
            .expect("16,384 B succeeds without reseed");
        assert_eq!(parent.calls, 1);
        assert_eq!(drbg.bytes_since_reseed(), 16_384);

        let mut small = [0u8; 32];
        drbg.fill_bytes(&mut parent, &mut small)
            .expect("triggers 32 B reseed");
        assert_eq!(parent.calls, 2);
        assert_eq!(parent.last_len, 32);
        assert_eq!(parent.last_strength, REQUIRED_PARENT_SECURITY_STRENGTH_BITS);

        drbg.fill_bytes(&mut parent, &mut buf)
            .expect("second 16,384 B window");
        small.fill(0xAA);
        assert_eq!(
            drbg.fill_bytes(&mut parent, &mut small),
            Err(Error::RngFailure)
        );
        assert_eq!(small, [0u8; 32]);
        assert!(!drbg.is_initialized());

        // Even if parent recovers, wiped DRBG refuses all subsequent requests.
        parent.fail_after = usize::MAX;
        small.fill(0xBB);
        assert_eq!(
            drbg.fill_bytes(&mut parent, &mut small),
            Err(Error::ModuleInErrorState)
        );
        assert_eq!(small, [0u8; 32]);

        // Verify OneShotDrbgRng consumes once, zeroizes consumed bytes, and rejects over-read.
        let mut raw = [0x11u8, 0x22, 0x33, 0x44];
        let mut one_shot = OneShotDrbgRng::new(&mut raw);
        let mut out2 = [0u8; 2];
        one_shot.try_fill_bytes(&mut out2).expect("first 2 bytes");
        assert_eq!(out2, [0x11, 0x22]);
        let mut out3 = [0x99u8; 3];
        assert_eq!(one_shot.try_fill_bytes(&mut out3), Err(Error::RngFailure));
        assert_eq!(out3, [0u8; 3]);
    }

    #[test]
    fn pct_fault_injection_for_ml_kem_ml_dsa_slh_dsa_locks_module_and_preserves_caller_buffers() {
        // 1. ML-KEM PCT fault
        {
            let mut m = FipsModule::new(
                MockIntegrity::ok(),
                MockParentRbg::ok(),
                FipsConfig::default(),
            )
            .expect("cfg");
            m.init().expect("init");
            let (h_live, _) = m.hmac_sha256_keygen().expect("live hmac handle");
            m.inject_fault(FaultTarget::MlKemPct);
            let mut ek_out = alloc::vec![0xA5u8; MlKemParam::MlKem768.ek_len()];
            assert_eq!(
                m.ml_kem_keygen(MlKemParam::MlKem768, KemKeyUsage::Static, &mut ek_out),
                Err(Error::PairwiseConsistencyFailed)
            );
            assert!(ek_out.iter().all(|&b| b == 0xA5));
            assert_eq!(m.show_status().state, FipsModuleState::ErrorState);
            assert_eq!(m.show_status().active_handles, 0);
            assert!(!m.drbg.is_initialized());
            assert_eq!(m.destroy_handle(h_live), Err(Error::ModuleInErrorState));
            assert_eq!(m.init(), Err(Error::ModuleInErrorState));
        }

        // 2. ML-DSA PCT fault
        {
            let mut m = FipsModule::new(
                MockIntegrity::ok(),
                MockParentRbg::ok(),
                FipsConfig::default(),
            )
            .expect("cfg");
            m.init().expect("init");
            let (h_live, _) = m.hmac_sha256_keygen().expect("live hmac handle");
            m.inject_fault(FaultTarget::MlDsaPct);
            let mut vk_out = alloc::vec![0xA5u8; MlDsaParam::MlDsa65.pk_len()];
            assert_eq!(
                m.ml_dsa_keygen(MlDsaParam::MlDsa65, &mut vk_out),
                Err(Error::PairwiseConsistencyFailed)
            );
            assert!(vk_out.iter().all(|&b| b == 0xA5));
            assert_eq!(m.show_status().state, FipsModuleState::ErrorState);
            assert_eq!(m.show_status().active_handles, 0);
            assert!(!m.drbg.is_initialized());
            assert_eq!(m.destroy_handle(h_live), Err(Error::ModuleInErrorState));
        }

        // 3. SLH-DSA PK.seed PCT fault
        {
            let mut m = FipsModule::new(
                MockIntegrity::ok(),
                MockParentRbg::ok(),
                FipsConfig::default(),
            )
            .expect("cfg");
            m.init().expect("init");
            let (h_live, _) = m.hmac_sha256_keygen().expect("live hmac handle");
            m.inject_fault(FaultTarget::SlhDsaPct);
            let mut vk_out = alloc::vec![0xA5u8; SlhDsaParam::Shake128f.pk_len()];
            assert_eq!(
                m.slh_dsa_keygen(SlhDsaParam::Shake128f, &mut vk_out),
                Err(Error::PairwiseConsistencyFailed)
            );
            assert!(vk_out.iter().all(|&b| b == 0xA5));
            assert_eq!(m.show_status().state, FipsModuleState::ErrorState);
            assert_eq!(m.show_status().active_handles, 0);
            assert!(!m.drbg.is_initialized());
            assert_eq!(m.destroy_handle(h_live), Err(Error::ModuleInErrorState));
        }
    }

    #[test]
    fn periodic_self_test_and_parent_rbg_reseed_unwind_fail_closed() {
        // 1. Periodic self-test runs automatically on interval preserving handles, then locks on fault.
        let cfg = FipsConfig {
            max_handles: 8,
            periodic_self_test_interval: 3,
        };
        let mut m = FipsModule::new(MockIntegrity::ok(), MockParentRbg::ok(), cfg).expect("cfg");
        m.init().expect("init");
        assert_eq!(m.integrity.calls, 1);

        let (h_hmac, _) = m.hmac_sha256_keygen().expect("op 1");
        let mut d = [0u8; 32];
        m.sha256(b"op2", &mut d).expect("op 2");
        m.sha256(b"op3", &mut d).expect("op 3");
        assert_eq!(m.integrity.calls, 1);

        // Op 4 sees ops_since_periodic == 3 -> triggers automatic periodic self-test!
        m.sha256(b"op4", &mut d)
            .expect("op 4 triggers periodic self-test");
        assert_eq!(m.integrity.calls, 2);
        assert_eq!(m.show_status().active_handles, 1);
        assert_eq!(m.show_status().state, FipsModuleState::OperationalApproved);

        // Two more ops, then inject PeriodicSelfTest fault for the next periodic tick.
        m.sha256(b"op5", &mut d).expect("op 5");
        m.sha256(b"op6", &mut d).expect("op 6");
        m.inject_fault(FaultTarget::PeriodicSelfTest);
        let mut out_sentinel = [0xCCu8; 32];
        assert_eq!(
            m.sha256(b"op7", &mut out_sentinel),
            Err(Error::SelfTestFailed)
        );
        assert_eq!(out_sentinel, [0xCCu8; 32]);
        assert_eq!(m.show_status().state, FipsModuleState::ErrorState);
        assert_eq!(m.show_status().active_handles, 0);
        assert!(!m.drbg.is_initialized());
        assert_eq!(m.destroy_handle(h_hmac), Err(Error::ModuleInErrorState));

        // 2. Parent RBG panic during mandatory reseed after writing a partial 16,384 B prefix
        //    must wipe the partial prefix in `dest`, wipe all live handles + DRBG, and fail closed!
        let mut m_unwind = FipsModule::new(
            MockIntegrity::ok(),
            MockParentRbg {
                panic_after: 1,
                ..MockParentRbg::ok()
            },
            FipsConfig::default(),
        )
        .expect("cfg");
        m_unwind.init().expect("init (parent call #1)");
        let (h_live, _) = m_unwind.hmac_sha256_keygen().expect("live handle");
        // Single 65,568 B request (65,536 + 32) writes the first 65,536 B chunk, then triggers
        // reseed on the second chunk (panic!). ZeroizeSliceGuard MUST wipe the entire 65,568 B
        // destination even on panic unwind.
        let mut partial_buf = alloc::vec![0xFFu8; 65_568];
        let unwind_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = m_unwind.fill_drbg_fail_closed(&mut partial_buf);
        }));
        assert!(unwind_res.is_err());
        assert!(partial_buf.iter().all(|&b| b == 0));
        assert_eq!(m_unwind.show_status().state, FipsModuleState::ErrorState);
        assert_eq!(m_unwind.show_status().active_handles, 0);
        assert!(!m_unwind.drbg.is_initialized());
        assert_eq!(
            m_unwind.destroy_handle(h_live),
            Err(Error::ModuleInErrorState)
        );
    }

    #[test]
    fn pct_unwind_and_kem_second_output_gate_fail_closed_preserving_sentinels() {
        // 1. Panic unwind during ML-KEM PCT must latch ErrorState, wipe live handle + DRBG,
        //    and leave `ek_out` untouched.
        {
            let mut m = FipsModule::new(
                MockIntegrity::ok(),
                MockParentRbg::ok(),
                FipsConfig::default(),
            )
            .expect("cfg");
            m.init().expect("init");
            let (h_live, _) = m.hmac_sha256_keygen().expect("live handle");
            m.inject_fault(FaultTarget::MlKemPctUnwind);
            let mut ek_out = alloc::vec![0xA5u8; MlKemParam::MlKem768.ek_len()];
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = m.ml_kem_keygen(MlKemParam::MlKem768, KemKeyUsage::Static, &mut ek_out);
            }));
            assert!(res.is_err());
            assert!(ek_out.iter().all(|&b| b == 0xA5));
            assert_eq!(m.show_status().state, FipsModuleState::ErrorState);
            assert_eq!(m.show_status().active_handles, 0);
            assert!(!m.drbg.is_initialized());
            assert_eq!(m.destroy_handle(h_live), Err(Error::ModuleInErrorState));
        }

        // 2. Second output gate (Action 2) fault on ml_kem_encaps leaves ct_out & ss_out untouched.
        {
            let mut m = FipsModule::new(
                MockIntegrity::ok(),
                MockParentRbg::ok(),
                FipsConfig::default(),
            )
            .expect("cfg");
            m.init().expect("init");
            let mut ek = alloc::vec![0u8; MlKemParam::MlKem768.ek_len()];
            let (h_kem, _) = m
                .ml_kem_keygen(MlKemParam::MlKem768, KemKeyUsage::Static, &mut ek)
                .expect("keygen");
            m.inject_fault(FaultTarget::KemCommitGate);
            let mut ct_out = alloc::vec![0x5Au8; MlKemParam::MlKem768.ct_len()];
            let mut ss_out = [0xC3u8; 32];
            assert_eq!(
                m.ml_kem_encaps(MlKemParam::MlKem768, &ek, &mut ct_out, &mut ss_out),
                Err(Error::ModuleInErrorState)
            );
            assert!(ct_out.iter().all(|&b| b == 0x5A));
            assert_eq!(ss_out, [0xC3u8; 32]);
            assert_eq!(m.show_status().state, FipsModuleState::ErrorState);
            assert_eq!(m.show_status().active_handles, 0);
            assert_eq!(m.destroy_handle(h_kem), Err(Error::ModuleInErrorState));
        }

        // 3. Second output gate (Action 2) fault on ml_kem_decaps & ml_kem_decaps_ephemeral.
        for usage in [KemKeyUsage::Static, KemKeyUsage::Ephemeral] {
            let mut m = FipsModule::new(
                MockIntegrity::ok(),
                MockParentRbg::ok(),
                FipsConfig::default(),
            )
            .expect("cfg");
            m.init().expect("init");
            let mut ek = alloc::vec![0u8; MlKemParam::MlKem512.ek_len()];
            let (h_kem, _) = m
                .ml_kem_keygen(MlKemParam::MlKem512, usage, &mut ek)
                .expect("keygen");
            let mut ct = alloc::vec![0u8; MlKemParam::MlKem512.ct_len()];
            let mut ss_enc = [0u8; 32];
            m.ml_kem_encaps(MlKemParam::MlKem512, &ek, &mut ct, &mut ss_enc)
                .expect("encaps");
            m.inject_fault(FaultTarget::KemCommitGate);
            let mut ss_out = [0x7Eu8; 32];
            let res = match usage {
                KemKeyUsage::Static => m.ml_kem_decaps(h_kem, &ct, &mut ss_out),
                KemKeyUsage::Ephemeral => m.ml_kem_decaps_ephemeral(h_kem, &ct, &mut ss_out),
            };
            assert_eq!(res, Err(Error::ModuleInErrorState));
            assert_eq!(ss_out, [0x7Eu8; 32]);
            assert_eq!(m.show_status().state, FipsModuleState::ErrorState);
            assert_eq!(m.show_status().active_handles, 0);
        }
    }

    #[test]
    fn perform_full_self_test_re_marking_and_idempotent_init_preserve_handles_and_state() {
        let cfg = FipsConfig {
            max_handles: 8,
            periodic_self_test_interval: 5,
        };
        let mut m = FipsModule::new(MockIntegrity::ok(), MockParentRbg::ok(), cfg).expect("cfg");
        m.init().expect("initial init");
        assert_eq!(m.integrity.calls, 1);
        assert_eq!(m.parent_rbg.calls, 1);
        assert_eq!(m.ops_since_periodic, 0);

        // Create live HMAC and static ML-KEM handles and advance ops_since_periodic.
        let (h_hmac, _) = m.hmac_sha256_keygen().expect("op 1: hmac keygen");
        let mut tag_before = [0u8; 32];
        m.hmac_sha256_mac(h_hmac, b"full-st-msg", &mut tag_before)
            .expect("op 2: hmac mac");
        let mut ek = alloc::vec![0u8; MlKemParam::MlKem512.ek_len()];
        let (h_kem, _) = m
            .ml_kem_keygen(MlKemParam::MlKem512, KemKeyUsage::Static, &mut ek)
            .expect("op 3: ml-kem keygen");
        let mut ct = alloc::vec![0u8; MlKemParam::MlKem512.ct_len()];
        let mut ss_expected = [0u8; 32];
        m.ml_kem_encaps(MlKemParam::MlKem512, &ek, &mut ct, &mut ss_expected)
            .expect("op 4: ml-kem encaps");
        assert_eq!(m.ops_since_periodic, 4);
        assert_eq!(m.show_status().active_handles, 2);
        assert!(m.cast_tracker.is_passed(PqcCastSlot::MlKem512));
        assert!(!m.cast_tracker.is_passed(PqcCastSlot::MlDsa44));

        // 1. Idempotent init() while OperationalApproved is a pure no-op: does not re-run
        //    integrity/parent RBG, preserves ops_since_periodic, CAST tracker, and live handles.
        assert_eq!(m.init(), Ok(()));
        assert_eq!(m.show_status().state, FipsModuleState::OperationalApproved);
        assert!(m.show_status().approved_mode);
        assert_eq!(m.integrity.calls, 1);
        assert_eq!(m.parent_rbg.calls, 1);
        assert_eq!(m.ops_since_periodic, 4);
        assert_eq!(m.show_status().active_handles, 2);
        assert!(m.cast_tracker.is_passed(PqcCastSlot::MlKem512));
        assert!(!m.cast_tracker.is_passed(PqcCastSlot::MlDsa44));

        // 2. perform_self_test() re-executes and re-marks previously passed PQC CASTs (MlKem512),
        //    leaves un-activated slots unmarked, resets ops_since_periodic, and preserves handles.
        assert_eq!(m.perform_self_test(), Ok(()));
        assert_eq!(m.show_status().state, FipsModuleState::OperationalApproved);
        assert_eq!(m.integrity.calls, 2);
        assert_eq!(m.ops_since_periodic, 0);
        assert_eq!(m.show_status().active_handles, 2);
        assert!(m.drbg.is_initialized());
        assert!(m.cast_tracker.is_passed(PqcCastSlot::MlKem512));
        assert!(!m.cast_tracker.is_passed(PqcCastSlot::MlDsa44));

        // Advance ops_since_periodic again before running exhaustive perform_full_self_test().
        let mut digest = [0u8; 32];
        m.sha256(b"tick-1", &mut digest).expect("tick 1");
        m.sha256(b"tick-2", &mut digest).expect("tick 2");
        m.sha256(b"tick-3", &mut digest).expect("tick 3");
        assert_eq!(m.ops_since_periodic, 3);
        assert_eq!(m.integrity.calls, 2);

        // 3. perform_full_self_test() completes normally while holding live handles:
        //    keeps OperationalApproved (FailClosedGuard disarmed), marks all 12 PQC CAST slots,
        //    resets ops_since_periodic to 0, preserves DRBG and live handles.
        assert_eq!(m.perform_full_self_test(), Ok(()));
        assert_eq!(m.show_status().state, FipsModuleState::OperationalApproved);
        assert!(m.show_status().approved_mode);
        assert_eq!(m.integrity.calls, 3);
        assert_eq!(m.ops_since_periodic, 0);
        assert_eq!(m.show_status().active_handles, 2);
        assert!(m.drbg.is_initialized());
        for slot in PqcCastSlot::ALL {
            assert!(m.cast_tracker.is_passed(slot), "slot={slot:?}");
        }

        // Existing handles remain fully usable after perform_full_self_test(), and periodic
        // counter restarts cleanly from 0 (5 ops pass before the 6th triggers periodic self-test).
        m.hmac_sha256_verify(h_hmac, b"full-st-msg", &tag_before)
            .expect("hmac handle intact (op 1)");
        let mut ss_after = [0u8; 32];
        m.ml_kem_decaps(h_kem, &ct, &mut ss_after)
            .expect("ml-kem handle intact (op 2)");
        assert_eq!(ss_after, ss_expected);
        m.sha256(b"p3", &mut digest).expect("op 3");
        m.sha256(b"p4", &mut digest).expect("op 4");
        m.sha256(b"p5", &mut digest).expect("op 5");
        assert_eq!(m.ops_since_periodic, 5);
        assert_eq!(m.integrity.calls, 3);

        // Op 6 triggers periodic self-test cleanly, re-marking all 12 previously passed PQC slots.
        m.sha256(b"p6", &mut digest)
            .expect("op 6 triggers periodic self-test");
        assert_eq!(m.integrity.calls, 4);
        assert_eq!(m.ops_since_periodic, 1);
        for slot in PqcCastSlot::ALL {
            assert!(m.cast_tracker.is_passed(slot), "re-marked slot={slot:?}");
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ephemeral_ml_kem_bad_ct_len_disarms_guard_and_kem_error_paths_preserve_state() {
        let cfg = FipsConfig {
            max_handles: 3,
            periodic_self_test_interval: 10_000,
        };
        let mut m = FipsModule::new(MockIntegrity::ok(), MockParentRbg::ok(), cfg).expect("cfg");
        m.init().expect("init");

        // Keep an unrelated live handle across every error path to prove FailClosedGuard never fires.
        let (h_hmac, _) = m.hmac_sha256_keygen().expect("live hmac handle");
        let mut tag_ref = [0u8; 32];
        m.hmac_sha256_mac(h_hmac, b"alive", &mut tag_ref)
            .expect("hmac mac");

        // 1. Ephemeral ML-KEM wrong-length ciphertext across all 3 parameter sets:
        //    returns InvalidLength, preserves ss_out sentinel, disarms FailClosedGuard
        //    (module stays OperationalApproved & live handles survive), and unconditionally
        //    consumes/destroys the ephemeral handle per SP 800-227 §4.2.
        for param in [
            MlKemParam::MlKem512,
            MlKemParam::MlKem768,
            MlKemParam::MlKem1024,
        ] {
            let mut ek = alloc::vec![0u8; param.ek_len()];
            for bad_len in [0usize, param.ct_len() - 1, param.ct_len() + 1] {
                let (h_eph, _) = m
                    .ml_kem_keygen(param, KemKeyUsage::Ephemeral, &mut ek)
                    .expect("ephemeral keygen");
                assert_eq!(m.show_status().active_handles, 2);

                let bad_ct = alloc::vec![0x42u8; bad_len];
                let mut ss_out = [0xEEu8; 32];
                assert_eq!(
                    m.ml_kem_decaps_ephemeral(h_eph, &bad_ct, &mut ss_out),
                    Err(Error::InvalidLength {
                        expected: param.ct_len(),
                        actual: bad_len,
                    })
                );
                assert_eq!(ss_out, [0xEEu8; 32]);
                assert_eq!(m.show_status().state, FipsModuleState::OperationalApproved);
                assert!(m.show_status().approved_mode);
                assert_eq!(m.show_status().active_handles, 1);

                // Consumed ephemeral handle is permanently destroyed.
                let valid_len_ct = alloc::vec![0u8; param.ct_len()];
                assert_eq!(
                    m.ml_kem_decaps_ephemeral(h_eph, &valid_len_ct, &mut ss_out),
                    Err(Error::PolicyViolation)
                );
                assert_eq!(m.destroy_handle(h_eph), Err(Error::PolicyViolation));
            }
        }
        m.hmac_sha256_verify(h_hmac, b"alive", &tag_ref)
            .expect("module & existing handles remain operational after ephemeral bad-ct errors");

        // 2. services_kem.rs output buffer length mismatches and PolicyViolation paths.
        let mut short_ek = alloc::vec![0xA5u8; MlKemParam::MlKem768.ek_len() - 1];
        assert_eq!(
            m.ml_kem_keygen(MlKemParam::MlKem768, KemKeyUsage::Static, &mut short_ek),
            Err(Error::InvalidLength {
                expected: MlKemParam::MlKem768.ek_len(),
                actual: MlKemParam::MlKem768.ek_len() - 1,
            })
        );
        assert!(short_ek.iter().all(|&b| b == 0xA5));

        let mut long_ek = alloc::vec![0xA5u8; MlKemParam::MlKem768.ek_len() + 1];
        assert_eq!(
            m.ml_kem_keygen(MlKemParam::MlKem768, KemKeyUsage::Static, &mut long_ek),
            Err(Error::InvalidLength {
                expected: MlKemParam::MlKem768.ek_len(),
                actual: MlKemParam::MlKem768.ek_len() + 1,
            })
        );

        let mut ek768 = alloc::vec![0u8; MlKemParam::MlKem768.ek_len()];
        let (h_kem_static, _) = m
            .ml_kem_keygen(MlKemParam::MlKem768, KemKeyUsage::Static, &mut ek768)
            .expect("kem static keygen");
        let mut bad_ct_out = alloc::vec![0x5Au8; MlKemParam::MlKem768.ct_len() - 1];
        let mut ss_sentinel = [0xC3u8; 32];
        assert_eq!(
            m.ml_kem_encaps(
                MlKemParam::MlKem768,
                &ek768,
                &mut bad_ct_out,
                &mut ss_sentinel
            ),
            Err(Error::InvalidLength {
                expected: MlKemParam::MlKem768.ct_len(),
                actual: MlKemParam::MlKem768.ct_len() - 1,
            })
        );
        assert!(bad_ct_out.iter().all(|&b| b == 0x5A));
        assert_eq!(ss_sentinel, [0xC3u8; 32]);

        // Wrong-usage/wrong-algorithm handles and full handle table return PolicyViolation.
        let dummy_ct = alloc::vec![0u8; MlKemParam::MlKem768.ct_len()];
        assert_eq!(
            m.ml_kem_decaps(h_hmac, &dummy_ct, &mut ss_sentinel),
            Err(Error::PolicyViolation)
        );
        assert_eq!(
            m.ml_kem_decaps_ephemeral(h_hmac, &dummy_ct, &mut ss_sentinel),
            Err(Error::PolicyViolation)
        );
        assert_eq!(
            m.ml_kem_decaps_ephemeral(h_kem_static, &dummy_ct, &mut ss_sentinel),
            Err(Error::PolicyViolation)
        );
        assert_eq!(ss_sentinel, [0xC3u8; 32]);

        let (_h_fill, _) = m.hmac_sha256_keygen().expect("fill slot 3/3");
        assert_eq!(
            m.ml_kem_keygen(MlKemParam::MlKem768, KemKeyUsage::Static, &mut ek768),
            Err(Error::PolicyViolation)
        );
        assert_eq!(m.show_status().state, FipsModuleState::OperationalApproved);
        assert_eq!(m.show_status().active_handles, 3);
        m.hmac_sha256_verify(h_hmac, b"alive", &tag_ref)
            .expect("hmac handle still valid after KEM error paths");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn sig_service_error_paths_return_length_context_and_policy_errors_preserving_state() {
        let cfg = FipsConfig {
            max_handles: 3,
            periodic_self_test_interval: 10_000,
        };
        let mut m = FipsModule::new(MockIntegrity::ok(), MockParentRbg::ok(), cfg).expect("cfg");
        m.init().expect("init");

        let (h_hmac, _) = m.hmac_sha256_keygen().expect("live hmac handle");
        let mut tag_ref = [0u8; 32];
        m.hmac_sha256_mac(h_hmac, b"sig-alive", &mut tag_ref)
            .expect("hmac mac");

        let long_ctx = [0x41u8; 256];
        let max_ctx = [0x42u8; 255];

        // 1. ML-DSA error paths: buffer length mismatch, PolicyViolation, ContextTooLong (>255 B).
        let mut bad_dsa_vk = alloc::vec![0x77u8; MlDsaParam::MlDsa44.pk_len() - 1];
        assert_eq!(
            m.ml_dsa_keygen(MlDsaParam::MlDsa44, &mut bad_dsa_vk),
            Err(Error::InvalidLength {
                expected: MlDsaParam::MlDsa44.pk_len(),
                actual: MlDsaParam::MlDsa44.pk_len() - 1,
            })
        );
        assert!(bad_dsa_vk.iter().all(|&b| b == 0x77));

        let mut dsa_vk = alloc::vec![0u8; MlDsaParam::MlDsa44.pk_len()];
        let (h_dsa, _) = m
            .ml_dsa_keygen(MlDsaParam::MlDsa44, &mut dsa_vk)
            .expect("ml-dsa-44 keygen");
        let mut bad_dsa_sig = alloc::vec![0x88u8; MlDsaParam::MlDsa44.sig_len() - 1];
        assert_eq!(
            m.ml_dsa_sign(h_dsa, b"msg", &[], &mut bad_dsa_sig),
            Err(Error::InvalidLength {
                expected: MlDsaParam::MlDsa44.sig_len(),
                actual: MlDsaParam::MlDsa44.sig_len() - 1,
            })
        );
        assert!(bad_dsa_sig.iter().all(|&b| b == 0x88));

        let mut dsa_sig = alloc::vec![0x99u8; MlDsaParam::MlDsa44.sig_len()];
        assert_eq!(
            m.ml_dsa_sign(h_hmac, b"msg", &[], &mut dsa_sig),
            Err(Error::PolicyViolation)
        );
        assert_eq!(
            m.ml_dsa_sign(h_dsa, b"msg", &long_ctx, &mut dsa_sig),
            Err(Error::ContextTooLong {
                max: 255,
                actual: 256,
            })
        );
        assert!(dsa_sig.iter().all(|&b| b == 0x99));
        // Exact 255-byte context succeeds on sign & verify; 256-byte context rejected on verify.
        m.ml_dsa_sign(h_dsa, b"msg", &max_ctx, &mut dsa_sig)
            .expect("255B ctx ml-dsa sign");
        m.ml_dsa_verify(MlDsaParam::MlDsa44, &dsa_vk, b"msg", &max_ctx, &dsa_sig)
            .expect("255B ctx ml-dsa verify");
        assert_eq!(
            m.ml_dsa_verify(MlDsaParam::MlDsa44, &dsa_vk, b"msg", &long_ctx, &dsa_sig),
            Err(Error::ContextTooLong {
                max: 255,
                actual: 256,
            })
        );
        assert_eq!(
            m.ml_dsa_verify(MlDsaParam::MlDsa44, &dsa_vk[..10], b"msg", &[], &dsa_sig),
            Err(Error::InvalidLength {
                expected: MlDsaParam::MlDsa44.pk_len(),
                actual: 10,
            })
        );
        assert_eq!(
            m.ml_dsa_verify(MlDsaParam::MlDsa44, &dsa_vk, b"msg", &[], &dsa_sig[..10]),
            Err(Error::InvalidLength {
                expected: MlDsaParam::MlDsa44.sig_len(),
                actual: 10,
            })
        );

        // 2. SLH-DSA error paths: buffer length mismatch, PolicyViolation (wrong handle & full
        //    table), and ContextTooLong (>255 B) on both sign & verify.
        let mut bad_slh_vk = alloc::vec![0x66u8; SlhDsaParam::Shake128f.pk_len() + 1];
        assert_eq!(
            m.slh_dsa_keygen(SlhDsaParam::Shake128f, &mut bad_slh_vk),
            Err(Error::InvalidLength {
                expected: SlhDsaParam::Shake128f.pk_len(),
                actual: SlhDsaParam::Shake128f.pk_len() + 1,
            })
        );
        assert!(bad_slh_vk.iter().all(|&b| b == 0x66));

        let mut slh_vk = alloc::vec![0u8; SlhDsaParam::Shake128f.pk_len()];
        let (h_slh, _) = m
            .slh_dsa_keygen(SlhDsaParam::Shake128f, &mut slh_vk)
            .expect("slh-dsa-128f keygen");
        // Handle table is now full (3/3: h_hmac, h_dsa, h_slh).
        assert_eq!(m.show_status().active_handles, 3);
        assert_eq!(
            m.ml_dsa_keygen(MlDsaParam::MlDsa44, &mut dsa_vk),
            Err(Error::PolicyViolation)
        );
        assert_eq!(
            m.slh_dsa_keygen(SlhDsaParam::Shake128f, &mut slh_vk),
            Err(Error::PolicyViolation)
        );

        let mut bad_slh_sig = alloc::vec![0x55u8; SlhDsaParam::Shake128f.sig_len() - 1];
        assert_eq!(
            m.slh_dsa_sign(h_slh, b"msg", &[], &mut bad_slh_sig),
            Err(Error::InvalidLength {
                expected: SlhDsaParam::Shake128f.sig_len(),
                actual: SlhDsaParam::Shake128f.sig_len() - 1,
            })
        );
        assert!(bad_slh_sig.iter().all(|&b| b == 0x55));

        let mut slh_sig = alloc::vec![0x44u8; SlhDsaParam::Shake128f.sig_len()];
        assert_eq!(
            m.slh_dsa_sign(h_dsa, b"msg", &[], &mut slh_sig),
            Err(Error::PolicyViolation)
        );
        assert_eq!(
            m.slh_dsa_sign(h_slh, b"msg", &long_ctx, &mut slh_sig),
            Err(Error::ContextTooLong {
                max: 255,
                actual: 256,
            })
        );
        assert!(slh_sig.iter().all(|&b| b == 0x44));
        assert_eq!(
            m.slh_dsa_verify(SlhDsaParam::Shake128f, &slh_vk, b"msg", &long_ctx, &slh_sig),
            Err(Error::ContextTooLong {
                max: 255,
                actual: 256,
            })
        );
        assert_eq!(
            m.slh_dsa_verify(SlhDsaParam::Shake128f, &slh_vk[..8], b"msg", &[], &slh_sig),
            Err(Error::InvalidLength {
                expected: SlhDsaParam::Shake128f.pk_len(),
                actual: 8,
            })
        );
        assert_eq!(
            m.slh_dsa_verify(SlhDsaParam::Shake128f, &slh_vk, b"msg", &[], &slh_sig[..16]),
            Err(Error::InvalidLength {
                expected: SlhDsaParam::Shake128f.sig_len(),
                actual: 16,
            })
        );

        assert_eq!(m.show_status().state, FipsModuleState::OperationalApproved);
        assert_eq!(m.show_status().active_handles, 3);
        m.hmac_sha256_verify(h_hmac, b"sig-alive", &tag_ref)
            .expect("hmac handle still valid after signature service error paths");
    }
}
