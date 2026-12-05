//! Boundary interface traits and configuration for [`crate::FipsModule`].

use quantaegis_core::{Error, Result};

/// Default maximum number of concurrently active opaque key handles in a [`crate::FipsModule`].
pub const DEFAULT_MAX_HANDLES: usize = 64;

/// Hard upper bound on configurable handle-table capacity.
pub const MAX_ALLOWED_HANDLES: usize = 4_096;

/// Default periodic self-test interval in approved service invocations (`CMVP IG 10.3.E`).
pub const DEFAULT_PERIODIC_SELF_TEST_INTERVAL: u64 = 10_000;

/// Required security strength (in bits) requested from the validated parent root RBGC
/// (`SP 800-90C §§7.2.1.2, 7.2.3.2.1, 7.3.3` / `CMVP IG D.U Case 4`).
pub const REQUIRED_PARENT_SECURITY_STRENGTH_BITS: u16 = 256;

/// Software integrity verification hook (`FIPS 140-3 AS05.05` / `CMVP IG 10.2.A`).
///
/// Invoked strictly **after** `HmacSha256::self_test()` succeeds during pre-operational,
/// on-demand, and periodic self-tests. In Phase 3 (`quantaegis-fips-cdylib`), the Linux `x86_64`
/// boundary implements this via `dladdr` + loaded-ELF identity verification + file-based
/// `HMAC-SHA-256` verification.
pub trait IntegrityVerifier {
    /// Verifies the cryptographic module binary's integrity.
    ///
    /// Returns `Ok(())` on exact HMAC match and `Err(Error::SelfTestFailed)` on any mismatch or
    /// identity verification failure.
    fn verify_integrity(&mut self) -> Result<()>;
}

/// External validated parent root RBGC seed source (`CMVP IG D.U Case 4`).
///
/// The module draws **48 bytes** (384 bits) on initialization and **32 bytes** (256 bits) on
/// reseed directly from the validated parent root RBGC's `Generate` interface on the same physical
/// platform, explicitly requesting [`REQUIRED_PARENT_SECURITY_STRENGTH_BITS`] (256-bit security
/// strength). Every retrieved seed buffer is treated as an SSP input, consumed once, and
/// immediately zeroized.
///
/// # Contract for Implementors
/// - MUST request at least `requested_security_strength_bits` (256 bits) from the validated parent
///   root RBGC's `Generate` interface and return `Err(_)` if the parent operates below that
///   strength.
/// - MUST fill the entire `dest` slice and return `Ok(dest.len())`. Returning any byte count
///   different from `dest.len()` or returning `Err(_)` is treated as a fatal parent-RBG failure
///   that wipes all SSPs and permanently latches [`crate::FipsModuleState::ErrorState`].
pub trait ParentRbgSource {
    /// Fills all of `dest` (`48` bytes for initialization or `32` bytes for reseed) with fresh
    /// output from the validated parent root RBGC at `requested_security_strength_bits` security
    /// strength, returning the exact number of bytes written (`dest.len()`).
    fn fill_seed(
        &mut self,
        dest: &mut [u8],
        requested_security_strength_bits: u16,
    ) -> Result<usize>;

    /// Releases any persistent parent RBGC session/descriptors held by this source.
    ///
    /// Invoked on [`crate::FipsModule::zeroize_all`], fail-closed error transitions, and module
    /// [`Drop`] so persistent parent transforms (e.g., Linux `AF_ALG` sockets) are closed cleanly
    /// on zeroization or error teardown and re-established on explicit re-initialization.
    ///
    /// # Contract for Implementors
    /// - MUST be idempotent (calling `reset_parent()` repeatedly is safe).
    /// - MUST NOT panic (it is invoked inside `Drop` paths and fail-closed guards).
    fn reset_parent(&mut self) {}
}

/// Configuration for [`crate::FipsModule`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FipsConfig {
    /// Maximum number of concurrent opaque SSP key handles (`1..=4096`).
    pub max_handles: usize,
    /// Mandatory non-zero periodic self-test interval in approved service entries.
    ///
    /// While `CMVP IG 10.3.E` mandates automatic periodic scheduling at Security Levels 3 and 4
    /// (and accepts operator-invoked self-test services or module restart at Levels 1 and 2), this
    /// crate enforces mandatory automatic operation-count periodic self-testing unconditionally as
    /// defense-in-depth module policy (in addition to exposing [`crate::FipsModule::perform_self_test`]).
    ///
    /// The counter increments on approved service entry (before input validation). Once
    /// `periodic_self_test_interval` approved service entries have occurred, the next service
    /// entry executes the periodic self-test **before** running the service:
    /// 1. `HmacSha256::self_test()` (256-bit + 131-byte key CAST)
    /// 2. `IntegrityVerifier::verify_integrity()`
    /// 3. `Sha256::self_test()`, FIPS 202 CAST (`SHA3-256`/`512`, `SHAKE128`/`256`), and
    ///    disposable `HmacDrbgSha256::self_test()`
    /// 4. Re-execution of every previously activated PQC conditional CAST
    ///
    /// On pass, operational DRBG state and active handles are preserved; on any failure or panic
    /// unwind, all output is inhibited, all SSPs are zeroized, and the module instance permanently
    /// enters [`crate::FipsModuleState::ErrorState`].
    pub periodic_self_test_interval: u64,
}

impl FipsConfig {
    /// Validates configuration invariants.
    pub const fn validate(&self) -> Result<()> {
        if self.max_handles == 0 || self.max_handles > MAX_ALLOWED_HANDLES {
            return Err(Error::DrbgInvalidRequest);
        }
        if self.periodic_self_test_interval == 0 {
            return Err(Error::DrbgInvalidRequest);
        }
        Ok(())
    }
}

impl Default for FipsConfig {
    #[inline]
    fn default() -> Self {
        Self {
            max_handles: DEFAULT_MAX_HANDLES,
            periodic_self_test_interval: DEFAULT_PERIODIC_SELF_TEST_INTERVAL,
        }
    }
}
