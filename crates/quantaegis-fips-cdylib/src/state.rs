//! Process-wide FIPS 140-3 module singleton, dual `MADV_WIPEONFORK` + PID pre-lock `fork()` guard,
//! and wipe-before-publish poison lockout.
//!
//! # Key Safety & Compliance Invariants
//! 1. **Pre-Lock Dual Fork Guard (`MADV_WIPEONFORK` + `INIT_PID`)**:
//!    - On Linux `x86_64` LP64 GNU, a dedicated 4 KiB `MADV_WIPEONFORK` anonymous page holds a
//!      64-bit sentinel published BEFORE `INIT_PID` is claimed. Every entry point (including
//!      `show_status()`) checks BOTH the `MADV_WIPEONFORK` sentinel AND `INIT_PID == current_pid()`
//!      **before** touching `MODULE.lock()`. Even a child forked into a new `CLONE_NEWPID`
//!      namespace (where both parent and child observe PID `1`) immediately sees a zeroed guard
//!      page and returns [`BoundaryError::ForkDetected`] without risking deadlock or reusing
//!      inherited DRBG/handle state.
//!    - Pre-init `fork()` (before any thread has initialized or claimed the module) remains clean:
//!      neither parent nor child has claimed `FORK_GUARD_ADDR`/`INIT_PID`, so the child can
//!      independently initialize its own module.
//! 2. **Deadlock-Free Loader Introspection**:
//!    - `init_module()` calls [`crate::integrity::prepare_loader_snapshot`] strictly **outside**
//!      `MODULE.lock()`, eliminating AB-BA lock-order inversions with glibc's `_dl_load_lock`.
//! 3. **Process-Lifetime Residency (`-Wl,-z,nodelete`)**:
//!    - Linked with `-Wl,-z,nodelete` (`DF_1_NODELETE`) on Linux so `dlclose` cannot unmap active
//!      SSPs or bypass irreversible `ErrorState` lockout by unloading and reloading the DSO.
//! 4. **Wipe-Before-Publish Poison & Panic Lockout**:
//!    - On any panic unwind inside the lock, mutex poison recovery, or core `ErrorState`, `*guard`
//!      is overwritten with `ModuleSlot::PermanentError` (invoking `FipsModule::drop` to zeroize
//!      handles, DRBG, and parent RBGC descriptors) **BEFORE** setting `LOCKED_ERROR = true`.
//! 5. **IG 2.4.C Explicit Indicator Integrity**:
//!    - Non-submission builds (`dev-os-getrandom` or non-Linux stubs) ALWAYS report
//!      `approved_mode = false` and `fips_submission_build = false`.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64"
))]
use std::sync::atomic::{AtomicU64, AtomicUsize};

use quantaegis_core::Error;
use quantaegis_fips::{
    FipsConfig, FipsModule, FipsModuleState, MODULE_NAME, MODULE_VERSION, ModuleStatus,
    RBG_PROFILE, TARGET_SECURITY_LEVEL,
};

use crate::integrity::{PlatformIntegrityVerifier, prepare_loader_snapshot};
use crate::parent_rbg::PlatformParentRbg;

/// `true` ONLY for the production Linux `x86_64` LP64 GNU IG D.U Case 4 `AF_ALG` build.
pub const IS_FIPS_SUBMISSION_BUILD: bool = cfg!(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64",
    not(feature = "dev-os-getrandom")
));

/// Human-readable RBG profile string reported by `show_version()`.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64",
    not(feature = "dev-os-getrandom")
))]
pub const BOUNDARY_RBG_PROFILE: &str = RBG_PROFILE;

/// Human-readable RBG profile string reported by `show_version()` (`dev-os-getrandom`).
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64",
    feature = "dev-os-getrandom"
))]
pub const BOUNDARY_RBG_PROFILE: &str = "DEV-ONLY-OS-GETRANDOM (NON-FIPS-SUBMISSION)";

/// Human-readable RBG profile string reported by `show_version()` (non-target stub).
#[cfg(not(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64"
)))]
pub const BOUNDARY_RBG_PROFILE: &str = "UNSUPPORTED-PLATFORM-STUB (FAIL-CLOSED)";

/// Compile-time check that version strings fit cleanly into the C ABI fixed char buffers.
const _: () = assert!(MODULE_NAME.len() < 64);
const _: () = assert!(MODULE_VERSION.len() < 32);
const _: () = assert!(BOUNDARY_RBG_PROFILE.len() < 96);
const _: () = assert!(RBG_PROFILE.len() < 96);

/// Internal error enum bridging boundary checks and core `quantaegis-fips` errors.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum BoundaryError {
    /// Underlying FIPS core error.
    Fips(Error),
    /// Process `fork()` / `clone()` detected (`MADV_WIPEONFORK` zeroed or PID changed).
    ForkDetected,
    /// Invalid pointer / misalignment / overlapping buffer / unsupported parameter over C ABI.
    InvalidArg,
    /// Fallible heap allocation failed while staging a C ABI output buffer.
    AllocFailed,
}

impl From<Error> for BoundaryError {
    #[inline]
    fn from(err: Error) -> Self {
        Self::Fips(err)
    }
}

pub(crate) type BoundaryResult<T> = core::result::Result<T, BoundaryError>;

/// Static module version snapshot (100% lock-free).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct StaticVersionInfo {
    pub(crate) security_level: u8,
    pub(crate) fips_submission_build: bool,
    pub(crate) name: &'static str,
    pub(crate) version: &'static str,
    pub(crate) rbg_profile: &'static str,
}

/// Returns static module version metadata without touching any lock or PID state.
#[inline]
pub(crate) const fn static_version_info() -> StaticVersionInfo {
    let _ = RBG_PROFILE;
    StaticVersionInfo {
        security_level: TARGET_SECURITY_LEVEL,
        fips_submission_build: IS_FIPS_SUBMISSION_BUILD,
        name: MODULE_NAME,
        version: MODULE_VERSION,
        rbg_profile: BOUNDARY_RBG_PROFILE,
    }
}

// Singleton static held behind `MODULE`; boxing `Active` adds indirection with no memory gain.
#[allow(clippy::large_enum_variant)]
enum ModuleSlot {
    Uninitialized,
    ZeroizedBeforeInit,
    Active(FipsModule<PlatformIntegrityVerifier, PlatformParentRbg>),
    PermanentError,
}

static INIT_PID: AtomicI32 = AtomicI32::new(0);
static LOCKED_ERROR: AtomicBool = AtomicBool::new(false);
static MODULE: Mutex<ModuleSlot> = Mutex::new(ModuleSlot::Uninitialized);

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64"
))]
const FORK_GUARD_SENTINEL: u64 = 0x5141_4547_4953_4649; // "QAEGISFI"

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64"
))]
static FORK_GUARD_ADDR: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn current_pid() -> i32 {
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu",
        target_pointer_width = "64"
    ))]
    {
        crate::sys_linux::current_pid()
    }
    #[cfg(not(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu",
        target_pointer_width = "64"
    )))]
    {
        i32::try_from(std::process::id()).unwrap_or(-1)
    }
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64"
))]
fn check_wipeonfork_readonly() -> Option<bool> {
    let addr = FORK_GUARD_ADDR.load(Ordering::Acquire);
    if addr == 0 {
        return None;
    }
    // SAFETY: `addr` points to the 8-byte-aligned 4 KiB anonymous `MADV_WIPEONFORK` page
    // allocated for process lifetime (`-Wl,-z,nodelete`).
    let val = unsafe { &*(addr as *const AtomicU64) }.load(Ordering::Acquire);
    Some(val == FORK_GUARD_SENTINEL)
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64"
))]
fn ensure_wipeonfork_guard() -> BoundaryResult<()> {
    if let Some(intact) = check_wipeonfork_readonly() {
        return if intact {
            Ok(())
        } else {
            Err(BoundaryError::ForkDetected)
        };
    }

    let page = crate::sys_linux::alloc_wipeonfork_page()
        .map_err(|_| BoundaryError::Fips(Error::SelfTestFailed))?;
    // SAFETY: `page` is a freshly mapped 4 KiB page-aligned anonymous buffer.
    unsafe { &*page }.store(FORK_GUARD_SENTINEL, Ordering::Release);

    match FORK_GUARD_ADDR.compare_exchange(0, page as usize, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Ok(()),
        Err(existing) => {
            // Another thread published the guard page first; free our unused page and verify theirs.
            crate::sys_linux::munmap_page(page);
            if existing == 0 {
                return Err(BoundaryError::ForkDetected);
            }
            // SAFETY: `existing` is the published 4 KiB `MADV_WIPEONFORK` guard page.
            let val = unsafe { &*(existing as *const AtomicU64) }.load(Ordering::Acquire);
            if val == FORK_GUARD_SENTINEL {
                Ok(())
            } else {
                Err(BoundaryError::ForkDetected)
            }
        }
    }
}

#[cfg(not(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64"
)))]
fn check_wipeonfork_readonly() -> Option<bool> {
    None
}

#[cfg(not(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64"
)))]
#[allow(clippy::unnecessary_wraps)]
fn ensure_wipeonfork_guard() -> BoundaryResult<()> {
    Ok(())
}

/// Pre-lock dual fork guard (`MADV_WIPEONFORK` + `INIT_PID`) executed BEFORE any path can touch
/// `MODULE.lock()`.
fn check_or_claim_pid_before_lock() -> BoundaryResult<()> {
    let cur = current_pid();
    if cur <= 0 {
        return Err(BoundaryError::ForkDetected);
    }
    ensure_wipeonfork_guard()?;

    let observed = INIT_PID.load(Ordering::Acquire);
    if observed == cur {
        return Ok(());
    }
    if observed != 0 {
        return Err(BoundaryError::ForkDetected);
    }
    match INIT_PID.compare_exchange(0, cur, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Ok(()),
        Err(other) if other == cur => Ok(()),
        Err(_) => Err(BoundaryError::ForkDetected),
    }
}

enum PidReadOnly {
    Unclaimed,
    Current,
    ForkDetected,
}

fn check_pid_readonly() -> PidReadOnly {
    let cur = current_pid();
    if cur <= 0 {
        return PidReadOnly::ForkDetected;
    }
    if let Some(false) = check_wipeonfork_readonly() {
        return PidReadOnly::ForkDetected;
    }
    let owner = INIT_PID.load(Ordering::Acquire);
    if owner == 0 {
        PidReadOnly::Unclaimed
    } else if owner == cur {
        PidReadOnly::Current
    } else {
        PidReadOnly::ForkDetected
    }
}

/// Acquires the singleton mutex with pre-lock fork checking, poison wipe-before-publish recovery,
/// and inside-lock `catch_unwind` fail-closed lockout.
fn with_slot<T, F>(f: F) -> BoundaryResult<T>
where
    F: FnOnce(&mut ModuleSlot) -> BoundaryResult<T>,
{
    check_or_claim_pid_before_lock()?;
    if LOCKED_ERROR.load(Ordering::Acquire) {
        return Err(BoundaryError::Fips(Error::ModuleInErrorState));
    }

    let mut guard = match MODULE.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            let mut inner = poisoned.into_inner();
            // Wipe all SSPs FIRST (triggers `FipsModule::drop`), THEN publish terminal lockout.
            *inner = ModuleSlot::PermanentError;
            LOCKED_ERROR.store(true, Ordering::Release);
            drop(inner);
            return Err(BoundaryError::Fips(Error::ModuleInErrorState));
        }
    };

    if LOCKED_ERROR.load(Ordering::Acquire) || matches!(*guard, ModuleSlot::PermanentError) {
        *guard = ModuleSlot::PermanentError;
        LOCKED_ERROR.store(true, Ordering::Release);
        return Err(BoundaryError::Fips(Error::ModuleInErrorState));
    }

    let outcome = catch_unwind(AssertUnwindSafe(|| f(&mut guard)));
    match outcome {
        Ok(res) => {
            let entered_error = matches!(&*guard, ModuleSlot::PermanentError)
                || matches!(
                    &*guard,
                    ModuleSlot::Active(m) if m.show_status().state == FipsModuleState::ErrorState
                );
            if entered_error {
                // Wipe all SSPs FIRST (drops active module), THEN publish LOCKED_ERROR.
                *guard = ModuleSlot::PermanentError;
                LOCKED_ERROR.store(true, Ordering::Release);
            }
            res
        }
        Err(_panic_payload) => {
            *guard = ModuleSlot::PermanentError;
            LOCKED_ERROR.store(true, Ordering::Release);
            Err(BoundaryError::Fips(Error::ModuleInErrorState))
        }
    }
}

/// Initializes (or re-initializes after explicit zeroization) the process-wide FIPS module.
///
/// Captures immutable glibc loader metadata strictly **outside** `MODULE.lock()` before entering
/// the singleton critical section so integrity verification never nests `MODULE` inside or around
/// glibc's `_dl_load_lock`.
pub(crate) fn init_module() -> BoundaryResult<()> {
    check_or_claim_pid_before_lock()?;
    if LOCKED_ERROR.load(Ordering::Acquire) {
        return Err(BoundaryError::Fips(Error::ModuleInErrorState));
    }
    // Capture `dl_iterate_phdr` + `dladdr` OUTSIDE `MODULE.lock()` (any failure still flows into
    // `FipsModule::init()` which latches `ErrorState` cleanly under `MODULE.lock()`).
    let _ = prepare_loader_snapshot();

    with_slot(|slot| {
        match slot {
            ModuleSlot::PermanentError => {
                return Err(BoundaryError::Fips(Error::ModuleInErrorState));
            }
            ModuleSlot::Uninitialized | ModuleSlot::ZeroizedBeforeInit => {
                let module = FipsModule::new(
                    PlatformIntegrityVerifier::default(),
                    PlatformParentRbg::default(),
                    FipsConfig::default(),
                )
                .map_err(|err| {
                    *slot = ModuleSlot::PermanentError;
                    BoundaryError::Fips(err)
                })?;
                *slot = ModuleSlot::Active(module);
            }
            ModuleSlot::Active(_) => {}
        }

        let ModuleSlot::Active(module) = slot else {
            return Err(BoundaryError::Fips(Error::ModuleInErrorState));
        };
        module.init().map_err(BoundaryError::Fips)
    })
}

/// Zeroizes all module-owned SSPs, resets persistent parent RBGC descriptors, and transitions to
/// `Zeroized` (or remains permanently locked if already in `ErrorState`).
pub(crate) fn zeroize_module() -> BoundaryResult<()> {
    with_slot(|slot| match slot {
        ModuleSlot::PermanentError => Err(BoundaryError::Fips(Error::ModuleInErrorState)),
        ModuleSlot::Uninitialized | ModuleSlot::ZeroizedBeforeInit => {
            *slot = ModuleSlot::ZeroizedBeforeInit;
            Ok(())
        }
        ModuleSlot::Active(module) => module.zeroize_all().map_err(BoundaryError::Fips),
    })
}

/// Executes an operation requiring an active [`FipsModule`] instance.
///
/// If the module has not been initialized yet (or was zeroized before init), returns
/// `Err(BoundaryError::Fips(Error::SelfTestFailed))` without locking the module into `ErrorState`.
pub(crate) fn with_active_module<T, F>(f: F) -> BoundaryResult<T>
where
    F: FnOnce(&mut FipsModule<PlatformIntegrityVerifier, PlatformParentRbg>) -> BoundaryResult<T>,
{
    with_slot(|slot| match slot {
        ModuleSlot::PermanentError => Err(BoundaryError::Fips(Error::ModuleInErrorState)),
        ModuleSlot::Uninitialized | ModuleSlot::ZeroizedBeforeInit => {
            Err(BoundaryError::Fips(Error::SelfTestFailed))
        }
        ModuleSlot::Active(module) => f(module),
    })
}

/// Invokes `commit` with the current module status while still holding `MODULE` (or immediately
/// on lock-free fast paths for pre-init, fork detection, and terminal `ErrorState`), preventing
/// concurrent zeroization/error transitions between reading status and writing the C output struct.
///
/// Enforces IG 2.4.C: `approved_mode` is `true` ONLY when `state == OperationalApproved` AND
/// `IS_FIPS_SUBMISSION_BUILD == true`.
pub(crate) fn show_status_with<F>(commit: F) -> BoundaryResult<()>
where
    F: FnOnce(ModuleStatus),
{
    match check_pid_readonly() {
        PidReadOnly::Unclaimed => {
            commit(ModuleStatus {
                state: FipsModuleState::Uninitialized,
                approved_mode: false,
                active_handles: 0,
            });
            return Ok(());
        }
        PidReadOnly::ForkDetected => return Err(BoundaryError::ForkDetected),
        PidReadOnly::Current => {}
    }

    if LOCKED_ERROR.load(Ordering::Acquire) {
        commit(ModuleStatus {
            state: FipsModuleState::ErrorState,
            approved_mode: false,
            active_handles: 0,
        });
        return Ok(());
    }

    let mut guard = match MODULE.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            let mut inner = poisoned.into_inner();
            *inner = ModuleSlot::PermanentError;
            LOCKED_ERROR.store(true, Ordering::Release);
            commit(ModuleStatus {
                state: FipsModuleState::ErrorState,
                approved_mode: false,
                active_handles: 0,
            });
            drop(inner);
            return Ok(());
        }
    };

    if LOCKED_ERROR.load(Ordering::Acquire) {
        *guard = ModuleSlot::PermanentError;
        commit(ModuleStatus {
            state: FipsModuleState::ErrorState,
            approved_mode: false,
            active_handles: 0,
        });
        return Ok(());
    }

    let mut status = match &*guard {
        ModuleSlot::Uninitialized => ModuleStatus {
            state: FipsModuleState::Uninitialized,
            approved_mode: false,
            active_handles: 0,
        },
        ModuleSlot::ZeroizedBeforeInit => ModuleStatus {
            state: FipsModuleState::Zeroized,
            approved_mode: false,
            active_handles: 0,
        },
        ModuleSlot::PermanentError => ModuleStatus {
            state: FipsModuleState::ErrorState,
            approved_mode: false,
            active_handles: 0,
        },
        ModuleSlot::Active(module) => module.show_status(),
    };
    status.approved_mode = status.approved_mode && IS_FIPS_SUBMISSION_BUILD;
    commit(status);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(
        miri,
        ignore = "exercises raw Linux SYS_getpid syscall; covered by native Linux CI"
    )]
    fn static_version_and_pre_init_status_work_without_locking() {
        let ver = static_version_info();
        assert_eq!(ver.security_level, 1);
        assert_eq!(ver.name, MODULE_NAME);
        assert_eq!(ver.version, MODULE_VERSION);
        assert_ne!(ver.rbg_profile, "");

        let mut observed = None;
        let status = show_status_with(|st| observed = Some(st));
        assert!(status.is_ok());
        assert_eq!(
            observed,
            Some(ModuleStatus {
                state: FipsModuleState::Uninitialized,
                approved_mode: false,
                active_handles: 0,
            })
        );
    }
}
