//! FIPS 140-3 Level 1 cryptographic module shared-library boundary (`libquantaegis_fips.so`).
//!
//! Wraps [`quantaegis_fips::FipsModule`] inside a concrete Linux `x86_64` LP64 GNU dynamic-library
//! boundary with:
//! - Post-link ELF64 `HMAC-SHA-256` software integrity verification (`.quantaegis_fips_hmac`)
//! - Linux `AF_ALG` (`drbg_nopr_hmac_sha256`) IG D.U Case 4 parent root RBGC adapter (or opt-in
//!   `dev-os-getrandom` non-submission development/CI profile)
//! - Process-wide singleton lifecycle with dual `MADV_WIPEONFORK` + PID pre-lock `fork()` guard,
//!   process-lifetime `-Wl,-z,nodelete` residency, and wipe-before-publish terminal `ErrorState`
//!   lockout
//! - Strict 26-symbol C11 ABI (`include/quantaegis_fips.h`)

mod c_api;
mod integrity;
mod parent_rbg;
mod state;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64"
))]
mod sys_linux;

pub use c_api::*;
pub use integrity::{
    BLOB_FLAG_DEV_OS_GETRANDOM, EXPECTED_BLOB_FLAGS, FipsIntegrityBlob, INTEGRITY_BLOB_MAGIC,
    INTEGRITY_BLOB_SIZE, INTEGRITY_BLOB_VERSION, UNSEALED_HMAC_SENTINEL,
};
pub use state::{BOUNDARY_RBG_PROFILE, IS_FIPS_SUBMISSION_BUILD};
