//! IG D.U Case 4 parent root RBGC seed adapters for `quantaegis-fips-cdylib`.
//!
//! - **Production profile (`default = []`, Linux `x86_64` LP64 GNU)**: [`AfAlgParentRbg`] binds a
//!   single persistent Linux kernel `AF_ALG` `"rng"` / `"drbg_nopr_hmac_sha256"` session after
//!   verifying `/proc/sys/crypto/fips_enabled == "1"` via verified `procfs` (`fstatfs` +
//!   `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV)`) read through EOF and
//!   executing the mandatory zero-length `setsockopt(SOL_ALG, ALG_SET_KEY, NULL, 0)` reset
//!   (`crypto_rng_reset(tfm, NULL, 0)`).
//! - **Non-submission development/CI profile (`feature = "dev-os-getrandom"`, Linux `x86_64` LP64
//!   GNU)**: [`DevOsGetrandomRbg`] draws seed bytes from Linux `SYS_getrandom`. Never approved for
//!   CMVP submission (`approved_mode = 0`, `fips_submission_build = 0`).
//! - **Non-Linux / non-LP64-x86_64-gnu targets**: fail-closed stub returning
//!   [`Error::PolicyViolation`].

use quantaegis_core::{Error, Result};
use quantaegis_fips::REQUIRED_PARENT_SECURITY_STRENGTH_BITS;

/// Maximum single-read seed length matching Linux `crypto/algif_rng.c` (`MAXSIZE = 128`).
pub(crate) const MAX_PARENT_READ_BYTES: usize = 128;

/// Platform-selected parent RBGC source type.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64",
    not(feature = "dev-os-getrandom")
))]
pub(crate) type PlatformParentRbg = linux_af_alg::AfAlgParentRbg;

/// Platform-selected parent RBGC source type (`dev-os-getrandom` non-submission profile).
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64",
    feature = "dev-os-getrandom"
))]
pub(crate) type PlatformParentRbg = linux_dev_getrandom::DevOsGetrandomRbg;

/// Platform-selected parent RBGC source type (non-target fail-closed stub).
#[cfg(not(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64"
)))]
pub(crate) type PlatformParentRbg = UnsupportedPlatformParentRbg;

fn validate_seed_request(dest: &[u8], requested_security_strength_bits: u16) -> Result<()> {
    if requested_security_strength_bits != REQUIRED_PARENT_SECURITY_STRENGTH_BITS {
        return Err(Error::EntropyHealthCheckFailed);
    }
    if dest.is_empty() || dest.len() > MAX_PARENT_READ_BYTES {
        return Err(Error::DrbgInvalidRequest);
    }
    Ok(())
}

/// Parses the complete EOF-read `/proc/sys/crypto/fips_enabled` content, accepting ONLY `"1"`
/// (with optional trailing `\n` / `\r\n`).
#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu",
        target_pointer_width = "64",
        not(feature = "dev-os-getrandom")
    )
))]
pub(crate) fn is_fips_enabled_proc_value(bytes: &[u8]) -> bool {
    let mut end = bytes.len();
    while end > 0 && matches!(bytes[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
    &bytes[..end] == b"1"
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64",
    not(feature = "dev-os-getrandom")
))]
mod linux_af_alg {
    use quantaegis_core::{Error, Result, Zeroize};
    use quantaegis_fips::ParentRbgSource;

    use super::{is_fips_enabled_proc_value, validate_seed_request};
    use crate::sys_linux::{OwnedFd, af_alg_open_rng, open_verified_proc_entry, read_retry_eintr};

    /// Kernel `AF_ALG` `"rng"` transform name for SP 800-90A HMAC_DRBG(SHA-256) at 256-bit strength.
    const AF_ALG_DRBG_NAME: &[u8] = b"drbg_nopr_hmac_sha256";

    struct AfAlgSession {
        // Declared in drop order: close `op_fd` first, then `tfm_fd`.
        op_fd: OwnedFd,
        _tfm_fd: OwnedFd,
    }

    /// Persistent single-parent Linux `AF_ALG` IG D.U Case 4 parent RBGC adapter.
    #[derive(Default)]
    pub(crate) struct AfAlgParentRbg {
        session: Option<AfAlgSession>,
    }

    impl AfAlgParentRbg {
        /// Opens `sys/crypto/fips_enabled` strictly beneath verified `procfs` (no symlinks, no
        /// bind-mount crossings) and validates the full value through EOF.
        fn verify_kernel_fips_mode(&mut self) -> Result<()> {
            let fd = open_verified_proc_entry(b"sys/crypto/fips_enabled\0").map_err(|_| {
                self.reset_parent();
                Error::EntropyHealthCheckFailed
            })?;
            let mut buf = [0u8; 16];
            let mut total = 0usize;
            loop {
                if total == buf.len() {
                    // Unexpectedly long value before EOF.
                    self.reset_parent();
                    return Err(Error::EntropyHealthCheckFailed);
                }
                let n = read_retry_eintr(&fd, &mut buf[total..]).map_err(|_| {
                    self.reset_parent();
                    Error::EntropyHealthCheckFailed
                })?;
                if n == 0 {
                    break;
                }
                total += n;
            }
            if !is_fips_enabled_proc_value(&buf[..total]) {
                self.reset_parent();
                return Err(Error::EntropyHealthCheckFailed);
            }
            Ok(())
        }
    }

    impl ParentRbgSource for AfAlgParentRbg {
        fn fill_seed(
            &mut self,
            dest: &mut [u8],
            requested_security_strength_bits: u16,
        ) -> Result<usize> {
            validate_seed_request(dest, requested_security_strength_bits)?;
            self.verify_kernel_fips_mode()?;

            if self.session.is_none() {
                let (tfm_fd, op_fd) = af_alg_open_rng(AF_ALG_DRBG_NAME)
                    .map_err(|_| Error::EntropyHealthCheckFailed)?;
                self.session = Some(AfAlgSession {
                    op_fd,
                    _tfm_fd: tfm_fd,
                });
            }

            let read_res = match self.session.as_ref() {
                Some(sess) => read_retry_eintr(&sess.op_fd, dest),
                None => Err(5),
            };
            match read_res {
                Ok(n) if n == dest.len() => Ok(n),
                _ => {
                    dest.zeroize();
                    self.reset_parent();
                    Err(Error::EntropyHealthCheckFailed)
                }
            }
        }

        fn reset_parent(&mut self) {
            self.session = None;
        }
    }
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64",
    feature = "dev-os-getrandom"
))]
mod linux_dev_getrandom {
    use quantaegis_core::{Error, Result, Zeroize};
    use quantaegis_fips::ParentRbgSource;

    use super::validate_seed_request;
    use crate::sys_linux::getrandom_exact;

    /// Non-submission development/CI parent RBG backed by Linux `SYS_getrandom`.
    #[derive(Default)]
    pub(crate) struct DevOsGetrandomRbg;

    impl ParentRbgSource for DevOsGetrandomRbg {
        fn fill_seed(
            &mut self,
            dest: &mut [u8],
            requested_security_strength_bits: u16,
        ) -> Result<usize> {
            validate_seed_request(dest, requested_security_strength_bits)?;
            if getrandom_exact(dest).is_err() {
                dest.zeroize();
                return Err(Error::EntropyHealthCheckFailed);
            }
            Ok(dest.len())
        }

        fn reset_parent(&mut self) {}
    }
}

/// Fail-closed parent RBGC stub for non-target platforms (Windows/macOS/x32).
#[cfg(not(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64"
)))]
#[derive(Default)]
pub(crate) struct UnsupportedPlatformParentRbg;

#[cfg(not(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64"
)))]
impl quantaegis_fips::ParentRbgSource for UnsupportedPlatformParentRbg {
    fn fill_seed(
        &mut self,
        dest: &mut [u8],
        requested_security_strength_bits: u16,
    ) -> Result<usize> {
        validate_seed_request(dest, requested_security_strength_bits)?;
        Err(Error::PolicyViolation)
    }

    fn reset_parent(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_fips_enabled_parser_is_strict() {
        assert!(is_fips_enabled_proc_value(b"1"));
        assert!(is_fips_enabled_proc_value(b"1\n"));
        assert!(is_fips_enabled_proc_value(b"1\r\n"));
        assert!(!is_fips_enabled_proc_value(b"0\n"));
        assert!(!is_fips_enabled_proc_value(b""));
        assert!(!is_fips_enabled_proc_value(b"10\n"));
        assert!(!is_fips_enabled_proc_value(b" 1\n"));
    }

    #[test]
    fn seed_request_validation_enforces_256_bit_strength_and_128_byte_cap() {
        let buf1 = [0u8; 1];
        let buf48 = [0u8; 48];
        let buf128 = [0u8; 128];
        let buf129 = [0u8; 129];
        assert_eq!(validate_seed_request(&buf1, 256), Ok(()));
        assert_eq!(validate_seed_request(&buf48, 256), Ok(()));
        assert_eq!(validate_seed_request(&buf128, 256), Ok(()));
        assert_eq!(
            validate_seed_request(&buf48, 128),
            Err(Error::EntropyHealthCheckFailed)
        );
        assert_eq!(
            validate_seed_request(&buf48, 255),
            Err(Error::EntropyHealthCheckFailed)
        );
        assert_eq!(
            validate_seed_request(&buf48, 257),
            Err(Error::EntropyHealthCheckFailed)
        );
        assert_eq!(
            validate_seed_request(&[], 256),
            Err(Error::DrbgInvalidRequest)
        );
        assert_eq!(
            validate_seed_request(&buf129, 256),
            Err(Error::DrbgInvalidRequest)
        );
    }
}
