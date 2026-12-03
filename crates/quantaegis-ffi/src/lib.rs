//! C ABI runtime library (`cdylib` + `staticlib`) exposing **FIPS 202 (SHA-3 / SHAKE)** and
//! **FIPS 203 (ML-KEM-512 / 768 / 1024)** to C, C++, Go (cgo), Python (`ctypes`/`cffi`), and
//! other foreign runtimes.
//!
//! # Safety & ABI Design
//! - **Caller-owned buffers**: All output buffers are allocated and owned by the caller, avoiding
//!   cross-allocator `malloc`/`free` mismatches across DLL boundaries.
//! - **Null & length validation**: Every pointer and buffer length is strictly checked before any
//!   slice is constructed.
//! - **Panic firewall**: Every `extern "C"` entry point catches panics so Rust never unwinds across
//!   the FFI boundary.
//! - **OS CSPRNG**: Randomized `keygen` and `encaps` functions source entropy directly from the
//!   operating system CSPRNG via `getrandom`.
//! - **Header**: See `include/quantaegis.h` for the matching C99/C11 header declarations.

#![deny(unsafe_op_in_unsafe_fn)]

use core::ffi::{c_char, c_int};
use core::panic::AssertUnwindSafe;
use core::slice;

use quantaegis_core::{CryptoRng, Error, Kem, Result, Signature, Zeroize};
use quantaegis_hybrid::{MlDsa65Ed25519, XWing, mldsa65_ed25519, xwing};
use quantaegis_ml_dsa::{MlDsa44, MlDsa65, MlDsa87, ml_dsa_44, ml_dsa_65, ml_dsa_87};
use quantaegis_ml_kem::{MlKem512, MlKem768, MlKem1024, ml_kem_512, ml_kem_768, ml_kem_1024};
use quantaegis_sha3::{Sha3_256, Sha3_512, Shake128, Shake256};
use quantaegis_slh_dsa::{
    SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s, SlhDsaShake256f,
    SlhDsaShake256s, slh_dsa_shake_128f, slh_dsa_shake_128s, slh_dsa_shake_192f,
    slh_dsa_shake_192s, slh_dsa_shake_256f, slh_dsa_shake_256s,
};

/// C ABI version number (`1`). Incremented on breaking ABI changes.
pub const QUANTAEGIS_ABI_VERSION: u32 = 1;

/// Null-terminated semantic version string.
const VERSION_CSTR: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

/// Status code returned by all fallible `quantaegis_*` C ABI functions.
#[repr(i32)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PqcStatus {
    /// Operation completed successfully.
    Ok = 0,
    /// A required pointer argument was null.
    NullPointer = -1,
    /// A buffer length argument did not match the specification requirement.
    InvalidLength = -2,
    /// Encapsulation (public) key failed FIPS 203 Section 7.2 validation.
    InvalidEncapsulationKey = -3,
    /// Decapsulation (private) key failed FIPS 203 Section 7.3 validation.
    InvalidDecapsulationKey = -4,
    /// Ciphertext failed validation.
    InvalidCiphertext = -5,
    /// Operating system CSPRNG failed.
    RngFailure = -6,
    /// Verifying (public) key failed validation.
    InvalidVerifyingKey = -7,
    /// Signing (private) key failed validation.
    InvalidSigningKey = -8,
    /// Digital signature was malformed or failed verification.
    InvalidSignature = -9,
    /// Unexpected internal error (e.g., caught panic across FFI boundary).
    Internal = -99,
}

impl From<Error> for PqcStatus {
    fn from(err: Error) -> Self {
        match err {
            Error::InvalidLength { .. } => Self::InvalidLength,
            Error::InvalidEncapsulationKey => Self::InvalidEncapsulationKey,
            Error::InvalidDecapsulationKey => Self::InvalidDecapsulationKey,
            Error::InvalidCiphertext => Self::InvalidCiphertext,
            Error::InvalidVerifyingKey => Self::InvalidVerifyingKey,
            Error::InvalidSigningKey => Self::InvalidSigningKey,
            Error::InvalidSignature => Self::InvalidSignature,
            Error::RngFailure => Self::RngFailure,
            _ => Self::Internal,
        }
    }
}

/// Operating system CSPRNG adapter implementing [`quantaegis_core::CryptoRng`].
struct OsRng;

impl CryptoRng for OsRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
        getrandom::fill(dest).map_err(|_| Error::RngFailure)
    }
}

/// Wraps an FFI operation inside `catch_unwind` to guarantee no panic crosses the C ABI boundary.
#[inline]
fn ffi_guard<F>(f: F) -> c_int
where
    F: FnOnce() -> core::result::Result<(), PqcStatus>,
{
    match std::panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => PqcStatus::Ok as c_int,
        Ok(Err(status)) => status as c_int,
        Err(_) => PqcStatus::Internal as c_int,
    }
}

/// Converts a raw C `const uint8_t*` + length into a Rust slice, rejecting null pointers when
/// `len > 0` (and when `allow_empty_null` is false).
unsafe fn input_slice<'a>(
    ptr: *const u8,
    len: usize,
    allow_empty_null: bool,
) -> core::result::Result<&'a [u8], PqcStatus> {
    if ptr.is_null() {
        if allow_empty_null && len == 0 {
            return Ok(&[]);
        }
        return Err(PqcStatus::NullPointer);
    }
    // SAFETY: Caller guarantees `ptr` is valid for reads of `len` bytes for the duration of the call.
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

/// Converts a raw C `uint8_t*` + length into a mutable Rust slice, rejecting null pointers.
unsafe fn output_slice<'a>(
    ptr: *mut u8,
    len: usize,
    allow_empty_null: bool,
) -> core::result::Result<&'a mut [u8], PqcStatus> {
    if ptr.is_null() {
        if allow_empty_null && len == 0 {
            return Ok(&mut []);
        }
        return Err(PqcStatus::NullPointer);
    }
    // SAFETY: Caller guarantees `ptr` is valid and non-aliasing for writes of `len` bytes.
    Ok(unsafe { slice::from_raw_parts_mut(ptr, len) })
}

/// Checks an exact fixed buffer length for a raw C slice.
unsafe fn exact_input<'a, const N: usize>(
    ptr: *const u8,
    len: usize,
) -> core::result::Result<&'a [u8; N], PqcStatus> {
    let s = unsafe { input_slice(ptr, len, false)? };
    s.try_into().map_err(|_| PqcStatus::InvalidLength)
}

/// Checks an exact fixed output buffer length for a raw C slice.
unsafe fn exact_output<'a, const N: usize>(
    ptr: *mut u8,
    len: usize,
) -> core::result::Result<&'a mut [u8; N], PqcStatus> {
    let s = unsafe { output_slice(ptr, len, false)? };
    s.try_into().map_err(|_| PqcStatus::InvalidLength)
}

/// Returns the numeric C ABI version (`QUANTAEGIS_ABI_VERSION`).
#[unsafe(no_mangle)]
pub extern "C" fn quantaegis_abi_version() -> u32 {
    QUANTAEGIS_ABI_VERSION
}

/// Returns a static null-terminated UTF-8 library version string.
#[unsafe(no_mangle)]
pub extern "C" fn quantaegis_version_string() -> *const c_char {
    VERSION_CSTR.as_ptr().cast::<c_char>()
}

/// Returns a static null-terminated human-readable description for a status code.
#[unsafe(no_mangle)]
pub extern "C" fn quantaegis_status_message(status: c_int) -> *const c_char {
    let msg: &'static [u8] = match status {
        0 => b"ok\0",
        -1 => b"null pointer argument\0",
        -2 => b"invalid buffer length\0",
        -3 => b"invalid encapsulation key\0",
        -4 => b"invalid decapsulation key\0",
        -5 => b"invalid ciphertext\0",
        -6 => b"OS CSPRNG failure\0",
        -7 => b"invalid verifying key\0",
        -8 => b"invalid signing key\0",
        -9 => b"invalid signature\0",
        -99 => b"internal error\0",
        _ => b"unknown status code\0",
    };
    msg.as_ptr().cast::<c_char>()
}

/// Securely zeroes `len` bytes starting at `ptr` (no-op if `ptr` is null or `len == 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_zeroize(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Caller guarantees `ptr` is valid for writes of `len` bytes.
        let buf = unsafe { slice::from_raw_parts_mut(ptr, len) };
        buf.zeroize();
    }));
}

/// Computes `SHA3-256(input)` into `out` (`out_len` must be 32).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_sha3_256(
    input: *const u8,
    input_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    ffi_guard(|| {
        let data = unsafe { input_slice(input, input_len, true)? };
        let dst = unsafe { exact_output::<32>(out, out_len)? };
        *dst = Sha3_256::digest(data);
        Ok(())
    })
}

/// Computes `SHA3-512(input)` into `out` (`out_len` must be 64).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_sha3_512(
    input: *const u8,
    input_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    ffi_guard(|| {
        let data = unsafe { input_slice(input, input_len, true)? };
        let dst = unsafe { exact_output::<64>(out, out_len)? };
        *dst = Sha3_512::digest(data);
        Ok(())
    })
}

/// Computes `SHAKE128(input, out_len * 8)` into `out`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_shake128(
    input: *const u8,
    input_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    ffi_guard(|| {
        let data = unsafe { input_slice(input, input_len, true)? };
        let dst = unsafe { output_slice(out, out_len, true)? };
        Shake128::xof(data, dst);
        Ok(())
    })
}

/// Computes `SHAKE256(input, out_len * 8)` into `out`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_shake256(
    input: *const u8,
    input_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    ffi_guard(|| {
        let data = unsafe { input_slice(input, input_len, true)? };
        let dst = unsafe { output_slice(out, out_len, true)? };
        Shake256::xof(data, dst);
        Ok(())
    })
}

/// Generates the full C ABI function suite for a single ML-KEM parameter set.
macro_rules! export_ml_kem_ffi {
    (
        mod_path: $mod_path:ident,
        kem_type: $kem_type:ident,
        keygen: $fn_keygen:ident,
        keygen_derand: $fn_keygen_derand:ident,
        encaps: $fn_encaps:ident,
        encaps_derand: $fn_encaps_derand:ident,
        decaps: $fn_decaps:ident,
        validate_ek: $fn_validate_ek:ident,
        validate_dk: $fn_validate_dk:ident,
    ) => {
        /// Generates a fresh ML-KEM key pair using the OS CSPRNG (`FIPS 203, Algorithm 19`).
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $fn_keygen(
            ek_out: *mut u8,
            ek_len: usize,
            dk_out: *mut u8,
            dk_len: usize,
        ) -> c_int {
            ffi_guard(|| {
                let ek_dst = unsafe { exact_output::<{ $mod_path::EK_LEN }>(ek_out, ek_len)? };
                let dk_dst = unsafe { exact_output::<{ $mod_path::DK_LEN }>(dk_out, dk_len)? };
                let mut rng = OsRng;
                let (ek, dk) = $kem_type::keygen(&mut rng).map_err(PqcStatus::from)?;
                ek_dst.copy_from_slice(ek.as_bytes());
                dk_dst.copy_from_slice(dk.expose_bytes());
                Ok(())
            })
        }

        /// Deterministic ML-KEM key generation (`FIPS 203, Algorithm 16`) for KAT/ACVP testing.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $fn_keygen_derand(
            d: *const u8,
            d_len: usize,
            z: *const u8,
            z_len: usize,
            ek_out: *mut u8,
            ek_len: usize,
            dk_out: *mut u8,
            dk_len: usize,
        ) -> c_int {
            ffi_guard(|| {
                let d_arr = unsafe { exact_input::<32>(d, d_len)? };
                let z_arr = unsafe { exact_input::<32>(z, z_len)? };
                let ek_dst = unsafe { exact_output::<{ $mod_path::EK_LEN }>(ek_out, ek_len)? };
                let dk_dst = unsafe { exact_output::<{ $mod_path::DK_LEN }>(dk_out, dk_len)? };
                let (ek, dk) = $mod_path::hazmat::keygen_internal(d_arr, z_arr);
                ek_dst.copy_from_slice(ek.as_bytes());
                dk_dst.copy_from_slice(dk.expose_bytes());
                Ok(())
            })
        }

        /// Validates `ek` per FIPS 203 Section 7.2 and encapsulates a fresh shared secret using
        /// the OS CSPRNG (`FIPS 203, Algorithm 20`).
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $fn_encaps(
            ek: *const u8,
            ek_len: usize,
            ct_out: *mut u8,
            ct_len: usize,
            ss_out: *mut u8,
            ss_len: usize,
        ) -> c_int {
            ffi_guard(|| {
                let ek_bytes = unsafe { input_slice(ek, ek_len, false)? };
                let ct_dst = unsafe { exact_output::<{ $mod_path::CT_LEN }>(ct_out, ct_len)? };
                let ss_dst = unsafe { exact_output::<32>(ss_out, ss_len)? };
                let parsed_ek =
                    $mod_path::EncapsulationKey::from_bytes(ek_bytes).map_err(PqcStatus::from)?;
                let mut rng = OsRng;
                let (ct, ss) = $kem_type::encaps(&parsed_ek, &mut rng).map_err(PqcStatus::from)?;
                ct_dst.copy_from_slice(ct.as_bytes());
                ss_dst.copy_from_slice(ss.expose_secret());
                Ok(())
            })
        }

        /// Deterministic ML-KEM encapsulation (`FIPS 203, Algorithm 17`) for KAT/ACVP testing.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $fn_encaps_derand(
            ek: *const u8,
            ek_len: usize,
            m: *const u8,
            m_len: usize,
            ct_out: *mut u8,
            ct_len: usize,
            ss_out: *mut u8,
            ss_len: usize,
        ) -> c_int {
            ffi_guard(|| {
                let ek_bytes = unsafe { input_slice(ek, ek_len, false)? };
                let m_arr = unsafe { exact_input::<32>(m, m_len)? };
                let ct_dst = unsafe { exact_output::<{ $mod_path::CT_LEN }>(ct_out, ct_len)? };
                let ss_dst = unsafe { exact_output::<32>(ss_out, ss_len)? };
                let parsed_ek =
                    $mod_path::EncapsulationKey::from_bytes(ek_bytes).map_err(PqcStatus::from)?;
                let (ct, ss) = $mod_path::hazmat::encaps_internal(&parsed_ek, m_arr);
                ct_dst.copy_from_slice(ct.as_bytes());
                ss_dst.copy_from_slice(ss.expose_secret());
                Ok(())
            })
        }

        /// Validates `dk` per FIPS 203 Section 7.3 and decapsulates `ct` with constant-time
        /// implicit rejection (`FIPS 203, Algorithm 21`).
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $fn_decaps(
            dk: *const u8,
            dk_len: usize,
            ct: *const u8,
            ct_len: usize,
            ss_out: *mut u8,
            ss_len: usize,
        ) -> c_int {
            ffi_guard(|| {
                let dk_bytes = unsafe { input_slice(dk, dk_len, false)? };
                let ct_bytes = unsafe { input_slice(ct, ct_len, false)? };
                let ss_dst = unsafe { exact_output::<32>(ss_out, ss_len)? };
                let parsed_dk =
                    $mod_path::DecapsulationKey::from_bytes(dk_bytes).map_err(PqcStatus::from)?;
                let parsed_ct =
                    $mod_path::Ciphertext::from_bytes(ct_bytes).map_err(PqcStatus::from)?;
                let ss = $kem_type::decaps(&parsed_dk, &parsed_ct).map_err(PqcStatus::from)?;
                ss_dst.copy_from_slice(ss.expose_secret());
                Ok(())
            })
        }

        /// Validates an encapsulation key per FIPS 203 Section 7.2 without encapsulating.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $fn_validate_ek(ek: *const u8, ek_len: usize) -> c_int {
            ffi_guard(|| {
                let ek_bytes = unsafe { input_slice(ek, ek_len, false)? };
                let _ =
                    $mod_path::EncapsulationKey::from_bytes(ek_bytes).map_err(PqcStatus::from)?;
                Ok(())
            })
        }

        /// Validates a decapsulation key per FIPS 203 Section 7.3 without decapsulating.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $fn_validate_dk(dk: *const u8, dk_len: usize) -> c_int {
            ffi_guard(|| {
                let dk_bytes = unsafe { input_slice(dk, dk_len, false)? };
                let _ =
                    $mod_path::DecapsulationKey::from_bytes(dk_bytes).map_err(PqcStatus::from)?;
                Ok(())
            })
        }
    };
}

export_ml_kem_ffi! {
    mod_path: ml_kem_512,
    kem_type: MlKem512,
    keygen: quantaegis_ml_kem_512_keygen,
    keygen_derand: quantaegis_ml_kem_512_keygen_derand,
    encaps: quantaegis_ml_kem_512_encaps,
    encaps_derand: quantaegis_ml_kem_512_encaps_derand,
    decaps: quantaegis_ml_kem_512_decaps,
    validate_ek: quantaegis_ml_kem_512_validate_ek,
    validate_dk: quantaegis_ml_kem_512_validate_dk,
}

export_ml_kem_ffi! {
    mod_path: ml_kem_768,
    kem_type: MlKem768,
    keygen: quantaegis_ml_kem_768_keygen,
    keygen_derand: quantaegis_ml_kem_768_keygen_derand,
    encaps: quantaegis_ml_kem_768_encaps,
    encaps_derand: quantaegis_ml_kem_768_encaps_derand,
    decaps: quantaegis_ml_kem_768_decaps,
    validate_ek: quantaegis_ml_kem_768_validate_ek,
    validate_dk: quantaegis_ml_kem_768_validate_dk,
}

export_ml_kem_ffi! {
    mod_path: ml_kem_1024,
    kem_type: MlKem1024,
    keygen: quantaegis_ml_kem_1024_keygen,
    keygen_derand: quantaegis_ml_kem_1024_keygen_derand,
    encaps: quantaegis_ml_kem_1024_encaps,
    encaps_derand: quantaegis_ml_kem_1024_encaps_derand,
    decaps: quantaegis_ml_kem_1024_decaps,
    validate_ek: quantaegis_ml_kem_1024_validate_ek,
    validate_dk: quantaegis_ml_kem_1024_validate_dk,
}

/// Generates a fresh X-Wing (`ML-KEM-768` + `X25519`) hybrid key pair using the OS CSPRNG.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_xwing_keygen(
    ek_out: *mut u8,
    ek_len: usize,
    dk_out: *mut u8,
    dk_len: usize,
) -> c_int {
    ffi_guard(|| {
        let ek_dst = unsafe { exact_output::<{ xwing::EK_LEN }>(ek_out, ek_len)? };
        let dk_dst = unsafe { exact_output::<{ xwing::DK_LEN }>(dk_out, dk_len)? };
        let mut rng = OsRng;
        let (ek, dk) = XWing::keygen(&mut rng).map_err(PqcStatus::from)?;
        ek_dst.copy_from_slice(ek.as_bytes());
        dk_dst.copy_from_slice(dk.expose_bytes());
        Ok(())
    })
}

/// Deterministic X-Wing key generation (`GenerateKeyPairDerand(sk)`) for KAT validation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_xwing_keygen_derand(
    sk: *const u8,
    sk_len: usize,
    ek_out: *mut u8,
    ek_len: usize,
    dk_out: *mut u8,
    dk_len: usize,
) -> c_int {
    ffi_guard(|| {
        let sk_arr = unsafe { exact_input::<{ xwing::DK_LEN }>(sk, sk_len)? };
        let ek_dst = unsafe { exact_output::<{ xwing::EK_LEN }>(ek_out, ek_len)? };
        let dk_dst = unsafe { exact_output::<{ xwing::DK_LEN }>(dk_out, dk_len)? };
        let (ek, dk) = xwing::hazmat::keygen_derand(sk_arr);
        ek_dst.copy_from_slice(ek.as_bytes());
        dk_dst.copy_from_slice(dk.expose_bytes());
        Ok(())
    })
}

/// Validates an X-Wing encapsulation key and encapsulates a hybrid shared secret via OS CSPRNG.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_xwing_encaps(
    ek: *const u8,
    ek_len: usize,
    ct_out: *mut u8,
    ct_len: usize,
    ss_out: *mut u8,
    ss_len: usize,
) -> c_int {
    ffi_guard(|| {
        let ek_bytes = unsafe { input_slice(ek, ek_len, false)? };
        let ct_dst = unsafe { exact_output::<{ xwing::CT_LEN }>(ct_out, ct_len)? };
        let ss_dst = unsafe { exact_output::<32>(ss_out, ss_len)? };
        let parsed_ek = xwing::EncapsulationKey::from_bytes(ek_bytes).map_err(PqcStatus::from)?;
        let mut rng = OsRng;
        let (ct, ss) = XWing::encaps(&parsed_ek, &mut rng).map_err(PqcStatus::from)?;
        ct_dst.copy_from_slice(ct.as_bytes());
        ss_dst.copy_from_slice(ss.expose_secret());
        Ok(())
    })
}

/// Deterministic X-Wing encapsulation (`EncapsulateDerand(pk, eseed)`) for KAT validation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_xwing_encaps_derand(
    ek: *const u8,
    ek_len: usize,
    eseed: *const u8,
    eseed_len: usize,
    ct_out: *mut u8,
    ct_len: usize,
    ss_out: *mut u8,
    ss_len: usize,
) -> c_int {
    ffi_guard(|| {
        let ek_bytes = unsafe { input_slice(ek, ek_len, false)? };
        let eseed_arr = unsafe { exact_input::<{ xwing::ENCAPS_SEED_LEN }>(eseed, eseed_len)? };
        let ct_dst = unsafe { exact_output::<{ xwing::CT_LEN }>(ct_out, ct_len)? };
        let ss_dst = unsafe { exact_output::<32>(ss_out, ss_len)? };
        let parsed_ek = xwing::EncapsulationKey::from_bytes(ek_bytes).map_err(PqcStatus::from)?;
        let (ct, ss) =
            xwing::hazmat::encaps_derand(&parsed_ek, eseed_arr).map_err(PqcStatus::from)?;
        ct_dst.copy_from_slice(ct.as_bytes());
        ss_dst.copy_from_slice(ss.expose_secret());
        Ok(())
    })
}

/// Decapsulates an X-Wing ciphertext using the 32-byte X-Wing root seed `dk`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_xwing_decaps(
    dk: *const u8,
    dk_len: usize,
    ct: *const u8,
    ct_len: usize,
    ss_out: *mut u8,
    ss_len: usize,
) -> c_int {
    ffi_guard(|| {
        let dk_bytes = unsafe { input_slice(dk, dk_len, false)? };
        let ct_bytes = unsafe { input_slice(ct, ct_len, false)? };
        let ss_dst = unsafe { exact_output::<32>(ss_out, ss_len)? };
        let parsed_dk = xwing::DecapsulationKey::from_bytes(dk_bytes).map_err(PqcStatus::from)?;
        let parsed_ct = xwing::Ciphertext::from_bytes(ct_bytes).map_err(PqcStatus::from)?;
        let ss = XWing::decaps(&parsed_dk, &parsed_ct).map_err(PqcStatus::from)?;
        ss_dst.copy_from_slice(ss.expose_secret());
        Ok(())
    })
}

/// Validates an X-Wing public key (length 1216 + embedded ML-KEM-768 FIPS 203 Section 7.2 check).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_xwing_validate_ek(ek: *const u8, ek_len: usize) -> c_int {
    ffi_guard(|| {
        let ek_bytes = unsafe { input_slice(ek, ek_len, false)? };
        let _ = xwing::EncapsulationKey::from_bytes(ek_bytes).map_err(PqcStatus::from)?;
        Ok(())
    })
}

macro_rules! define_ml_dsa_ffi {
    (
        scheme: $scheme:ident,
        mod_name: $mod_name:ident,
        keygen: $keygen:ident,
        keygen_from_seed: $keygen_from_seed:ident,
        sign: $sign:ident,
        sign_deterministic: $sign_det:ident,
        verify: $verify:ident
    ) => {
        /// Generates an ML-DSA keypair using the OS CSPRNG.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $keygen(
            pk_out: *mut u8,
            pk_len: usize,
            sk_out: *mut u8,
            sk_len: usize,
        ) -> c_int {
            ffi_guard(|| {
                let pk_dst = unsafe { exact_output::<{ $mod_name::PK_LEN }>(pk_out, pk_len)? };
                let sk_dst = unsafe { exact_output::<{ $mod_name::SK_LEN }>(sk_out, sk_len)? };
                let mut rng = OsRng;
                let (vk, sk) = $scheme::keygen(&mut rng).map_err(PqcStatus::from)?;
                pk_dst.copy_from_slice(vk.as_bytes());
                sk_dst.copy_from_slice(sk.expose_bytes());
                Ok(())
            })
        }

        /// Derives an ML-DSA keypair deterministically from a 32-byte FIPS 204 seed `xi`.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $keygen_from_seed(
            seed: *const u8,
            seed_len: usize,
            pk_out: *mut u8,
            pk_len: usize,
            sk_out: *mut u8,
            sk_len: usize,
        ) -> c_int {
            ffi_guard(|| {
                let seed_arr = unsafe { exact_input::<{ $mod_name::SEED_LEN }>(seed, seed_len)? };
                let pk_dst = unsafe { exact_output::<{ $mod_name::PK_LEN }>(pk_out, pk_len)? };
                let sk_dst = unsafe { exact_output::<{ $mod_name::SK_LEN }>(sk_out, sk_len)? };
                let (vk, sk) = $scheme::from_seed(seed_arr);
                pk_dst.copy_from_slice(vk.as_bytes());
                sk_dst.copy_from_slice(sk.expose_bytes());
                Ok(())
            })
        }

        /// Signs `msg` with optional context `ctx` (`|ctx| <= 255`) using OS CSPRNG (hedged mode).
        #[unsafe(no_mangle)]
        #[allow(clippy::too_many_arguments)]
        pub unsafe extern "C" fn $sign(
            sk: *const u8,
            sk_len: usize,
            msg: *const u8,
            msg_len: usize,
            ctx: *const u8,
            ctx_len: usize,
            sig_out: *mut u8,
            sig_len: usize,
        ) -> c_int {
            ffi_guard(|| {
                let sk_bytes = unsafe { input_slice(sk, sk_len, false)? };
                let msg_bytes = unsafe { input_slice(msg, msg_len, true)? };
                let ctx_bytes = unsafe { input_slice(ctx, ctx_len, true)? };
                let sig_dst = unsafe { exact_output::<{ $mod_name::SIG_LEN }>(sig_out, sig_len)? };
                let parsed_sk =
                    $mod_name::SigningKey::from_bytes(sk_bytes).map_err(PqcStatus::from)?;
                let mut rng = OsRng;
                let sig = $scheme::sign(&parsed_sk, msg_bytes, ctx_bytes, &mut rng)
                    .map_err(PqcStatus::from)?;
                sig_dst.copy_from_slice(sig.as_bytes());
                Ok(())
            })
        }

        /// Signs `msg` with optional context `ctx` (`|ctx| <= 255`) in deterministic mode (`rnd = 0`).
        #[unsafe(no_mangle)]
        #[allow(clippy::too_many_arguments)]
        pub unsafe extern "C" fn $sign_det(
            sk: *const u8,
            sk_len: usize,
            msg: *const u8,
            msg_len: usize,
            ctx: *const u8,
            ctx_len: usize,
            sig_out: *mut u8,
            sig_len: usize,
        ) -> c_int {
            ffi_guard(|| {
                let sk_bytes = unsafe { input_slice(sk, sk_len, false)? };
                let msg_bytes = unsafe { input_slice(msg, msg_len, true)? };
                let ctx_bytes = unsafe { input_slice(ctx, ctx_len, true)? };
                let sig_dst = unsafe { exact_output::<{ $mod_name::SIG_LEN }>(sig_out, sig_len)? };
                let parsed_sk =
                    $mod_name::SigningKey::from_bytes(sk_bytes).map_err(PqcStatus::from)?;
                let sig = $scheme::sign_deterministic(&parsed_sk, msg_bytes, ctx_bytes)
                    .map_err(PqcStatus::from)?;
                sig_dst.copy_from_slice(sig.as_bytes());
                Ok(())
            })
        }

        /// Verifies an ML-DSA signature over `msg` and `ctx`, returning `QUANTAEGIS_OK` (0) if valid.
        #[unsafe(no_mangle)]
        #[allow(clippy::too_many_arguments)]
        pub unsafe extern "C" fn $verify(
            pk: *const u8,
            pk_len: usize,
            msg: *const u8,
            msg_len: usize,
            ctx: *const u8,
            ctx_len: usize,
            sig: *const u8,
            sig_len: usize,
        ) -> c_int {
            ffi_guard(|| {
                let pk_bytes = unsafe { input_slice(pk, pk_len, false)? };
                let msg_bytes = unsafe { input_slice(msg, msg_len, true)? };
                let ctx_bytes = unsafe { input_slice(ctx, ctx_len, true)? };
                let sig_bytes = unsafe { input_slice(sig, sig_len, false)? };
                let parsed_vk =
                    $mod_name::VerifyingKey::from_bytes(pk_bytes).map_err(PqcStatus::from)?;
                let parsed_sig =
                    $mod_name::Signature::from_bytes(sig_bytes).map_err(PqcStatus::from)?;
                $scheme::verify(&parsed_vk, msg_bytes, ctx_bytes, &parsed_sig)
                    .map_err(PqcStatus::from)?;
                Ok(())
            })
        }
    };
}

define_ml_dsa_ffi! {
    scheme: MlDsa44,
    mod_name: ml_dsa_44,
    keygen: quantaegis_ml_dsa_44_keygen,
    keygen_from_seed: quantaegis_ml_dsa_44_keygen_from_seed,
    sign: quantaegis_ml_dsa_44_sign,
    sign_deterministic: quantaegis_ml_dsa_44_sign_deterministic,
    verify: quantaegis_ml_dsa_44_verify
}

define_ml_dsa_ffi! {
    scheme: MlDsa65,
    mod_name: ml_dsa_65,
    keygen: quantaegis_ml_dsa_65_keygen,
    keygen_from_seed: quantaegis_ml_dsa_65_keygen_from_seed,
    sign: quantaegis_ml_dsa_65_sign,
    sign_deterministic: quantaegis_ml_dsa_65_sign_deterministic,
    verify: quantaegis_ml_dsa_65_verify
}

define_ml_dsa_ffi! {
    scheme: MlDsa87,
    mod_name: ml_dsa_87,
    keygen: quantaegis_ml_dsa_87_keygen,
    keygen_from_seed: quantaegis_ml_dsa_87_keygen_from_seed,
    sign: quantaegis_ml_dsa_87_sign,
    sign_deterministic: quantaegis_ml_dsa_87_sign_deterministic,
    verify: quantaegis_ml_dsa_87_verify
}

/// Generates a composite `MLDSA65-Ed25519-SHA512` keypair using OS CSPRNG.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_mldsa65_ed25519_keygen(
    pk_out: *mut u8,
    pk_len: usize,
    sk_out: *mut u8,
    sk_len: usize,
) -> c_int {
    ffi_guard(|| {
        let pk_dst = unsafe { exact_output::<{ mldsa65_ed25519::PK_LEN }>(pk_out, pk_len)? };
        let sk_dst = unsafe { exact_output::<{ mldsa65_ed25519::SK_LEN }>(sk_out, sk_len)? };
        let mut rng = OsRng;
        let (vk, sk) = MlDsa65Ed25519::keygen(&mut rng).map_err(PqcStatus::from)?;
        pk_dst.copy_from_slice(vk.as_bytes());
        sk_dst.copy_from_slice(sk.expose_bytes());
        Ok(())
    })
}

/// Derives a composite `MLDSA65-Ed25519-SHA512` keypair from a 64-byte composite seed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_mldsa65_ed25519_keygen_from_seed(
    seed: *const u8,
    seed_len: usize,
    pk_out: *mut u8,
    pk_len: usize,
    sk_out: *mut u8,
    sk_len: usize,
) -> c_int {
    ffi_guard(|| {
        let seed_arr = unsafe { exact_input::<{ mldsa65_ed25519::SK_LEN }>(seed, seed_len)? };
        let pk_dst = unsafe { exact_output::<{ mldsa65_ed25519::PK_LEN }>(pk_out, pk_len)? };
        let sk_dst = unsafe { exact_output::<{ mldsa65_ed25519::SK_LEN }>(sk_out, sk_len)? };
        let (vk, sk) = MlDsa65Ed25519::from_seed(seed_arr);
        pk_dst.copy_from_slice(vk.as_bytes());
        sk_dst.copy_from_slice(sk.expose_bytes());
        Ok(())
    })
}

/// Signs `msg` with context `ctx` using composite `MLDSA65-Ed25519-SHA512` (hedged mode).
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn quantaegis_mldsa65_ed25519_sign(
    sk: *const u8,
    sk_len: usize,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig_out: *mut u8,
    sig_len: usize,
) -> c_int {
    ffi_guard(|| {
        let sk_bytes = unsafe { input_slice(sk, sk_len, false)? };
        let msg_bytes = unsafe { input_slice(msg, msg_len, true)? };
        let ctx_bytes = unsafe { input_slice(ctx, ctx_len, true)? };
        let sig_dst = unsafe { exact_output::<{ mldsa65_ed25519::SIG_LEN }>(sig_out, sig_len)? };
        let parsed_sk =
            mldsa65_ed25519::SigningKey::from_bytes(sk_bytes).map_err(PqcStatus::from)?;
        let mut rng = OsRng;
        let sig = MlDsa65Ed25519::sign(&parsed_sk, msg_bytes, ctx_bytes, &mut rng)
            .map_err(PqcStatus::from)?;
        sig_dst.copy_from_slice(sig.as_bytes());
        Ok(())
    })
}

/// Signs `msg` with context `ctx` using composite `MLDSA65-Ed25519-SHA512` (deterministic mode).
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn quantaegis_mldsa65_ed25519_sign_deterministic(
    sk: *const u8,
    sk_len: usize,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig_out: *mut u8,
    sig_len: usize,
) -> c_int {
    ffi_guard(|| {
        let sk_bytes = unsafe { input_slice(sk, sk_len, false)? };
        let msg_bytes = unsafe { input_slice(msg, msg_len, true)? };
        let ctx_bytes = unsafe { input_slice(ctx, ctx_len, true)? };
        let sig_dst = unsafe { exact_output::<{ mldsa65_ed25519::SIG_LEN }>(sig_out, sig_len)? };
        let parsed_sk =
            mldsa65_ed25519::SigningKey::from_bytes(sk_bytes).map_err(PqcStatus::from)?;
        let sig = MlDsa65Ed25519::sign_deterministic(&parsed_sk, msg_bytes, ctx_bytes)
            .map_err(PqcStatus::from)?;
        sig_dst.copy_from_slice(sig.as_bytes());
        Ok(())
    })
}

/// Verifies a composite `MLDSA65-Ed25519-SHA512` signature (requires both components to pass).
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn quantaegis_mldsa65_ed25519_verify(
    pk: *const u8,
    pk_len: usize,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> c_int {
    ffi_guard(|| {
        let pk_bytes = unsafe { input_slice(pk, pk_len, false)? };
        let msg_bytes = unsafe { input_slice(msg, msg_len, true)? };
        let ctx_bytes = unsafe { input_slice(ctx, ctx_len, true)? };
        let sig_bytes = unsafe { input_slice(sig, sig_len, false)? };
        let parsed_vk =
            mldsa65_ed25519::VerifyingKey::from_bytes(pk_bytes).map_err(PqcStatus::from)?;
        let parsed_sig =
            mldsa65_ed25519::Signature::from_bytes(sig_bytes).map_err(PqcStatus::from)?;
        MlDsa65Ed25519::verify(&parsed_vk, msg_bytes, ctx_bytes, &parsed_sig)
            .map_err(PqcStatus::from)?;
        Ok(())
    })
}

macro_rules! define_slh_dsa_ffi {
    (
        scheme: $scheme:ident,
        mod_name: $mod_name:ident,
        keygen: $keygen:ident,
        sign: $sign:ident,
        sign_deterministic: $sign_det:ident,
        verify: $verify:ident
    ) => {
        /// Generates a FIPS 205 SLH-DSA keypair using OS CSPRNG.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $keygen(
            pk_out: *mut u8,
            pk_len: usize,
            sk_out: *mut u8,
            sk_len: usize,
        ) -> c_int {
            ffi_guard(|| {
                let pk_dst = unsafe { exact_output::<{ $mod_name::PK_LEN }>(pk_out, pk_len)? };
                let sk_dst = unsafe { exact_output::<{ $mod_name::SK_LEN }>(sk_out, sk_len)? };
                let mut rng = OsRng;
                let (vk, sk) = $scheme::keygen(&mut rng).map_err(PqcStatus::from)?;
                pk_dst.copy_from_slice(vk.as_bytes());
                sk_dst.copy_from_slice(sk.expose_bytes());
                Ok(())
            })
        }

        /// Signs `msg` with context `ctx` directly into caller-owned `sig_out` (hedged mode).
        #[unsafe(no_mangle)]
        #[allow(clippy::too_many_arguments)]
        pub unsafe extern "C" fn $sign(
            sk: *const u8,
            sk_len: usize,
            msg: *const u8,
            msg_len: usize,
            ctx: *const u8,
            ctx_len: usize,
            sig_out: *mut u8,
            sig_len: usize,
        ) -> c_int {
            ffi_guard(|| {
                let sk_bytes = unsafe { input_slice(sk, sk_len, false)? };
                let msg_bytes = unsafe { input_slice(msg, msg_len, true)? };
                let ctx_bytes = unsafe { input_slice(ctx, ctx_len, true)? };
                let sig_dst = unsafe { exact_output::<{ $mod_name::SIG_LEN }>(sig_out, sig_len)? };
                let parsed_sk =
                    $mod_name::SigningKey::from_bytes(sk_bytes).map_err(PqcStatus::from)?;
                let mut rng = OsRng;
                parsed_sk
                    .sign_into(msg_bytes, ctx_bytes, &mut rng, sig_dst)
                    .map_err(PqcStatus::from)?;
                Ok(())
            })
        }

        /// Signs `msg` with context `ctx` directly into caller-owned `sig_out` (deterministic mode).
        #[unsafe(no_mangle)]
        #[allow(clippy::too_many_arguments)]
        pub unsafe extern "C" fn $sign_det(
            sk: *const u8,
            sk_len: usize,
            msg: *const u8,
            msg_len: usize,
            ctx: *const u8,
            ctx_len: usize,
            sig_out: *mut u8,
            sig_len: usize,
        ) -> c_int {
            ffi_guard(|| {
                let sk_bytes = unsafe { input_slice(sk, sk_len, false)? };
                let msg_bytes = unsafe { input_slice(msg, msg_len, true)? };
                let ctx_bytes = unsafe { input_slice(ctx, ctx_len, true)? };
                let sig_dst = unsafe { exact_output::<{ $mod_name::SIG_LEN }>(sig_out, sig_len)? };
                let parsed_sk =
                    $mod_name::SigningKey::from_bytes(sk_bytes).map_err(PqcStatus::from)?;
                parsed_sk
                    .sign_deterministic_into(msg_bytes, ctx_bytes, sig_dst)
                    .map_err(PqcStatus::from)?;
                Ok(())
            })
        }

        /// Verifies a FIPS 205 SLH-DSA signature directly from caller-owned `sig`.
        #[unsafe(no_mangle)]
        #[allow(clippy::too_many_arguments)]
        pub unsafe extern "C" fn $verify(
            pk: *const u8,
            pk_len: usize,
            msg: *const u8,
            msg_len: usize,
            ctx: *const u8,
            ctx_len: usize,
            sig: *const u8,
            sig_len: usize,
        ) -> c_int {
            ffi_guard(|| {
                let pk_bytes = unsafe { input_slice(pk, pk_len, false)? };
                let msg_bytes = unsafe { input_slice(msg, msg_len, true)? };
                let ctx_bytes = unsafe { input_slice(ctx, ctx_len, true)? };
                let sig_bytes = unsafe { input_slice(sig, sig_len, false)? };
                let parsed_vk =
                    $mod_name::VerifyingKey::from_bytes(pk_bytes).map_err(PqcStatus::from)?;
                parsed_vk
                    .verify_bytes(msg_bytes, ctx_bytes, sig_bytes)
                    .map_err(PqcStatus::from)?;
                Ok(())
            })
        }
    };
}

define_slh_dsa_ffi! {
    scheme: SlhDsaShake128s,
    mod_name: slh_dsa_shake_128s,
    keygen: quantaegis_slh_dsa_shake_128s_keygen,
    sign: quantaegis_slh_dsa_shake_128s_sign,
    sign_deterministic: quantaegis_slh_dsa_shake_128s_sign_deterministic,
    verify: quantaegis_slh_dsa_shake_128s_verify
}

define_slh_dsa_ffi! {
    scheme: SlhDsaShake128f,
    mod_name: slh_dsa_shake_128f,
    keygen: quantaegis_slh_dsa_shake_128f_keygen,
    sign: quantaegis_slh_dsa_shake_128f_sign,
    sign_deterministic: quantaegis_slh_dsa_shake_128f_sign_deterministic,
    verify: quantaegis_slh_dsa_shake_128f_verify
}

define_slh_dsa_ffi! {
    scheme: SlhDsaShake192s,
    mod_name: slh_dsa_shake_192s,
    keygen: quantaegis_slh_dsa_shake_192s_keygen,
    sign: quantaegis_slh_dsa_shake_192s_sign,
    sign_deterministic: quantaegis_slh_dsa_shake_192s_sign_deterministic,
    verify: quantaegis_slh_dsa_shake_192s_verify
}

define_slh_dsa_ffi! {
    scheme: SlhDsaShake192f,
    mod_name: slh_dsa_shake_192f,
    keygen: quantaegis_slh_dsa_shake_192f_keygen,
    sign: quantaegis_slh_dsa_shake_192f_sign,
    sign_deterministic: quantaegis_slh_dsa_shake_192f_sign_deterministic,
    verify: quantaegis_slh_dsa_shake_192f_verify
}

define_slh_dsa_ffi! {
    scheme: SlhDsaShake256s,
    mod_name: slh_dsa_shake_256s,
    keygen: quantaegis_slh_dsa_shake_256s_keygen,
    sign: quantaegis_slh_dsa_shake_256s_sign,
    sign_deterministic: quantaegis_slh_dsa_shake_256s_sign_deterministic,
    verify: quantaegis_slh_dsa_shake_256s_verify
}

define_slh_dsa_ffi! {
    scheme: SlhDsaShake256f,
    mod_name: slh_dsa_shake_256f,
    keygen: quantaegis_slh_dsa_shake_256f_keygen,
    sign: quantaegis_slh_dsa_shake_256f_sign,
    sign_deterministic: quantaegis_slh_dsa_shake_256f_sign_deterministic,
    verify: quantaegis_slh_dsa_shake_256f_verify
}

#[cfg(test)]
mod tests {
    use core::ptr;

    use super::*;

    #[test]
    fn ffi_ml_kem_768_os_rng_roundtrip_and_guards() {
        assert_eq!(quantaegis_abi_version(), 1);
        assert!(!quantaegis_version_string().is_null());

        let mut ek = [0u8; ml_kem_768::EK_LEN];
        let mut dk = [0u8; ml_kem_768::DK_LEN];
        let mut ct = [0u8; ml_kem_768::CT_LEN];
        let mut ss1 = [0u8; 32];
        let mut ss2 = [0u8; 32];

        unsafe {
            assert_eq!(
                quantaegis_ml_kem_768_keygen(ek.as_mut_ptr(), ek.len(), dk.as_mut_ptr(), dk.len()),
                PqcStatus::Ok as c_int
            );
            assert_eq!(
                quantaegis_ml_kem_768_validate_ek(ek.as_ptr(), ek.len()),
                PqcStatus::Ok as c_int
            );
            assert_eq!(
                quantaegis_ml_kem_768_validate_dk(dk.as_ptr(), dk.len()),
                PqcStatus::Ok as c_int
            );
            assert_eq!(
                quantaegis_ml_kem_768_encaps(
                    ek.as_ptr(),
                    ek.len(),
                    ct.as_mut_ptr(),
                    ct.len(),
                    ss1.as_mut_ptr(),
                    ss1.len()
                ),
                PqcStatus::Ok as c_int
            );
            assert_eq!(
                quantaegis_ml_kem_768_decaps(
                    dk.as_ptr(),
                    dk.len(),
                    ct.as_ptr(),
                    ct.len(),
                    ss2.as_mut_ptr(),
                    ss2.len()
                ),
                PqcStatus::Ok as c_int
            );
            assert_eq!(ss1, ss2);

            // Null pointer guard
            assert_eq!(
                quantaegis_ml_kem_768_keygen(ptr::null_mut(), ek.len(), dk.as_mut_ptr(), dk.len()),
                PqcStatus::NullPointer as c_int
            );

            // Wrong length guard
            assert_eq!(
                quantaegis_ml_kem_768_validate_ek(ek.as_ptr(), 16),
                PqcStatus::InvalidLength as c_int
            );

            // Zeroize helper
            quantaegis_zeroize(ss1.as_mut_ptr(), ss1.len());
            assert_eq!(ss1, [0u8; 32]);
        }
    }
}
