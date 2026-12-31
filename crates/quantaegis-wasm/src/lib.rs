//! Standalone WebAssembly (`wasm32-unknown-unknown`) runtime for the `quantaegis-*` workspace.
//!
//! Exposes FIPS 202 (SHA-3 / SHAKE), FIPS 203 (ML-KEM-512/768/1024), CFRG X-Wing,
//! FIPS 204 (ML-DSA-44/65/87), IETF LAMPS Composite `MLDSA65-Ed25519-SHA512`, and
//! FIPS 205 (SLH-DSA-SHAKE-128f/192f/256f) via a minimal linear-memory ABI compatible
//! with browsers, Node.js, Deno, Bun, and Cloudflare Workers without any external JS
//! bindgen CLI requirement.
//!
//! # Host Import Requirement (on `wasm32`)
//! The host environment provides a single CSPRNG import under module `"env"`:
//! `quantaegis_host_random_bytes(ptr: *mut u8, len: usize) -> i32` (backed by `WebCrypto`
//! `globalThis.crypto.getRandomValues`, returning `0` on success).

#![deny(unsafe_op_in_unsafe_fn)]

use core::slice;
use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::sync::Mutex;

use quantaegis_core::{CryptoRng, Error, Kem, Result, SharedSecret, Signature, Zeroize};
use quantaegis_hybrid::{MlDsa65Ed25519, XWing, mldsa65_ed25519, xwing};
use quantaegis_ml_dsa::{MlDsa44, MlDsa65, MlDsa87, ml_dsa_44, ml_dsa_65, ml_dsa_87};
use quantaegis_ml_kem::{MlKem512, MlKem768, MlKem1024, ml_kem_512, ml_kem_768, ml_kem_1024};
use quantaegis_sdk::{
    AeadAlgorithm, AgileKeyPair, AgilePublicKey, AgileSecretKey, CmsAuthEnvelopedData,
    CmsContentAead, CmsKeyWrap, CmsOptions, CmsRecipient, CmsRecipientId, Envelope,
    EnvelopeOptions, EnvelopeStreamOpener, EnvelopeStreamSealer, HpkeBase, HpkeSuite, KEY_ID_LEN,
    KemAlgorithm, KemKeyring, KeyId, KeyringInsertOutcome, KidMode, SecurityPolicy, StreamOptions,
    rfc9935,
};
use quantaegis_sha3::{Sha3_256, Shake256};
use quantaegis_slh_dsa::{
    SlhDsaShake128f, SlhDsaShake192f, SlhDsaShake256f, slh_dsa_shake_128f, slh_dsa_shake_192f,
    slh_dsa_shake_256f,
};

/// Zeroize-on-drop heap buffer for transient secret material inside WASM exports.
struct SecretVec(Vec<u8>);

impl Drop for SecretVec {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "env")]
unsafe extern "C" {
    fn quantaegis_host_random_bytes(ptr: *mut u8, len: usize) -> i32;
}

/// Host CSPRNG adapter (`crypto.getRandomValues` on `wasm32`, OS `getrandom` on native targets).
struct HostRng;

impl CryptoRng for HostRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
        if dest.is_empty() {
            return Ok(());
        }
        #[cfg(target_arch = "wasm32")]
        {
            // SAFETY: `dest` is a valid writable slice of length `dest.len()` in WASM linear memory.
            let rc = unsafe { quantaegis_host_random_bytes(dest.as_mut_ptr(), dest.len()) };
            if rc == 0 {
                Ok(())
            } else {
                Err(Error::RngFailure)
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            getrandom::fill(dest).map_err(|_| Error::RngFailure)
        }
    }
}

/// Status code mapping matching `quantaegis-ffi` (`QUANTAEGIS_OK = 0`, negative on errors)
/// with SDK error extensions (`-11..-15`) in WASM ABI v2.
const fn map_err(err: Error) -> i32 {
    match err {
        // An over-long context string is reported as a length error (-2), as before.
        Error::InvalidLength { .. } | Error::ContextTooLong { .. } => -2,
        Error::InvalidEncapsulationKey => -3,
        Error::InvalidDecapsulationKey => -4,
        Error::InvalidCiphertext => -5,
        Error::RngFailure => -6,
        Error::InvalidVerifyingKey => -7,
        Error::InvalidSigningKey => -8,
        Error::InvalidSignature => -9,
        Error::PolicyViolation => -11,
        Error::UnsupportedAlgorithm => -12,
        Error::UnsupportedVersion => -13,
        Error::AuthenticationFailed => -14,
        Error::EncryptionFailed => -15,
        _ => -99,
    }
}

const fn parse_policy_id(policy_id: u32) -> core::result::Result<SecurityPolicy, i32> {
    match policy_id {
        0 => Ok(SecurityPolicy::Permissive),
        1 => Ok(SecurityPolicy::NistPost2030),
        2 => Ok(SecurityPolicy::CryptrecCategory3Plus),
        3 => Ok(SecurityPolicy::HybridRequired),
        _ => Err(-12),
    }
}

fn parse_kem_wire_id(kem_wire_id: u32) -> core::result::Result<KemAlgorithm, i32> {
    let id = u16::try_from(kem_wire_id).map_err(|_| -12)?;
    KemAlgorithm::from_wire_id(id).map_err(map_err)
}

fn parse_aead_wire_id(aead_wire_id: u32) -> core::result::Result<AeadAlgorithm, i32> {
    let id = u8::try_from(aead_wire_id).map_err(|_| -12)?;
    AeadAlgorithm::from_wire_id(id).map_err(map_err)
}

unsafe fn write_u32_out(ptr: *mut u32, value: u32) -> core::result::Result<(), i32> {
    if ptr.is_null() {
        return Err(-1);
    }
    // SAFETY: Caller provides 4 writable bytes; `write_unaligned` is sound for alignment-1
    // allocations from `quantaegis_wasm_alloc`.
    unsafe { ptr.write_unaligned(value) };
    Ok(())
}

unsafe fn write_len_out(ptr: *mut u32, len: usize) -> core::result::Result<(), i32> {
    let len_u32 = u32::try_from(len).map_err(|_| -2)?;
    unsafe { write_u32_out(ptr, len_u32) }
}

// The caller validates the nonempty payload and supplies writable output and
// length pointers (unless null). The header is local, disjoint from the output.
// The payload can be in the destination buffer, with no active borrow at write time.
unsafe fn write_key_output(
    header: &[u8],
    payload: *const u8,
    payload_len: usize,
    out: *mut u8,
    cap: usize,
    written: *mut u32,
) -> core::result::Result<(), i32> {
    if written.is_null() {
        return Err(-1);
    }
    let len = header.len().checked_add(payload_len).ok_or(-2)?;
    if cap > MAX_SLICE_LEN || len > cap {
        return Err(-2);
    }
    if out.is_null() {
        return Err(-1);
    }
    // SAFETY: the checked ranges fit. Move first so prepending the header
    // cannot overwrite an overlapping input before it has been read.
    unsafe {
        core::ptr::copy(payload, out.add(header.len()), payload_len);
        core::ptr::copy_nonoverlapping(header.as_ptr(), out, header.len());
        write_len_out(written, len)
    }
}

unsafe fn write_var_out(
    src: &[u8],
    out: *mut u8,
    out_cap: usize,
    out_len_out: *mut u32,
) -> core::result::Result<(), i32> {
    if out_len_out.is_null() {
        return Err(-1);
    }
    if out_cap > MAX_SLICE_LEN {
        return Err(-2);
    }
    if src.len() > out_cap {
        return Err(-2);
    }
    if !src.is_empty() {
        let dst = unsafe { out_slice(out, src.len(), false) }?;
        dst.copy_from_slice(src);
    } else if out.is_null() && out_cap != 0 {
        return Err(-1);
    }
    unsafe { write_len_out(out_len_out, src.len()) }
}

/// Largest length in bytes that a Rust slice may span (`isize::MAX`, the `slice::from_raw_parts`
/// limit).
const MAX_SLICE_LEN: usize = isize::MAX as usize;

unsafe fn in_slice<'a>(
    ptr: *const u8,
    len: usize,
    allow_empty_null: bool,
) -> core::result::Result<&'a [u8], i32> {
    if ptr.is_null() {
        if allow_empty_null && len == 0 {
            return Ok(&[]);
        }
        return Err(-1);
    }
    if len > MAX_SLICE_LEN {
        return Err(-2);
    }
    // SAFETY: `ptr` is non-null and `len <= isize::MAX`; caller guarantees `ptr` is valid for
    // reads of `len` bytes in linear memory.
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

unsafe fn out_slice<'a>(
    ptr: *mut u8,
    len: usize,
    allow_empty_null: bool,
) -> core::result::Result<&'a mut [u8], i32> {
    if ptr.is_null() {
        if allow_empty_null && len == 0 {
            return Ok(&mut []);
        }
        return Err(-1);
    }
    if len > MAX_SLICE_LEN {
        return Err(-2);
    }
    // SAFETY: `ptr` is non-null and `len <= isize::MAX`; caller guarantees `ptr` is valid and
    // non-aliasing for writes of `len` bytes.
    Ok(unsafe { slice::from_raw_parts_mut(ptr, len) })
}

unsafe fn exact_in<'a, const N: usize>(
    ptr: *const u8,
    len: usize,
) -> core::result::Result<&'a [u8; N], i32> {
    if ptr.is_null() {
        return Err(-1);
    }
    if len != N {
        return Err(-2);
    }
    // SAFETY: `ptr` is non-null and `len == N`; caller guarantees `ptr` is valid for reads of `N`
    // bytes. `[u8; N]` has alignment 1.
    Ok(unsafe { &*ptr.cast::<[u8; N]>() })
}

unsafe fn exact_out<'a, const N: usize>(
    ptr: *mut u8,
    len: usize,
) -> core::result::Result<&'a mut [u8; N], i32> {
    if ptr.is_null() {
        return Err(-1);
    }
    if len != N {
        return Err(-2);
    }
    // SAFETY: `ptr` is non-null and `len == N`; caller guarantees `ptr` is valid and non-aliasing
    // for writes of `N` bytes. `[u8; N]` has alignment 1.
    Ok(unsafe { &mut *ptr.cast::<[u8; N]>() })
}

/// Returns WASM ABI version (`2`).
#[unsafe(no_mangle)]
pub extern "C" fn quantaegis_wasm_abi_version() -> u32 {
    2
}

/// Allocates `len` zero-initialized bytes in WASM linear memory (returns null if `len == 0` or
/// allocation fails).
///
/// Zero-initialization guarantees that freshly allocated output buffers satisfy Rust's
/// initialized-memory invariant before any mutable byte slice is formed over them (including
/// error-path cleanup via [`quantaegis_wasm_zeroize_free`]).
#[unsafe(no_mangle)]
pub extern "C" fn quantaegis_wasm_alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return core::ptr::null_mut();
    }
    let Ok(layout) = Layout::from_size_align(len, 1) else {
        return core::ptr::null_mut();
    };
    // SAFETY: `len > 0` and alignment 1 is always valid.
    unsafe { alloc_zeroed(layout) }
}

/// Frees `len` bytes previously allocated with [`quantaegis_wasm_alloc`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(len, 1) {
        // SAFETY: Caller passes pointer/length originally returned by `quantaegis_wasm_alloc`.
        unsafe { dealloc(ptr, layout) };
    }
}

/// Zeroizes `len` bytes in linear memory (DSE-resistant) and then frees the buffer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_zeroize_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 || len > MAX_SLICE_LEN {
        return;
    }
    // SAFETY: Caller passes valid allocated buffer of length `len` (`<= isize::MAX`).
    let buf = unsafe { slice::from_raw_parts_mut(ptr, len) };
    buf.zeroize();
    unsafe { quantaegis_wasm_free(ptr, len) };
}

/// Use one contiguous frame so the wipe needs no recursive calls.
/// Keep the zeroization barrier in the common byte-slice implementation.
#[inline(never)]
#[allow(
    clippy::large_stack_arrays,
    reason = "Only a stack allocation can scrub the WASM shadow stack"
)]
fn scrub_stack_frames() {
    let mut frame = [0u8; 128 * 1024];
    frame.zeroize();
}

/// Scrubs up to 128 KiB of the WASM shadow stack in linear memory after secret-handling calls.
///
/// Measured peak shadow-stack usage across all exported algorithms (ML-KEM-1024, X-Wing,
/// ML-DSA-87, Composite `MLDSA65-Ed25519-SHA512`, SLH-DSA-SHAKE-256f) is 80.6 KiB, well within
/// both this 128 KiB scrub window and the default 1 MiB `wasm32` shadow stack.
#[unsafe(no_mangle)]
pub extern "C" fn quantaegis_wasm_scrub_stack() {
    scrub_stack_frames();
}

/// Computes `SHA3-256(input)` into 32-byte `out`.
///
/// `input` and `out` may overlap (including in-place hashing): the digest is computed into a
/// local array while only the input reference is live, and the output reference is created after
/// the input reference ends.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_sha3_256(
    input: *const u8,
    input_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    if out.is_null() {
        return -1;
    }
    if out_len != 32 {
        return -2;
    }
    let mut digest = {
        let inp = match unsafe { in_slice(input, input_len, true) } {
            Ok(inp) => inp,
            Err(status) => return status,
        };
        Sha3_256::digest(inp)
    };
    // The input reference is dead here, so the output reference may overlap `input`.
    // SAFETY: The caller supplies writable storage, with null and length checked above.
    unsafe { out.cast::<[u8; 32]>().write(digest) };
    digest.zeroize();
    0
}

/// Computes `SHAKE256(input, out_len * 8)` into `out`.
///
/// `input` and `out` may overlap (including in-place use): the full input is absorbed into the
/// sponge before the output reference is created, and output is then squeezed from the sponge.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_shake256(
    input: *const u8,
    input_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    if out.is_null() && out_len != 0 {
        return -1;
    }
    if out_len > MAX_SLICE_LEN {
        return -2;
    }
    let mut reader = {
        let inp = match unsafe { in_slice(input, input_len, true) } {
            Ok(inp) => inp,
            Err(status) => return status,
        };
        let mut hasher = Shake256::new();
        hasher.update(inp);
        hasher.finalize_xof()
    };
    // The input reference is dead here, so the output reference may overlap `input`.
    let dst = match unsafe { out_slice(out, out_len, true) } {
        Ok(dst) => dst,
        Err(status) => return status,
    };
    reader.squeeze(dst);
    0
}

macro_rules! define_wasm_ml_kem {
    ($scheme:ident, $mod_name:ident, $keygen:ident, $encaps:ident, $decaps:ident, $validate_ek:ident, $validate_dk:ident) => {
        /// Generates an ML-KEM keypair using the `WebCrypto` host CSPRNG.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $keygen(
            ek_out: *mut u8,
            ek_len: usize,
            dk_out: *mut u8,
            dk_len: usize,
        ) -> i32 {
            let ek_dst = match unsafe { exact_out::<{ $mod_name::EK_LEN }>(ek_out, ek_len) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let dk_dst = match unsafe { exact_out::<{ $mod_name::DK_LEN }>(dk_out, dk_len) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let mut rng = HostRng;
            let mut ek = $mod_name::EncapsulationKey::zeroed();
            let mut dk = $mod_name::DecapsulationKey::zeroed();
            if let Err(e) = $scheme::keygen_into(&mut rng, &mut ek, &mut dk) {
                return map_err(e);
            }
            ek_dst.copy_from_slice(ek.as_bytes());
            dk_dst.copy_from_slice(dk.expose_bytes());
            0
        }

        /// Encapsulates a shared secret to `ek` using the `WebCrypto` host CSPRNG.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $encaps(
            ek: *const u8,
            ek_len: usize,
            ct_out: *mut u8,
            ct_len: usize,
            ss_out: *mut u8,
            ss_len: usize,
        ) -> i32 {
            let ek_bytes = match unsafe { in_slice(ek, ek_len, false) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let ct_dst = match unsafe { exact_out::<{ $mod_name::CT_LEN }>(ct_out, ct_len) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let ss_dst = match unsafe { exact_out::<32>(ss_out, ss_len) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let parsed_ek = match $mod_name::EncapsulationKeyRef::from_bytes(ek_bytes) {
                Ok(v) => v,
                Err(e) => return map_err(e),
            };
            let mut rng = HostRng;
            let mut ct = $mod_name::Ciphertext::zeroed();
            let mut ss = SharedSecret::new([0; 32]);
            if let Err(e) = parsed_ek.encaps_into(&mut rng, &mut ct, &mut ss) {
                return map_err(e);
            }
            ct_dst.copy_from_slice(ct.as_bytes());
            ss_dst.copy_from_slice(ss.expose_secret());
            0
        }

        /// Decapsulates `ct` using `dk` (with constant-time implicit rejection).
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $decaps(
            dk: *const u8,
            dk_len: usize,
            ct: *const u8,
            ct_len: usize,
            ss_out: *mut u8,
            ss_len: usize,
        ) -> i32 {
            let dk_bytes = match unsafe { in_slice(dk, dk_len, false) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let ct_bytes = match unsafe { in_slice(ct, ct_len, false) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let ss_dst = match unsafe { exact_out::<32>(ss_out, ss_len) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let mut ss = SharedSecret::new([0; 32]);
            if let Err(e) = $scheme::decaps_bytes_into(dk_bytes, ct_bytes, &mut ss) {
                return map_err(e);
            }
            ss_dst.copy_from_slice(ss.expose_secret());
            0
        }

        /// Validates an ML-KEM encapsulation (public) key per FIPS 203 Section 7.2.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $validate_ek(ek: *const u8, ek_len: usize) -> i32 {
            let ek_bytes = match unsafe { in_slice(ek, ek_len, false) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            match $mod_name::EncapsulationKey::validate_bytes(ek_bytes) {
                Ok(()) => 0,
                Err(e) => map_err(e),
            }
        }

        /// Validates an ML-KEM decapsulation (secret) key per FIPS 203 Section 7.3.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $validate_dk(dk: *const u8, dk_len: usize) -> i32 {
            let dk_bytes = match unsafe { in_slice(dk, dk_len, false) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            match $mod_name::DecapsulationKey::validate_bytes(dk_bytes) {
                Ok(()) => 0,
                Err(e) => map_err(e),
            }
        }
    };
}

define_wasm_ml_kem!(
    MlKem512,
    ml_kem_512,
    quantaegis_wasm_ml_kem_512_keygen,
    quantaegis_wasm_ml_kem_512_encaps,
    quantaegis_wasm_ml_kem_512_decaps,
    quantaegis_wasm_ml_kem_512_validate_ek,
    quantaegis_wasm_ml_kem_512_validate_dk
);
define_wasm_ml_kem!(
    MlKem768,
    ml_kem_768,
    quantaegis_wasm_ml_kem_768_keygen,
    quantaegis_wasm_ml_kem_768_encaps,
    quantaegis_wasm_ml_kem_768_decaps,
    quantaegis_wasm_ml_kem_768_validate_ek,
    quantaegis_wasm_ml_kem_768_validate_dk
);
define_wasm_ml_kem!(
    MlKem1024,
    ml_kem_1024,
    quantaegis_wasm_ml_kem_1024_keygen,
    quantaegis_wasm_ml_kem_1024_encaps,
    quantaegis_wasm_ml_kem_1024_decaps,
    quantaegis_wasm_ml_kem_1024_validate_ek,
    quantaegis_wasm_ml_kem_1024_validate_dk
);

/// Generates an X-Wing hybrid KEM keypair (`ek = 1216 B`, `dk = 32 B`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_xwing_keygen(
    ek_out: *mut u8,
    ek_len: usize,
    dk_out: *mut u8,
    dk_len: usize,
) -> i32 {
    let ek_dst = match unsafe { exact_out::<{ xwing::EK_LEN }>(ek_out, ek_len) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let dk_dst = match unsafe { exact_out::<{ xwing::DK_LEN }>(dk_out, dk_len) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let mut rng = HostRng;
    let (ek, dk) = match XWing::keygen(&mut rng) {
        Ok(p) => p,
        Err(e) => return map_err(e),
    };
    ek_dst.copy_from_slice(ek.as_bytes());
    dk_dst.copy_from_slice(dk.expose_bytes());
    0
}

/// Deterministic X-Wing keypair derivation (`GenerateKeyPairDerand(sk)`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_xwing_keygen_derand(
    sk: *const u8,
    sk_len: usize,
    ek_out: *mut u8,
    ek_len: usize,
    dk_out: *mut u8,
    dk_len: usize,
) -> i32 {
    let sk_arr = match unsafe { exact_in::<{ xwing::DK_LEN }>(sk, sk_len) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let ek_dst = match unsafe { exact_out::<{ xwing::EK_LEN }>(ek_out, ek_len) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let dk_dst = match unsafe { exact_out::<{ xwing::DK_LEN }>(dk_out, dk_len) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let (ek, dk) = xwing::hazmat::keygen_derand(sk_arr);
    ek_dst.copy_from_slice(ek.as_bytes());
    dk_dst.copy_from_slice(dk.expose_bytes());
    0
}

/// Encapsulates a shared secret to an X-Wing public key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_xwing_encaps(
    ek: *const u8,
    ek_len: usize,
    ct_out: *mut u8,
    ct_len: usize,
    ss_out: *mut u8,
    ss_len: usize,
) -> i32 {
    let ek_bytes = match unsafe { in_slice(ek, ek_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let ct_dst = match unsafe { exact_out::<{ xwing::CT_LEN }>(ct_out, ct_len) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let ss_dst = match unsafe { exact_out::<32>(ss_out, ss_len) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let parsed_ek = match xwing::EncapsulationKey::from_bytes(ek_bytes) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    let mut rng = HostRng;
    let (ct, ss) = match XWing::encaps(&parsed_ek, &mut rng) {
        Ok(p) => p,
        Err(e) => return map_err(e),
    };
    ct_dst.copy_from_slice(ct.as_bytes());
    ss_dst.copy_from_slice(ss.expose_secret());
    0
}

/// Deterministic X-Wing encapsulation (`EncapsulateDerand(pk, eseed)`).
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn quantaegis_wasm_xwing_encaps_derand(
    ek: *const u8,
    ek_len: usize,
    eseed: *const u8,
    eseed_len: usize,
    ct_out: *mut u8,
    ct_len: usize,
    ss_out: *mut u8,
    ss_len: usize,
) -> i32 {
    let ek_bytes = match unsafe { in_slice(ek, ek_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let eseed_arr = match unsafe { exact_in::<{ xwing::ENCAPS_SEED_LEN }>(eseed, eseed_len) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let ct_dst = match unsafe { exact_out::<{ xwing::CT_LEN }>(ct_out, ct_len) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let ss_dst = match unsafe { exact_out::<32>(ss_out, ss_len) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let parsed_ek = match xwing::EncapsulationKey::from_bytes(ek_bytes) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    let (ct, ss) = match xwing::hazmat::encaps_derand(&parsed_ek, eseed_arr) {
        Ok(p) => p,
        Err(e) => return map_err(e),
    };
    ct_dst.copy_from_slice(ct.as_bytes());
    ss_dst.copy_from_slice(ss.expose_secret());
    0
}

/// Decapsulates an X-Wing ciphertext.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_xwing_decaps(
    dk: *const u8,
    dk_len: usize,
    ct: *const u8,
    ct_len: usize,
    ss_out: *mut u8,
    ss_len: usize,
) -> i32 {
    let dk_bytes = match unsafe { in_slice(dk, dk_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let ct_bytes = match unsafe { in_slice(ct, ct_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let ss_dst = match unsafe { exact_out::<32>(ss_out, ss_len) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let parsed_dk = match xwing::DecapsulationKey::from_bytes(dk_bytes) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    let ss = match XWing::decaps_bytes(&parsed_dk, ct_bytes) {
        Ok(s) => s,
        Err(e) => return map_err(e),
    };
    ss_dst.copy_from_slice(ss.expose_secret());
    0
}

/// Validates an X-Wing encapsulation (public) key (ML-KEM-768 modulus check + 32-byte X25519 key).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_xwing_validate_ek(ek: *const u8, ek_len: usize) -> i32 {
    let ek_bytes = match unsafe { in_slice(ek, ek_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    match xwing::EncapsulationKey::validate_bytes(ek_bytes) {
        Ok(()) => 0,
        Err(e) => map_err(e),
    }
}

/// Validates whether `kem_wire_id` is permitted by `policy_id`.
#[unsafe(no_mangle)]
pub extern "C" fn quantaegis_wasm_policy_validate_kem(policy_id: u32, kem_wire_id: u32) -> i32 {
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let kem = match parse_kem_wire_id(kem_wire_id) {
        Ok(k) => k,
        Err(rc) => return rc,
    };
    match policy.validate_kem(kem) {
        Ok(()) => 0,
        Err(e) => map_err(e),
    }
}

/// Generates a self-describing `QAPK` / `QASK` agile KEM key pair under `policy_id`.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn quantaegis_wasm_agile_kem_keygen(
    policy_id: u32,
    kem_wire_id: u32,
    pk_out: *mut u8,
    pk_cap: usize,
    pk_len_out: *mut u32,
    sk_out: *mut u8,
    sk_cap: usize,
    sk_len_out: *mut u32,
) -> i32 {
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let kem = match parse_kem_wire_id(kem_wire_id) {
        Ok(k) => k,
        Err(rc) => return rc,
    };
    let mut rng = HostRng;
    let kp = match AgileKeyPair::generate_with_rng(policy, kem, &mut rng) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    let ek = kp.public.raw_bytes();
    let dk = kp.secret.expose_raw_bytes();
    if let Err(rc) = unsafe {
        write_key_output(
            &kp.public.wire_header(),
            ek.as_ptr(),
            ek.len(),
            pk_out,
            pk_cap,
            pk_len_out,
        )
    } {
        return rc;
    }
    if let Err(rc) = unsafe {
        write_key_output(
            &kp.secret.wire_header(),
            dk.as_ptr(),
            dk.len(),
            sk_out,
            sk_cap,
            sk_len_out,
        )
    } {
        return rc;
    }
    0
}

/// Encapsulates a shared secret to a `QAPK` agile public key under `policy_id`.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn quantaegis_wasm_agile_kem_encaps(
    policy_id: u32,
    pk: *const u8,
    pk_len: usize,
    ct_out: *mut u8,
    ct_cap: usize,
    ct_len_out: *mut u32,
    ss_out: *mut u8,
    ss_len: usize,
) -> i32 {
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let pk_bytes = match unsafe { in_slice(pk, pk_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let ss_dst = match unsafe { exact_out::<32>(ss_out, ss_len) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let parsed_pk = match AgilePublicKey::from_wire_bytes(policy, pk_bytes) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    let mut rng = HostRng;
    let (ct, ss) = match parsed_pk.encaps_with_rng(policy, &mut rng) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    if let Err(rc) = unsafe { write_var_out(&ct, ct_out, ct_cap, ct_len_out) } {
        return rc;
    }
    ss_dst.copy_from_slice(ss.expose_secret());
    0
}

/// Decapsulates `ct` using a `QASK` agile secret key under `policy_id`.
#[unsafe(no_mangle)]
#[allow(clippy::similar_names)]
pub unsafe extern "C" fn quantaegis_wasm_agile_kem_decaps(
    policy_id: u32,
    sk: *const u8,
    sk_len: usize,
    ct: *const u8,
    ct_len: usize,
    ss_out: *mut u8,
    ss_len: usize,
) -> i32 {
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let sk_bytes = match unsafe { in_slice(sk, sk_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let ct_bytes = match unsafe { in_slice(ct, ct_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let ss_dst = match unsafe { exact_out::<32>(ss_out, ss_len) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let parsed_sk = match AgileSecretKey::from_wire_bytes(policy, sk_bytes) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    let ss = match parsed_sk.decaps(policy, ct_bytes) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    ss_dst.copy_from_slice(ss.expose_secret());
    0
}

/// Validates a `QAPK` agile public key under `policy_id` and writes its 16-bit KEM wire ID.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_agile_kem_inspect_public_key(
    policy_id: u32,
    pk: *const u8,
    pk_len: usize,
    kem_wire_id_out: *mut u32,
) -> i32 {
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let pk_bytes = match unsafe { in_slice(pk, pk_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let (alg, _) = match AgilePublicKey::parse_wire_bytes(policy, pk_bytes) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    match unsafe { write_u32_out(kem_wire_id_out, u32::from(alg.wire_id())) } {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

/// Reads the KEM wire ID declared in a `QASK` secret key header without enforcing policy.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_agile_kem_wire_algorithm(
    sk: *const u8,
    sk_len: usize,
    kem_wire_id_out: *mut u32,
) -> i32 {
    let sk_bytes = match unsafe { in_slice(sk, sk_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let alg = match AgileSecretKey::wire_algorithm(sk_bytes) {
        Ok(a) => a,
        Err(e) => return map_err(e),
    };
    match unsafe { write_u32_out(kem_wire_id_out, u32::from(alg.wire_id())) } {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

/// Wraps a raw KEM encapsulation key into a self-describing `QAPK` wire frame under `policy_id`.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn quantaegis_wasm_agile_kem_public_from_raw(
    policy_id: u32,
    kem_wire_id: u32,
    raw_ek: *const u8,
    raw_ek_len: usize,
    pk_out: *mut u8,
    pk_cap: usize,
    pk_len_out: *mut u32,
) -> i32 {
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let kem = match parse_kem_wire_id(kem_wire_id) {
        Ok(k) => k,
        Err(rc) => return rc,
    };
    let raw_bytes = match unsafe { in_slice(raw_ek, raw_ek_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let header = match AgilePublicKey::checked_wire_header(policy, kem, raw_bytes) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    match unsafe { write_key_output(&header, raw_ek, raw_ek_len, pk_out, pk_cap, pk_len_out) } {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

/// Wraps a raw KEM decapsulation key into a self-describing `QASK` wire frame under `policy_id`.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn quantaegis_wasm_agile_kem_secret_from_raw(
    policy_id: u32,
    kem_wire_id: u32,
    raw_dk: *const u8,
    raw_dk_len: usize,
    sk_out: *mut u8,
    sk_cap: usize,
    sk_len_out: *mut u32,
) -> i32 {
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let kem = match parse_kem_wire_id(kem_wire_id) {
        Ok(k) => k,
        Err(rc) => return rc,
    };
    let raw_bytes = match unsafe { in_slice(raw_dk, raw_dk_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let header = match AgileSecretKey::checked_wire_header(policy, kem, raw_bytes) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    match unsafe { write_key_output(&header, raw_dk, raw_dk_len, sk_out, sk_cap, sk_len_out) } {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

/// Extracts raw encapsulation key bytes from a validated `QAPK` wire frame under `policy_id`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_agile_kem_public_to_raw(
    policy_id: u32,
    pk: *const u8,
    pk_len: usize,
    raw_ek_out: *mut u8,
    raw_ek_cap: usize,
    raw_ek_len_out: *mut u32,
) -> i32 {
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let pk_bytes = match unsafe { in_slice(pk, pk_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let len = match AgilePublicKey::parse_wire_bytes(policy, pk_bytes) {
        Ok((_, raw)) => raw.len(),
        Err(e) => return map_err(e),
    };
    let payload = pk.wrapping_add(pk_len - len);
    match unsafe { write_key_output(&[], payload, len, raw_ek_out, raw_ek_cap, raw_ek_len_out) } {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

/// Extracts raw decapsulation key bytes from a validated `QASK` wire frame under `policy_id`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_agile_kem_secret_to_raw(
    policy_id: u32,
    sk: *const u8,
    sk_len: usize,
    raw_dk_out: *mut u8,
    raw_dk_cap: usize,
    raw_dk_len_out: *mut u32,
) -> i32 {
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let sk_bytes = match unsafe { in_slice(sk, sk_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let len = match AgileSecretKey::parse_wire_bytes(policy, sk_bytes) {
        Ok((_, raw)) => raw.len(),
        Err(e) => return map_err(e),
    };
    let payload = sk.wrapping_add(sk_len - len);
    match unsafe { write_key_output(&[], payload, len, raw_dk_out, raw_dk_cap, raw_dk_len_out) } {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

/// Inspects a `QAEN` v1 envelope header without decrypting.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_envelope_inspect(
    env: *const u8,
    env_len: usize,
    version_out: *mut u32,
    kem_wire_id_out: *mut u32,
    aead_wire_id_out: *mut u32,
    kem_ct_len_out: *mut u32,
) -> i32 {
    let env_bytes = match unsafe { in_slice(env, env_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let hdr = match Envelope::inspect(env_bytes) {
        Ok(h) => h,
        Err(e) => return map_err(e),
    };
    if let Err(rc) = unsafe { write_u32_out(version_out, u32::from(hdr.version())) } {
        return rc;
    }
    if let Err(rc) = unsafe { write_u32_out(kem_wire_id_out, u32::from(hdr.kem().wire_id())) } {
        return rc;
    }
    if let Err(rc) = unsafe { write_u32_out(aead_wire_id_out, u32::from(hdr.aead().wire_id())) } {
        return rc;
    }
    if let Err(rc) = unsafe { write_len_out(kem_ct_len_out, hdr.kem_ct_len()) } {
        return rc;
    }
    0
}

/// Seals `pt` with optional `aad` into a `QAEN` v1 envelope for `QAPK` recipient `pk`.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments, clippy::similar_names)]
pub unsafe extern "C" fn quantaegis_wasm_envelope_seal(
    policy_id: u32,
    pk: *const u8,
    pk_len: usize,
    aead_wire_id: u32,
    pt: *const u8,
    pt_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len_out: *mut u32,
) -> i32 {
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let aead = match parse_aead_wire_id(aead_wire_id) {
        Ok(a) => a,
        Err(rc) => return rc,
    };
    let pk_bytes = match unsafe { in_slice(pk, pk_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let pt_bytes = match unsafe { in_slice(pt, pt_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let aad_bytes = match unsafe { in_slice(aad, aad_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let parsed_pk = match AgilePublicKey::from_wire_bytes(policy, pk_bytes) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    let mut rng = HostRng;
    let sealed =
        match Envelope::seal_with_rng(policy, &parsed_pk, aead, pt_bytes, aad_bytes, &mut rng) {
            Ok(v) => v,
            Err(e) => return map_err(e),
        };
    match unsafe { write_var_out(&sealed, out, out_cap, out_len_out) } {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

/// Opens a `QAEN` v1 envelope using `QASK` recipient secret `sk` under `policy_id`.
///
/// Validation order matches Rust `Envelope::open` and Python `Envelope.open`: header parsing and
/// envelope KEM policy checks run before parsing `sk`.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn quantaegis_wasm_envelope_open(
    policy_id: u32,
    sk: *const u8,
    sk_len: usize,
    env: *const u8,
    env_len: usize,
    aad: *const u8,
    aad_len: usize,
    pt_out: *mut u8,
    pt_cap: usize,
    pt_len_out: *mut u32,
) -> i32 {
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let sk_bytes = match unsafe { in_slice(sk, sk_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let env_bytes = match unsafe { in_slice(env, env_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let aad_bytes = match unsafe { in_slice(aad, aad_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let hdr = match Envelope::inspect(env_bytes) {
        Ok(h) => h,
        Err(e) => return map_err(e),
    };
    if let Err(e) = policy.validate_kem(hdr.kem()) {
        return map_err(e);
    }
    let parsed_sk = match AgileSecretKey::from_wire_bytes(policy, sk_bytes) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    let pt = match Envelope::open(policy, &parsed_sk, env_bytes, aad_bytes) {
        Ok(v) => SecretVec(v),
        Err(e) => return map_err(e),
    };
    match unsafe { write_var_out(&pt.0, pt_out, pt_cap, pt_len_out) } {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

const MAX_KEYRING_HANDLES: usize = 1024;
static KEM_KEYRINGS: Mutex<Vec<Option<KemKeyring>>> = Mutex::new(Vec::new());
static STREAM_SEALERS: Mutex<Vec<Option<EnvelopeStreamSealer>>> = Mutex::new(Vec::new());
static STREAM_OPENERS: Mutex<Vec<Option<EnvelopeStreamOpener>>> = Mutex::new(Vec::new());

fn parse_wasm_stream_options(
    require_kid: u32,
    allowed_aead: u32,
    max_pt_lo: u32,
    max_pt_hi: u32,
    max_aad_len: u32,
) -> core::result::Result<StreamOptions, i32> {
    if require_kid > 1 {
        return Err(-2);
    }
    let aead_opt = if allowed_aead == 0 {
        None
    } else {
        Some(parse_aead_wire_id(allowed_aead)?)
    };
    let max_total = (u64::from(max_pt_hi) << 32) | u64::from(max_pt_lo);
    Ok(StreamOptions::new()
        .with_require_kid(require_kid != 0)
        .with_allowed_aead(aead_opt)
        .with_max_total_plaintext_len(max_total)
        .with_max_aad_len(max_aad_len as usize))
}

fn parse_wasm_envelope_options(
    opt_flags: u32,
    allowed_aead: u32,
    max_pt_len: u32,
    max_aad_len: u32,
) -> core::result::Result<EnvelopeOptions, i32> {
    if (opt_flags & !0x07) != 0 {
        return Err(-2);
    }
    let aead_opt = if allowed_aead == 0 {
        None
    } else {
        Some(parse_aead_wire_id(allowed_aead)?)
    };
    Ok(EnvelopeOptions::new()
        .with_allow_v1((opt_flags & 0x01) != 0)
        .with_allow_v2((opt_flags & 0x02) != 0)
        .with_require_kid((opt_flags & 0x04) != 0)
        .with_allowed_aead(aead_opt)
        .with_max_plaintext_len(max_pt_len as usize)
        .with_max_aad_len(max_aad_len as usize))
}

unsafe fn parse_wasm_kid_mode(
    kid_mode: u32,
    kid: *const u8,
    kid_len: usize,
) -> core::result::Result<KidMode, i32> {
    match kid_mode {
        0 => {
            if kid_len != 0 {
                return Err(-2);
            }
            Ok(KidMode::Omit)
        }
        1 => {
            if kid_len != 0 {
                return Err(-2);
            }
            Ok(KidMode::Derived)
        }
        2 => {
            let bytes = unsafe { in_slice(kid, kid_len, false) }?;
            let id: KeyId = bytes.try_into().map_err(|_| -2)?;
            Ok(KidMode::Explicit(id))
        }
        _ => Err(-12),
    }
}

fn parse_wasm_hpke_suite(
    kem_id: u32,
    kdf_id: u32,
    aead_id: u32,
) -> core::result::Result<HpkeSuite, i32> {
    let kem = u16::try_from(kem_id).map_err(|_| -12)?;
    let kdf = u16::try_from(kdf_id).map_err(|_| -12)?;
    let aead = u16::try_from(aead_id).map_err(|_| -12)?;
    HpkeSuite::from_ids(kem, kdf, aead).map_err(map_err)
}

fn parse_wasm_hpke_pk(
    policy: SecurityPolicy,
    suite: HpkeSuite,
    bytes: &[u8],
) -> core::result::Result<AgilePublicKey, i32> {
    let kem = suite.kem().kem_algorithm();
    if bytes.starts_with(b"QAPK") && bytes.len() == 7 + kem.encapsulation_key_len() {
        AgilePublicKey::from_wire_bytes(policy, bytes).map_err(map_err)
    } else {
        AgilePublicKey::from_raw(policy, kem, bytes).map_err(map_err)
    }
}

fn parse_wasm_hpke_sk(
    policy: SecurityPolicy,
    suite: HpkeSuite,
    bytes: &[u8],
) -> core::result::Result<AgileSecretKey, i32> {
    let kem = suite.kem().kem_algorithm();
    if bytes.starts_with(b"QASK") && bytes.len() == 7 + kem.decapsulation_key_len() {
        AgileSecretKey::from_wire_bytes(policy, bytes).map_err(map_err)
    } else {
        AgileSecretKey::from_raw(policy, kem, bytes).map_err(map_err)
    }
}

/// Inspects a `QAEN` v1 or v2 envelope header including v2 `flags` and optional 16-byte `kid`.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn quantaegis_wasm_envelope_inspect_v2(
    env: *const u8,
    env_len: usize,
    version_out: *mut u32,
    kem_wire_id_out: *mut u32,
    aead_wire_id_out: *mut u32,
    kem_ct_len_out: *mut u32,
    flags_out: *mut u32,
    has_kid_out: *mut u32,
    kid_out: *mut u8,
    kid_out_len: usize,
) -> i32 {
    let env_bytes = match unsafe { in_slice(env, env_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let hdr = match Envelope::inspect_detailed(env_bytes) {
        Ok(h) => h,
        Err(e) => return map_err(e),
    };
    if let Err(rc) = unsafe { write_u32_out(version_out, u32::from(hdr.version())) } {
        return rc;
    }
    if let Err(rc) = unsafe { write_u32_out(kem_wire_id_out, u32::from(hdr.kem().wire_id())) } {
        return rc;
    }
    if let Err(rc) = unsafe { write_u32_out(aead_wire_id_out, u32::from(hdr.aead().wire_id())) } {
        return rc;
    }
    if let Err(rc) = unsafe { write_len_out(kem_ct_len_out, hdr.kem_ct_len()) } {
        return rc;
    }
    if let Err(rc) = unsafe { write_u32_out(flags_out, u32::from(hdr.flags())) } {
        return rc;
    }
    if let Some(kid) = hdr.kid() {
        let dst = match unsafe { exact_out::<KEY_ID_LEN>(kid_out, kid_out_len) } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        dst.copy_from_slice(kid);
        if let Err(rc) = unsafe { write_u32_out(has_kid_out, 1) } {
            return rc;
        }
    } else if let Err(rc) = unsafe { write_u32_out(has_kid_out, 0) } {
        return rc;
    }
    0
}

/// Computes the deterministic 16-byte QAEN v2 Key ID from a `QAPK` wire public key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_envelope_derive_kid(
    policy_id: u32,
    pk: *const u8,
    pk_len: usize,
    kid_out: *mut u8,
    kid_out_len: usize,
) -> i32 {
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let pk_bytes = match unsafe { in_slice(pk, pk_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let dst = match unsafe { exact_out::<KEY_ID_LEN>(kid_out, kid_out_len) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let parsed_pk = match AgilePublicKey::from_wire_bytes(policy, pk_bytes) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    dst.copy_from_slice(&Envelope::derive_kid(&parsed_pk));
    0
}

/// Computes the deterministic 16-byte QAEN v2 Key ID from a `QASK` wire secret key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_envelope_derive_kid_from_secret(
    policy_id: u32,
    sk: *const u8,
    sk_len: usize,
    kid_out: *mut u8,
    kid_out_len: usize,
) -> i32 {
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let sk_bytes = match unsafe { in_slice(sk, sk_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let dst = match unsafe { exact_out::<KEY_ID_LEN>(kid_out, kid_out_len) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let parsed_sk = match AgileSecretKey::from_wire_bytes(policy, sk_bytes) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    let kid = match Envelope::derive_kid_from_secret(&parsed_sk) {
        Ok(k) => k,
        Err(e) => return map_err(e),
    };
    dst.copy_from_slice(&kid);
    0
}

/// Seals `pt` with optional `aad` into a **QAEN v2** one-shot envelope under `policy_id` and options.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments, clippy::similar_names)]
pub unsafe extern "C" fn quantaegis_wasm_envelope_seal_v2(
    policy_id: u32,
    pk: *const u8,
    pk_len: usize,
    aead_wire_id: u32,
    kid_mode: u32,
    kid: *const u8,
    kid_len: usize,
    opt_flags: u32,
    allowed_aead: u32,
    max_pt_len: u32,
    max_aad_len: u32,
    pt: *const u8,
    pt_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len_out: *mut u32,
) -> i32 {
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let aead = match parse_aead_wire_id(aead_wire_id) {
        Ok(a) => a,
        Err(rc) => return rc,
    };
    let mode = match unsafe { parse_wasm_kid_mode(kid_mode, kid, kid_len) } {
        Ok(m) => m,
        Err(rc) => return rc,
    };
    let opts = match parse_wasm_envelope_options(opt_flags, allowed_aead, max_pt_len, max_aad_len) {
        Ok(o) => o,
        Err(rc) => return rc,
    };
    let pk_bytes = match unsafe { in_slice(pk, pk_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let pt_bytes = match unsafe { in_slice(pt, pt_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let aad_bytes = match unsafe { in_slice(aad, aad_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let parsed_pk = match AgilePublicKey::from_wire_bytes(policy, pk_bytes) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    let mut rng = HostRng;
    let sealed = match Envelope::seal_v2_with_rng(
        policy, &parsed_pk, aead, mode, opts, pt_bytes, aad_bytes, &mut rng,
    ) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    match unsafe { write_var_out(&sealed, out, out_cap, out_len_out) } {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

/// Opens a QAEN v1 or v2 envelope with `QASK` secret `sk`, enforcing `policy_id` and `EnvelopeOptions`.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn quantaegis_wasm_envelope_open_auto(
    policy_id: u32,
    sk: *const u8,
    sk_len: usize,
    opt_flags: u32,
    allowed_aead: u32,
    max_pt_len: u32,
    max_aad_len: u32,
    env: *const u8,
    env_len: usize,
    aad: *const u8,
    aad_len: usize,
    pt_out: *mut u8,
    pt_cap: usize,
    pt_len_out: *mut u32,
) -> i32 {
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let opts = match parse_wasm_envelope_options(opt_flags, allowed_aead, max_pt_len, max_aad_len) {
        Ok(o) => o,
        Err(rc) => return rc,
    };
    let sk_bytes = match unsafe { in_slice(sk, sk_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let env_bytes = match unsafe { in_slice(env, env_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let aad_bytes = match unsafe { in_slice(aad, aad_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let hdr = match Envelope::inspect(env_bytes) {
        Ok(h) => h,
        Err(e) => return map_err(e),
    };
    if let Err(e) = policy.validate_kem(hdr.kem()) {
        return map_err(e);
    }
    let parsed_sk = match AgileSecretKey::from_wire_bytes(policy, sk_bytes) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    let pt = match Envelope::open_auto(policy, &parsed_sk, opts, env_bytes, aad_bytes) {
        Ok(v) => SecretVec(v),
        Err(e) => return map_err(e),
    };
    match unsafe { write_var_out(&pt.0, pt_out, pt_cap, pt_len_out) } {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

/// Allocates a new indexed `KemKeyring` handle inside WASM memory (freed & zeroized by
/// [`quantaegis_wasm_kem_keyring_free`]). Returns handle `>= 1` or a negative error code.
#[unsafe(no_mangle)]
pub extern "C" fn quantaegis_wasm_kem_keyring_new(max_attempts: u32) -> i32 {
    let Ok(mut table) = KEM_KEYRINGS.lock() else {
        return -99;
    };
    let ring = KemKeyring::new().with_max_attempts_per_algorithm(max_attempts as usize);
    if let Some((idx, slot)) = table.iter_mut().enumerate().find(|(_, s)| s.is_none()) {
        *slot = Some(ring);
        return i32::try_from(idx + 1).unwrap_or(-99);
    }
    if table.len() >= MAX_KEYRING_HANDLES {
        return -99;
    }
    table.push(Some(ring));
    i32::try_from(table.len()).unwrap_or(-99)
}

/// Zeroizes and frees an indexed `KemKeyring` handle.
#[unsafe(no_mangle)]
pub extern "C" fn quantaegis_wasm_kem_keyring_free(handle: i32) -> i32 {
    let Ok(idx) = usize::try_from(handle.saturating_sub(1)) else {
        return -1;
    };
    if handle <= 0 {
        return -1;
    }
    let Ok(mut table) = KEM_KEYRINGS.lock() else {
        return -99;
    };
    let Some(slot) = table.get_mut(idx) else {
        return -1;
    };
    if slot.take().is_some() { 0 } else { -1 }
}

/// Returns the number of registered keys in a `KemKeyring` handle, or `-1` if invalid.
#[unsafe(no_mangle)]
pub extern "C" fn quantaegis_wasm_kem_keyring_len(handle: i32) -> i32 {
    if handle <= 0 {
        return -1;
    }
    let Ok(idx) = usize::try_from(handle - 1) else {
        return -1;
    };
    let Ok(table) = KEM_KEYRINGS.lock() else {
        return -99;
    };
    let Some(Some(ring)) = table.get(idx) else {
        return -1;
    };
    i32::try_from(ring.len()).unwrap_or(-99)
}

/// Registers a `QASK` wire key in a `KemKeyring` handle.
///
/// `kid_mode`: `0` = unindexed, `1` = derived `kid` (written to `kid_out`), `2` = explicit `kid`.
/// Returns `0` when inserted, `1` when skipped unknown algorithm, or a negative status code.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn quantaegis_wasm_kem_keyring_add_wire_key(
    handle: i32,
    policy_id: u32,
    sk: *const u8,
    sk_len: usize,
    kid_mode: u32,
    kid: *const u8,
    kid_len: usize,
    ignore_unknown: u32,
    kem_wire_id_out: *mut u32,
    kid_out: *mut u8,
    kid_out_len: usize,
) -> i32 {
    if handle <= 0 {
        return -1;
    }
    let Ok(idx) = usize::try_from(handle - 1) else {
        return -1;
    };
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let sk_bytes = match unsafe { in_slice(sk, sk_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let mode = match unsafe { parse_wasm_kid_mode(kid_mode, kid, kid_len) } {
        Ok(m) => m,
        Err(rc) => return rc,
    };
    let Ok(mut table) = KEM_KEYRINGS.lock() else {
        return -99;
    };
    let Some(Some(ring)) = table.get_mut(idx) else {
        return -1;
    };

    if ignore_unknown != 0 {
        match AgileSecretKey::wire_algorithm(sk_bytes) {
            Ok(_) => {}
            Err(Error::UnsupportedAlgorithm) if sk_bytes.len() > 7 => {
                let wire_id = u16::from_be_bytes([sk_bytes[5], sk_bytes[6]]);
                if !kem_wire_id_out.is_null()
                    && let Err(rc) = unsafe { write_u32_out(kem_wire_id_out, u32::from(wire_id)) }
                {
                    return rc;
                }
                return 1;
            }
            Err(Error::UnsupportedAlgorithm) => return -4,
            Err(e) => return map_err(e),
        }
    }

    match mode {
        KidMode::Omit => match ring.add_wire_bytes(policy, sk_bytes) {
            Ok(KeyringInsertOutcome::Inserted { algorithm, .. }) => {
                if !kem_wire_id_out.is_null()
                    && let Err(rc) =
                        unsafe { write_u32_out(kem_wire_id_out, u32::from(algorithm.wire_id())) }
                {
                    return rc;
                }
                0
            }
            Ok(_) => -99,
            Err(e) => map_err(e),
        },
        KidMode::Derived => {
            let dst = match unsafe { exact_out::<KEY_ID_LEN>(kid_out, kid_out_len) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            match ring.try_add_wire_bytes_with_derived_kid(policy, sk_bytes) {
                Ok((KeyringInsertOutcome::Inserted { algorithm, .. }, derived_kid)) => {
                    dst.copy_from_slice(&derived_kid);
                    if !kem_wire_id_out.is_null()
                        && let Err(rc) = unsafe {
                            write_u32_out(kem_wire_id_out, u32::from(algorithm.wire_id()))
                        }
                    {
                        return rc;
                    }
                    0
                }
                Ok(_) => -99,
                Err(e) => map_err(e),
            }
        }
        KidMode::Explicit(id) => match ring.try_add_wire_bytes_with_kid(policy, sk_bytes, id) {
            Ok(KeyringInsertOutcome::Inserted { algorithm, .. }) => {
                if !kem_wire_id_out.is_null()
                    && let Err(rc) =
                        unsafe { write_u32_out(kem_wire_id_out, u32::from(algorithm.wire_id())) }
                {
                    return rc;
                }
                0
            }
            Ok(_) => -99,
            Err(e) => map_err(e),
        },
        _ => -12,
    }
}

/// Opens a QAEN v1 or v2 envelope against an indexed `KemKeyring` handle, writing 6 `u32`
/// metadata values `[version, kem_wire_id, aead_wire_id, key_index, attempts, has_kid]` to
/// `meta_out` when non-null.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn quantaegis_wasm_kem_keyring_open(
    handle: i32,
    policy_id: u32,
    opt_flags: u32,
    allowed_aead: u32,
    max_pt_len: u32,
    max_aad_len: u32,
    env: *const u8,
    env_len: usize,
    aad: *const u8,
    aad_len: usize,
    pt_out: *mut u8,
    pt_cap: usize,
    pt_len_out: *mut u32,
    meta_out: *mut u32,
) -> i32 {
    if handle <= 0 {
        return -1;
    }
    let Ok(idx) = usize::try_from(handle - 1) else {
        return -1;
    };
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let opts = match parse_wasm_envelope_options(opt_flags, allowed_aead, max_pt_len, max_aad_len) {
        Ok(o) => o,
        Err(rc) => return rc,
    };
    let env_bytes = match unsafe { in_slice(env, env_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let aad_bytes = match unsafe { in_slice(aad, aad_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let Ok(table) = KEM_KEYRINGS.lock() else {
        return -99;
    };
    let Some(Some(ring)) = table.get(idx) else {
        return -1;
    };
    let (pt, meta) = match ring.open_with_options(policy, opts, env_bytes, aad_bytes) {
        Ok((v, m)) => (SecretVec(v), m),
        Err(e) => return map_err(e),
    };
    if let Err(rc) = unsafe { write_var_out(&pt.0, pt_out, pt_cap, pt_len_out) } {
        return rc;
    }
    if !meta_out.is_null() {
        let fields = [
            u32::from(meta.version()),
            u32::from(meta.kem().wire_id()),
            u32::from(meta.aead().wire_id()),
            u32::try_from(meta.key_index()).unwrap_or(u32::MAX),
            u32::try_from(meta.attempts()).unwrap_or(u32::MAX),
            u32::from(meta.has_kid()),
        ];
        for (i, val) in fields.into_iter().enumerate() {
            // SAFETY: Caller allocates 6 * 4 = 24 writable bytes when `meta_out` is non-null.
            if let Err(rc) = unsafe { write_u32_out(meta_out.add(i), val) } {
                return rc;
            }
        }
    }
    0
}

/// Inspects leading bytes of a QAEN v2 stream and writes the `H || C[32]` prefix length to
/// `prefix_len_out`. Returns `1` if complete length is known, `0` if more bytes are needed, or
/// a negative status code if the fixed header is invalid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_stream_prefix_len(
    buf: *const u8,
    buf_len: usize,
    prefix_len_out: *mut u32,
) -> i32 {
    let bytes = match unsafe { in_slice(buf, buf_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    match Envelope::stream_prefix_len(bytes) {
        Ok(Some(n)) => {
            let Ok(n_u32) = u32::try_from(n) else {
                return -99;
            };
            if let Err(rc) = unsafe { write_u32_out(prefix_len_out, n_u32) } {
                return rc;
            }
            1
        }
        Ok(None) => 0,
        Err(e) => map_err(e),
    }
}

/// Inspects unauthenticated metadata from a QAEN v2 streaming header (`H` or `H || C || ...`).
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn quantaegis_wasm_stream_inspect_header(
    buf: *const u8,
    buf_len: usize,
    ver_out: *mut u32,
    kem_out: *mut u32,
    aead_out: *mut u32,
    ct_len_out: *mut u32,
    flags_out: *mut u32,
    has_kid_out: *mut u32,
    kid_out: *mut u8,
    kid_cap: usize,
) -> i32 {
    let bytes = match unsafe { in_slice(buf, buf_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let hdr = match Envelope::inspect_stream_header(bytes) {
        Ok(h) => h,
        Err(e) => return map_err(e),
    };
    if let Err(rc) = unsafe { write_u32_out(ver_out, u32::from(hdr.version())) } {
        return rc;
    }
    if let Err(rc) = unsafe { write_u32_out(kem_out, u32::from(hdr.kem().wire_id())) } {
        return rc;
    }
    if let Err(rc) = unsafe { write_u32_out(aead_out, u32::from(hdr.aead().wire_id())) } {
        return rc;
    }
    if let Err(rc) = unsafe {
        write_u32_out(
            ct_len_out,
            u32::try_from(hdr.kem_ct_len()).unwrap_or(u32::MAX),
        )
    } {
        return rc;
    }
    if let Err(rc) = unsafe { write_u32_out(flags_out, u32::from(hdr.flags())) } {
        return rc;
    }
    if let Err(rc) = unsafe { write_u32_out(has_kid_out, u32::from(hdr.has_kid())) } {
        return rc;
    }
    if let Some(kid) = hdr.kid() {
        let dst = match unsafe { exact_out::<KEY_ID_LEN>(kid_out, kid_cap) } {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        dst.copy_from_slice(kid);
    }
    0
}

/// Allocates a QAEN v2 streaming sealer handle and writes `H || C[32]` to `prefix_out`.
/// Returns handle `>= 1` on success, or a negative status code.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments, clippy::similar_names)]
pub unsafe extern "C" fn quantaegis_wasm_stream_sealer_new(
    policy_id: u32,
    pk: *const u8,
    pk_len: usize,
    aead_wire_id: u32,
    kid_mode: u32,
    kid: *const u8,
    kid_len: usize,
    require_kid: u32,
    allowed_aead: u32,
    max_pt_lo: u32,
    max_pt_hi: u32,
    max_aad_len: u32,
    aad: *const u8,
    aad_len: usize,
    prefix_out: *mut u8,
    prefix_cap: usize,
    prefix_len_out: *mut u32,
) -> i32 {
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let aead = match parse_aead_wire_id(aead_wire_id) {
        Ok(a) => a,
        Err(rc) => return rc,
    };
    let mode = match unsafe { parse_wasm_kid_mode(kid_mode, kid, kid_len) } {
        Ok(m) => m,
        Err(rc) => return rc,
    };
    let opts = match parse_wasm_stream_options(
        require_kid,
        allowed_aead,
        max_pt_lo,
        max_pt_hi,
        max_aad_len,
    ) {
        Ok(o) => o,
        Err(rc) => return rc,
    };
    let pk_bytes = match unsafe { in_slice(pk, pk_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let aad_bytes = match unsafe { in_slice(aad, aad_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let parsed_pk = match AgilePublicKey::from_wire_bytes(policy, pk_bytes) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    let mut rng = HostRng;
    let (sealer, prefix) = match EnvelopeStreamSealer::new_with_rng(
        policy, &parsed_pk, aead, mode, opts, aad_bytes, &mut rng,
    ) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    if let Err(rc) = unsafe { write_var_out(&prefix, prefix_out, prefix_cap, prefix_len_out) } {
        return rc;
    }
    let Ok(mut table) = STREAM_SEALERS.lock() else {
        return -99;
    };
    if let Some((idx, slot)) = table.iter_mut().enumerate().find(|(_, s)| s.is_none()) {
        *slot = Some(sealer);
        return i32::try_from(idx + 1).unwrap_or(-99);
    }
    if table.len() >= MAX_KEYRING_HANDLES {
        return -99;
    }
    table.push(Some(sealer));
    i32::try_from(table.len()).unwrap_or(-99)
}

/// Pushes plaintext bytes into a QAEN v2 streaming sealer handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_stream_sealer_push(
    handle: i32,
    pt: *const u8,
    pt_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len_out: *mut u32,
) -> i32 {
    if handle <= 0 {
        return -1;
    }
    let Ok(idx) = usize::try_from(handle - 1) else {
        return -1;
    };
    let pt_bytes = match unsafe { in_slice(pt, pt_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let Ok(mut table) = STREAM_SEALERS.lock() else {
        return -99;
    };
    let Some(slot) = table.get_mut(idx) else {
        return -1;
    };
    let Some(sealer) = slot.as_mut() else {
        return -1;
    };
    let ct = match sealer.push(pt_bytes) {
        Ok(v) => v,
        Err(e) => {
            *slot = None;
            return map_err(e);
        }
    };
    if let Err(rc) = unsafe { write_var_out(&ct, out, out_cap, out_len_out) } {
        *slot = None;
        return rc;
    }
    0
}

/// Finishes a QAEN v2 streaming sealer handle, emits the final record, and frees & zeroizes the slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_stream_sealer_finish(
    handle: i32,
    out: *mut u8,
    out_cap: usize,
    out_len_out: *mut u32,
) -> i32 {
    if handle <= 0 {
        return -1;
    }
    let Ok(idx) = usize::try_from(handle - 1) else {
        return -1;
    };
    let Ok(mut table) = STREAM_SEALERS.lock() else {
        return -99;
    };
    let Some(slot) = table.get_mut(idx) else {
        return -1;
    };
    let Some(sealer) = slot.take() else {
        return -1;
    };
    let ct = match sealer.finish() {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    match unsafe { write_var_out(&ct, out, out_cap, out_len_out) } {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

/// Zeroizes and frees a QAEN v2 streaming sealer handle.
#[unsafe(no_mangle)]
pub extern "C" fn quantaegis_wasm_stream_sealer_free(handle: i32) -> i32 {
    if handle <= 0 {
        return -1;
    }
    let Ok(idx) = usize::try_from(handle - 1) else {
        return -1;
    };
    let Ok(mut table) = STREAM_SEALERS.lock() else {
        return -99;
    };
    let Some(slot) = table.get_mut(idx) else {
        return -1;
    };
    if slot.take().is_some() { 0 } else { -1 }
}

/// Allocates a QAEN v2 streaming opener handle from a single `QASK` wire key and `H || C[32]` prefix.
/// Returns handle `>= 1` on success, or a negative status code.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn quantaegis_wasm_stream_opener_new(
    policy_id: u32,
    sk: *const u8,
    sk_len: usize,
    require_kid: u32,
    allowed_aead: u32,
    max_pt_lo: u32,
    max_pt_hi: u32,
    max_aad_len: u32,
    prefix: *const u8,
    prefix_len: usize,
    aad: *const u8,
    aad_len: usize,
) -> i32 {
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let opts = match parse_wasm_stream_options(
        require_kid,
        allowed_aead,
        max_pt_lo,
        max_pt_hi,
        max_aad_len,
    ) {
        Ok(o) => o,
        Err(rc) => return rc,
    };
    let sk_bytes = match unsafe { in_slice(sk, sk_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let prefix_bytes = match unsafe { in_slice(prefix, prefix_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let aad_bytes = match unsafe { in_slice(aad, aad_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let hdr = match Envelope::inspect_stream_header(prefix_bytes) {
        Ok(h) => h,
        Err(e) => return map_err(e),
    };
    if let Err(e) = policy.validate_kem(hdr.kem()) {
        return map_err(e);
    }
    let parsed_sk = match AgileSecretKey::from_wire_bytes(policy, sk_bytes) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    let opener = match EnvelopeStreamOpener::new(policy, &parsed_sk, opts, prefix_bytes, aad_bytes)
    {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    let Ok(mut table) = STREAM_OPENERS.lock() else {
        return -99;
    };
    if let Some((idx, slot)) = table.iter_mut().enumerate().find(|(_, s)| s.is_none()) {
        *slot = Some(opener);
        return i32::try_from(idx + 1).unwrap_or(-99);
    }
    if table.len() >= MAX_KEYRING_HANDLES {
        return -99;
    }
    table.push(Some(opener));
    i32::try_from(table.len()).unwrap_or(-99)
}

/// Allocates a QAEN v2 streaming opener handle from an indexed `KemKeyring` handle and `H || C[32]` prefix.
/// Returns handle `>= 1` on success, or a negative status code.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn quantaegis_wasm_stream_opener_new_with_keyring(
    ring_handle: i32,
    policy_id: u32,
    require_kid: u32,
    allowed_aead: u32,
    max_pt_lo: u32,
    max_pt_hi: u32,
    max_aad_len: u32,
    prefix: *const u8,
    prefix_len: usize,
    aad: *const u8,
    aad_len: usize,
) -> i32 {
    if ring_handle <= 0 {
        return -1;
    }
    let Ok(ring_idx) = usize::try_from(ring_handle - 1) else {
        return -1;
    };
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let opts = match parse_wasm_stream_options(
        require_kid,
        allowed_aead,
        max_pt_lo,
        max_pt_hi,
        max_aad_len,
    ) {
        Ok(o) => o,
        Err(rc) => return rc,
    };
    let prefix_bytes = match unsafe { in_slice(prefix, prefix_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let aad_bytes = match unsafe { in_slice(aad, aad_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let opener = {
        let Ok(rings) = KEM_KEYRINGS.lock() else {
            return -99;
        };
        let Some(Some(ring)) = rings.get(ring_idx) else {
            return -1;
        };
        match ring.open_stream(policy, opts, prefix_bytes, aad_bytes) {
            Ok(v) => v,
            Err(e) => return map_err(e),
        }
    };
    let Ok(mut table) = STREAM_OPENERS.lock() else {
        return -99;
    };
    if let Some((idx, slot)) = table.iter_mut().enumerate().find(|(_, s)| s.is_none()) {
        *slot = Some(opener);
        return i32::try_from(idx + 1).unwrap_or(-99);
    }
    if table.len() >= MAX_KEYRING_HANDLES {
        return -99;
    }
    table.push(Some(opener));
    i32::try_from(table.len()).unwrap_or(-99)
}

/// Pushes ciphertext record bytes into a QAEN v2 streaming opener handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_stream_opener_push(
    handle: i32,
    ct: *const u8,
    ct_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len_out: *mut u32,
) -> i32 {
    if handle <= 0 {
        return -1;
    }
    let Ok(idx) = usize::try_from(handle - 1) else {
        return -1;
    };
    let ct_bytes = match unsafe { in_slice(ct, ct_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let Ok(mut table) = STREAM_OPENERS.lock() else {
        return -99;
    };
    let Some(slot) = table.get_mut(idx) else {
        return -1;
    };
    let Some(opener) = slot.as_mut() else {
        return -1;
    };
    let pt = match opener.push(ct_bytes) {
        Ok(v) => SecretVec(v),
        Err(e) => {
            *slot = None;
            return map_err(e);
        }
    };
    if let Err(rc) = unsafe { write_var_out(&pt.0, out, out_cap, out_len_out) } {
        *slot = None;
        return rc;
    }
    0
}

/// Finishes a QAEN v2 streaming opener handle, verifying EOF & zero trailing bytes, freeing the
/// slot, and writing 10 `u32` metadata fields `[version, kem, aead, key_index, attempts, has_kid,
/// total_pt_lo, total_pt_hi, rec_count_lo, rec_count_hi]` to `meta_out` when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_stream_opener_finish(
    handle: i32,
    meta_out: *mut u32,
) -> i32 {
    if handle <= 0 {
        return -1;
    }
    let Ok(idx) = usize::try_from(handle - 1) else {
        return -1;
    };
    let Ok(mut table) = STREAM_OPENERS.lock() else {
        return -99;
    };
    let Some(slot) = table.get_mut(idx) else {
        return -1;
    };
    let Some(opener) = slot.take() else {
        return -1;
    };
    let meta = match opener.finish() {
        Ok(m) => m,
        Err(e) => return map_err(e),
    };
    if !meta_out.is_null() {
        let total = meta.total_plaintext_len();
        let recs = meta.record_count();
        #[allow(clippy::cast_possible_truncation)]
        let fields = [
            u32::from(meta.header().version()),
            u32::from(meta.header().kem().wire_id()),
            u32::from(meta.header().aead().wire_id()),
            u32::try_from(meta.key_index()).unwrap_or(u32::MAX),
            u32::try_from(meta.attempts()).unwrap_or(u32::MAX),
            u32::from(meta.header().has_kid()),
            total as u32,
            (total >> 32) as u32,
            recs as u32,
            (recs >> 32) as u32,
        ];
        for (i, val) in fields.into_iter().enumerate() {
            // SAFETY: Caller allocates 10 * 4 = 40 writable bytes when `meta_out` is non-null.
            if let Err(rc) = unsafe { write_u32_out(meta_out.add(i), val) } {
                return rc;
            }
        }
    }
    0
}

/// Zeroizes and frees a QAEN v2 streaming opener handle.
#[unsafe(no_mangle)]
pub extern "C" fn quantaegis_wasm_stream_opener_free(handle: i32) -> i32 {
    if handle <= 0 {
        return -1;
    }
    let Ok(idx) = usize::try_from(handle - 1) else {
        return -1;
    };
    let Ok(mut table) = STREAM_OPENERS.lock() else {
        return -99;
    };
    let Some(slot) = table.get_mut(idx) else {
        return -1;
    };
    if slot.take().is_some() { 0 } else { -1 }
}

/// Experimental single-shot IETF HPKE Base seal returning separate `enc` and `ct_tag`.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments, clippy::similar_names)]
pub unsafe extern "C" fn quantaegis_wasm_hpke_base_seal(
    policy_id: u32,
    kem_id: u32,
    kdf_id: u32,
    aead_id: u32,
    pk: *const u8,
    pk_len: usize,
    info: *const u8,
    info_len: usize,
    aad: *const u8,
    aad_len: usize,
    pt: *const u8,
    pt_len: usize,
    enc_out: *mut u8,
    enc_cap: usize,
    enc_len_out: *mut u32,
    ct_out: *mut u8,
    ct_cap: usize,
    ct_len_out: *mut u32,
) -> i32 {
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let suite = match parse_wasm_hpke_suite(kem_id, kdf_id, aead_id) {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    if let Err(e) = policy.validate_kem(suite.kem().kem_algorithm()) {
        return map_err(e);
    }
    let pk_bytes = match unsafe { in_slice(pk, pk_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let info_bytes = match unsafe { in_slice(info, info_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let aad_bytes = match unsafe { in_slice(aad, aad_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let pt_bytes = match unsafe { in_slice(pt, pt_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let parsed_pk = match parse_wasm_hpke_pk(policy, suite, pk_bytes) {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let mut rng = HostRng;
    let (enc, ct_tag) = match HpkeBase::seal_with_rng(
        policy, suite, &parsed_pk, info_bytes, aad_bytes, pt_bytes, &mut rng,
    ) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    if let Err(rc) = unsafe { write_var_out(&enc, enc_out, enc_cap, enc_len_out) } {
        return rc;
    }
    match unsafe { write_var_out(&ct_tag, ct_out, ct_cap, ct_len_out) } {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

/// Experimental single-shot IETF HPKE Base open taking separate `enc` and `ct_tag`.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn quantaegis_wasm_hpke_base_open(
    policy_id: u32,
    kem_id: u32,
    kdf_id: u32,
    aead_id: u32,
    sk: *const u8,
    sk_len: usize,
    enc: *const u8,
    enc_len: usize,
    info: *const u8,
    info_len: usize,
    aad: *const u8,
    aad_len: usize,
    ct: *const u8,
    ct_len: usize,
    pt_out: *mut u8,
    pt_cap: usize,
    pt_len_out: *mut u32,
) -> i32 {
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let suite = match parse_wasm_hpke_suite(kem_id, kdf_id, aead_id) {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    if let Err(e) = policy.validate_kem(suite.kem().kem_algorithm()) {
        return map_err(e);
    }
    let sk_bytes = match unsafe { in_slice(sk, sk_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let enc_bytes = match unsafe { in_slice(enc, enc_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let info_bytes = match unsafe { in_slice(info, info_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let aad_bytes = match unsafe { in_slice(aad, aad_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let ct_bytes = match unsafe { in_slice(ct, ct_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let parsed_sk = match parse_wasm_hpke_sk(policy, suite, sk_bytes) {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let pt = match HpkeBase::open(
        policy, suite, &parsed_sk, enc_bytes, info_bytes, aad_bytes, ct_bytes,
    ) {
        Ok(v) => SecretVec(v),
        Err(e) => return map_err(e),
    };
    match unsafe { write_var_out(&pt.0, pt_out, pt_cap, pt_len_out) } {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

fn parse_wasm_cms_aead(id: u32) -> core::result::Result<CmsContentAead, i32> {
    match id {
        1 => Ok(CmsContentAead::Aes128Gcm),
        2 => Ok(CmsContentAead::Aes256Gcm),
        _ => Err(-12),
    }
}

fn parse_wasm_cms_wrap(id: u32) -> core::result::Result<Option<CmsKeyWrap>, i32> {
    match id {
        0 => Ok(None),
        1 => Ok(Some(CmsKeyWrap::Aes128Wrap)),
        2 => Ok(Some(CmsKeyWrap::Aes256Wrap)),
        _ => Err(-12),
    }
}

fn cms_aead_to_u32(aead: CmsContentAead) -> u32 {
    match aead {
        CmsContentAead::Aes128Gcm => 1,
        CmsContentAead::Aes256Gcm => 2,
        _ => 0,
    }
}

fn cms_wrap_to_u32(wrap: CmsKeyWrap) -> u32 {
    match wrap {
        CmsKeyWrap::Aes128Wrap => 1,
        CmsKeyWrap::Aes256Wrap => 2,
        _ => 0,
    }
}

fn parse_wasm_cms_pk(
    policy: SecurityPolicy,
    bytes: &[u8],
) -> core::result::Result<AgilePublicKey, i32> {
    if bytes.starts_with(b"QAPK") {
        AgilePublicKey::from_wire_bytes(policy, bytes).map_err(map_err)
    } else {
        rfc9935::decode_spki_der(policy, bytes).map_err(map_err)
    }
}

fn parse_wasm_cms_sk(
    policy: SecurityPolicy,
    bytes: &[u8],
) -> core::result::Result<AgileSecretKey, i32> {
    if bytes.starts_with(b"QASK") {
        AgileSecretKey::from_wire_bytes(policy, bytes).map_err(map_err)
    } else {
        rfc9935::decode_pkcs8_der(policy, bytes).map_err(map_err)
    }
}

fn read_u32_le(cur: &mut &[u8]) -> core::result::Result<u32, i32> {
    if cur.len() < 4 {
        return Err(-2);
    }
    let val = u32::from_le_bytes([cur[0], cur[1], cur[2], cur[3]]);
    *cur = &cur[4..];
    Ok(val)
}

fn read_slice_le<'a>(cur: &mut &'a [u8]) -> core::result::Result<&'a [u8], i32> {
    let len = read_u32_le(cur)? as usize;
    if cur.len() < len {
        return Err(-2);
    }
    let (head, tail) = cur.split_at(len);
    *cur = tail;
    Ok(head)
}

type ParsedCmsRecipientEntry<'a> = (
    AgilePublicKey,
    Vec<u8>,
    Option<&'a [u8]>,
    Option<CmsKeyWrap>,
);

/// Encrypts `pt` into DER-encoded CMS `AuthEnvelopedData` for one or more ML-KEM recipients.
///
/// `recips_blob` format (little-endian):
/// `count:u32 | (pk_len:u32 | pk | ski_len:u32 | ski | ukm_flag:u32 | ukm_len:u32 | ukm | wrap_id:u32)*`
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments, clippy::similar_names)]
pub unsafe extern "C" fn quantaegis_wasm_cms_encrypt(
    policy_id: u32,
    content_aead_id: u32,
    recips_blob: *const u8,
    recips_blob_len: usize,
    auth_attrs: *const u8,
    auth_attrs_len: usize,
    max_pt_len: u32,
    max_recipients: u32,
    pt: *const u8,
    pt_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len_out: *mut u32,
) -> i32 {
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let aead = match parse_wasm_cms_aead(content_aead_id) {
        Ok(a) => a,
        Err(rc) => return rc,
    };
    let mut cur = match unsafe { in_slice(recips_blob, recips_blob_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let auth_attrs_bytes = match unsafe { in_slice(auth_attrs, auth_attrs_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let pt_bytes = match unsafe { in_slice(pt, pt_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let count = match read_u32_le(&mut cur) {
        Ok(c) => c as usize,
        Err(rc) => return rc,
    };
    let max_recips = max_recipients as usize;
    if count == 0 || count > max_recips {
        return -2;
    }
    let mut parsed_entries: Vec<ParsedCmsRecipientEntry<'_>> = Vec::with_capacity(count);
    for _ in 0..count {
        let pk_bytes = match read_slice_le(&mut cur) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let ski_bytes = match read_slice_le(&mut cur) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let has_ukm = match read_u32_le(&mut cur) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let ukm_bytes = match read_slice_le(&mut cur) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let wrap_id = match read_u32_le(&mut cur) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let wrap = match parse_wasm_cms_wrap(wrap_id) {
            Ok(w) => w,
            Err(rc) => return rc,
        };
        let pk = match parse_wasm_cms_pk(policy, pk_bytes) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let ukm = if has_ukm != 0 { Some(ukm_bytes) } else { None };
        parsed_entries.push((pk, ski_bytes.to_vec(), ukm, wrap));
    }
    if !cur.is_empty() {
        return -2;
    }

    let mut recips = Vec::with_capacity(parsed_entries.len());
    for (pk, ski, ukm, wrap) in &parsed_entries {
        let mut r = CmsRecipient::with_ski(ski.clone(), pk);
        if let Some(u) = *ukm {
            r = r.with_ukm(u);
        }
        if let Some(w) = *wrap {
            r = r.with_wrap(w);
        }
        recips.push(r);
    }

    let mut opts = CmsOptions::new()
        .with_max_plaintext_len(max_pt_len as usize)
        .with_max_recipients(max_recips);
    if !auth_attrs_bytes.is_empty() {
        opts = opts.with_auth_attrs_body_der(auth_attrs_bytes.to_vec());
    }
    let mut rng = HostRng;
    let der = match CmsAuthEnvelopedData::encrypt_with_rng(
        policy, aead, &recips, pt_bytes, &opts, &mut rng,
    ) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    match unsafe { write_var_out(&der, out, out_cap, out_len_out) } {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

/// Decrypts DER-encoded CMS `AuthEnvelopedData` with `sk` (`QASK` or RFC 9935 PKCS#8 DER).
///
/// Writes `[content_aead_id, kem_wire_id, wrap_id, recipient_index, has_ukm, has_auth_attrs]`
/// to `meta_out` when non-null.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments, clippy::similar_names)]
pub unsafe extern "C" fn quantaegis_wasm_cms_decrypt(
    policy_id: u32,
    sk: *const u8,
    sk_len: usize,
    expected_ski: *const u8,
    expected_ski_len: usize,
    max_pt_len: u32,
    max_recipients: u32,
    der: *const u8,
    der_len: usize,
    pt_out: *mut u8,
    pt_cap: usize,
    pt_len_out: *mut u32,
    meta_out: *mut u32,
) -> i32 {
    let policy = match parse_policy_id(policy_id) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let sk_bytes = match unsafe { in_slice(sk, sk_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let ski_bytes = match unsafe { in_slice(expected_ski, expected_ski_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let der_bytes = match unsafe { in_slice(der, der_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let parsed_sk = match parse_wasm_cms_sk(policy, sk_bytes) {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let expected_rid = if ski_bytes.is_empty() {
        None
    } else {
        Some(CmsRecipientId::SubjectKeyIdentifier(ski_bytes.to_vec()))
    };
    let opts = CmsOptions::new()
        .with_max_plaintext_len(max_pt_len as usize)
        .with_max_recipients(max_recipients as usize);
    let (pt, meta) = match CmsAuthEnvelopedData::decrypt(
        policy,
        &parsed_sk,
        expected_rid.as_ref(),
        der_bytes,
        &opts,
    ) {
        Ok((v, m)) => (SecretVec(v), m),
        Err(e) => return map_err(e),
    };
    if let Err(rc) = unsafe { write_var_out(&pt.0, pt_out, pt_cap, pt_len_out) } {
        return rc;
    }
    if !meta_out.is_null() {
        let fields = [
            cms_aead_to_u32(meta.content_aead()),
            u32::from(meta.kem().wire_id()),
            cms_wrap_to_u32(meta.wrap()),
            u32::try_from(meta.recipient_index()).unwrap_or(u32::MAX),
            u32::from(meta.has_ukm()),
            u32::from(meta.has_auth_attrs()),
        ];
        for (i, val) in fields.into_iter().enumerate() {
            // SAFETY: Caller allocates 6 * 4 = 24 writable bytes when `meta_out` is non-null.
            if let Err(rc) = unsafe { write_u32_out(meta_out.add(i), val) } {
                return rc;
            }
        }
    }
    0
}

/// Encodes CMS DER bytes into an RFC 7468 `-----BEGIN CMS-----` PEM UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_cms_encode_pem(
    der: *const u8,
    der_len: usize,
    pem_out: *mut u8,
    pem_cap: usize,
    pem_len_out: *mut u32,
) -> i32 {
    let der_bytes = match unsafe { in_slice(der, der_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let pem = match CmsAuthEnvelopedData::encode_pem(der_bytes) {
        Ok(s) => s,
        Err(e) => return map_err(e),
    };
    match unsafe { write_var_out(pem.as_bytes(), pem_out, pem_cap, pem_len_out) } {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

/// Decodes a `-----BEGIN CMS-----` PEM UTF-8 string into CMS DER bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_cms_decode_pem(
    pem: *const u8,
    pem_len: usize,
    der_out: *mut u8,
    der_cap: usize,
    der_len_out: *mut u32,
) -> i32 {
    let pem_bytes = match unsafe { in_slice(pem, pem_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let Ok(pem_str) = core::str::from_utf8(pem_bytes) else {
        return -5;
    };
    let der = match CmsAuthEnvelopedData::decode_pem(pem_str) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    match unsafe { write_var_out(&der, der_out, der_cap, der_len_out) } {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

macro_rules! define_wasm_ml_dsa {
    ($scheme:ident, $mod_name:ident, $keygen:ident, $from_seed:ident, $sign:ident, $sign_det:ident, $verify:ident) => {
        /// Generates an ML-DSA keypair using the `WebCrypto` host CSPRNG.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $keygen(
            pk_out: *mut u8,
            pk_len: usize,
            sk_out: *mut u8,
            sk_len: usize,
        ) -> i32 {
            let pk_dst = match unsafe { exact_out::<{ $mod_name::PK_LEN }>(pk_out, pk_len) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let sk_dst = match unsafe { exact_out::<{ $mod_name::SK_LEN }>(sk_out, sk_len) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let mut rng = HostRng;
            let mut vk = $mod_name::VerifyingKey::zeroed();
            let mut sk = $mod_name::SigningKey::zeroed();
            if let Err(e) = $scheme::keygen_into(&mut rng, &mut vk, &mut sk) {
                return map_err(e);
            }
            pk_dst.copy_from_slice(vk.as_bytes());
            sk_dst.copy_from_slice(sk.expose_bytes());
            0
        }

        /// Derives an ML-DSA keypair deterministically from a 32-byte seed `xi`.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $from_seed(
            seed: *const u8,
            seed_len: usize,
            pk_out: *mut u8,
            pk_len: usize,
            sk_out: *mut u8,
            sk_len: usize,
        ) -> i32 {
            let seed_arr = match unsafe { exact_in::<32>(seed, seed_len) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let pk_dst = match unsafe { exact_out::<{ $mod_name::PK_LEN }>(pk_out, pk_len) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let sk_dst = match unsafe { exact_out::<{ $mod_name::SK_LEN }>(sk_out, sk_len) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let mut vk = $mod_name::VerifyingKey::zeroed();
            let mut sk = $mod_name::SigningKey::zeroed();
            $scheme::from_seed_into(seed_arr, &mut vk, &mut sk);
            pk_dst.copy_from_slice(vk.as_bytes());
            sk_dst.copy_from_slice(sk.expose_bytes());
            0
        }

        /// Signs `msg` with context `ctx` in hedged mode.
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
        ) -> i32 {
            let sk_bytes = match unsafe { in_slice(sk, sk_len, false) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let msg_bytes = match unsafe { in_slice(msg, msg_len, true) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let ctx_bytes = match unsafe { in_slice(ctx, ctx_len, true) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let sig_dst = match unsafe { exact_out::<{ $mod_name::SIG_LEN }>(sig_out, sig_len) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let parsed_sk = match $mod_name::SigningKey::from_bytes(sk_bytes) {
                Ok(v) => v,
                Err(e) => return map_err(e),
            };
            let mut rng = HostRng;
            match parsed_sk.sign_into(msg_bytes, ctx_bytes, &mut rng, sig_dst) {
                Ok(()) => 0,
                Err(e) => map_err(e),
            }
        }

        /// Signs `msg` with context `ctx` in deterministic mode (`rnd = 0`).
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
        ) -> i32 {
            let sk_bytes = match unsafe { in_slice(sk, sk_len, false) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let msg_bytes = match unsafe { in_slice(msg, msg_len, true) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let ctx_bytes = match unsafe { in_slice(ctx, ctx_len, true) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let sig_dst = match unsafe { exact_out::<{ $mod_name::SIG_LEN }>(sig_out, sig_len) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let parsed_sk = match $mod_name::SigningKey::from_bytes(sk_bytes) {
                Ok(v) => v,
                Err(e) => return map_err(e),
            };
            match parsed_sk.sign_deterministic_into(msg_bytes, ctx_bytes, sig_dst) {
                Ok(()) => 0,
                Err(e) => map_err(e),
            }
        }

        /// Verifies an ML-DSA signature over `msg` and `ctx`.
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
        ) -> i32 {
            let pk_bytes = match unsafe { in_slice(pk, pk_len, false) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let msg_bytes = match unsafe { in_slice(msg, msg_len, true) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let ctx_bytes = match unsafe { in_slice(ctx, ctx_len, true) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let sig_bytes = match unsafe { in_slice(sig, sig_len, false) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let parsed_vk = match $mod_name::VerifyingKey::from_bytes(pk_bytes) {
                Ok(v) => v,
                Err(e) => return map_err(e),
            };
            match parsed_vk.verify_bytes(msg_bytes, ctx_bytes, sig_bytes) {
                Ok(()) => 0,
                Err(e) => map_err(e),
            }
        }
    };
}

define_wasm_ml_dsa!(
    MlDsa44,
    ml_dsa_44,
    quantaegis_wasm_ml_dsa_44_keygen,
    quantaegis_wasm_ml_dsa_44_from_seed,
    quantaegis_wasm_ml_dsa_44_sign,
    quantaegis_wasm_ml_dsa_44_sign_deterministic,
    quantaegis_wasm_ml_dsa_44_verify
);
define_wasm_ml_dsa!(
    MlDsa65,
    ml_dsa_65,
    quantaegis_wasm_ml_dsa_65_keygen,
    quantaegis_wasm_ml_dsa_65_from_seed,
    quantaegis_wasm_ml_dsa_65_sign,
    quantaegis_wasm_ml_dsa_65_sign_deterministic,
    quantaegis_wasm_ml_dsa_65_verify
);
define_wasm_ml_dsa!(
    MlDsa87,
    ml_dsa_87,
    quantaegis_wasm_ml_dsa_87_keygen,
    quantaegis_wasm_ml_dsa_87_from_seed,
    quantaegis_wasm_ml_dsa_87_sign,
    quantaegis_wasm_ml_dsa_87_sign_deterministic,
    quantaegis_wasm_ml_dsa_87_verify
);

/// Generates a composite `MLDSA65-Ed25519-SHA512` keypair (`pk = 1984 B`, `sk = 64 B`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_mldsa65_ed25519_keygen(
    pk_out: *mut u8,
    pk_len: usize,
    sk_out: *mut u8,
    sk_len: usize,
) -> i32 {
    let pk_dst = match unsafe { exact_out::<{ mldsa65_ed25519::PK_LEN }>(pk_out, pk_len) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let sk_dst = match unsafe { exact_out::<{ mldsa65_ed25519::SK_LEN }>(sk_out, sk_len) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let mut rng = HostRng;
    let (vk, sk) = match MlDsa65Ed25519::keygen(&mut rng) {
        Ok(p) => p,
        Err(e) => return map_err(e),
    };
    pk_dst.copy_from_slice(vk.as_bytes());
    sk_dst.copy_from_slice(sk.expose_bytes());
    0
}

/// Derives a composite `MLDSA65-Ed25519-SHA512` keypair from a 64-byte composite seed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_wasm_mldsa65_ed25519_from_seed(
    seed: *const u8,
    seed_len: usize,
    pk_out: *mut u8,
    pk_len: usize,
    sk_out: *mut u8,
    sk_len: usize,
) -> i32 {
    let seed_arr = match unsafe { exact_in::<{ mldsa65_ed25519::SK_LEN }>(seed, seed_len) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let pk_dst = match unsafe { exact_out::<{ mldsa65_ed25519::PK_LEN }>(pk_out, pk_len) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let sk_dst = match unsafe { exact_out::<{ mldsa65_ed25519::SK_LEN }>(sk_out, sk_len) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let (vk, sk) = MlDsa65Ed25519::from_seed(seed_arr);
    pk_dst.copy_from_slice(vk.as_bytes());
    sk_dst.copy_from_slice(sk.expose_bytes());
    0
}

/// Signs `msg` with context `ctx` using composite `MLDSA65-Ed25519-SHA512` (hedged mode).
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn quantaegis_wasm_mldsa65_ed25519_sign(
    sk: *const u8,
    sk_len: usize,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig_out: *mut u8,
    sig_len: usize,
) -> i32 {
    let sk_bytes = match unsafe { in_slice(sk, sk_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let msg_bytes = match unsafe { in_slice(msg, msg_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let ctx_bytes = match unsafe { in_slice(ctx, ctx_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let sig_dst = match unsafe { exact_out::<{ mldsa65_ed25519::SIG_LEN }>(sig_out, sig_len) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let parsed_sk = match mldsa65_ed25519::SigningKey::from_bytes(sk_bytes) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    let mut rng = HostRng;
    let sig = match MlDsa65Ed25519::sign(&parsed_sk, msg_bytes, ctx_bytes, &mut rng) {
        Ok(s) => s,
        Err(e) => return map_err(e),
    };
    sig_dst.copy_from_slice(sig.as_bytes());
    0
}

/// Signs `msg` with context `ctx` using composite `MLDSA65-Ed25519-SHA512` (deterministic mode).
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn quantaegis_wasm_mldsa65_ed25519_sign_deterministic(
    sk: *const u8,
    sk_len: usize,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig_out: *mut u8,
    sig_len: usize,
) -> i32 {
    let sk_bytes = match unsafe { in_slice(sk, sk_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let msg_bytes = match unsafe { in_slice(msg, msg_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let ctx_bytes = match unsafe { in_slice(ctx, ctx_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let sig_dst = match unsafe { exact_out::<{ mldsa65_ed25519::SIG_LEN }>(sig_out, sig_len) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let parsed_sk = match mldsa65_ed25519::SigningKey::from_bytes(sk_bytes) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    let sig = match MlDsa65Ed25519::sign_deterministic(&parsed_sk, msg_bytes, ctx_bytes) {
        Ok(s) => s,
        Err(e) => return map_err(e),
    };
    sig_dst.copy_from_slice(sig.as_bytes());
    0
}

/// Verifies a composite `MLDSA65-Ed25519-SHA512` signature.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn quantaegis_wasm_mldsa65_ed25519_verify(
    pk: *const u8,
    pk_len: usize,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    let pk_bytes = match unsafe { in_slice(pk, pk_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let msg_bytes = match unsafe { in_slice(msg, msg_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let ctx_bytes = match unsafe { in_slice(ctx, ctx_len, true) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let sig_bytes = match unsafe { in_slice(sig, sig_len, false) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    match mldsa65_ed25519::VerifyingKey::verify_encoded(pk_bytes, msg_bytes, ctx_bytes, sig_bytes) {
        Ok(()) => 0,
        Err(e) => map_err(e),
    }
}

macro_rules! define_wasm_slh_dsa {
    ($scheme:ident, $mod_name:ident, $keygen:ident, $sign:ident, $sign_det:ident, $verify:ident) => {
        /// Generates a FIPS 205 SLH-DSA keypair using the `WebCrypto` host CSPRNG.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $keygen(
            pk_out: *mut u8,
            pk_len: usize,
            sk_out: *mut u8,
            sk_len: usize,
        ) -> i32 {
            let pk_dst = match unsafe { exact_out::<{ $mod_name::PK_LEN }>(pk_out, pk_len) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let sk_dst = match unsafe { exact_out::<{ $mod_name::SK_LEN }>(sk_out, sk_len) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let mut rng = HostRng;
            let (vk, sk) = match $scheme::keygen(&mut rng) {
                Ok(p) => p,
                Err(e) => return map_err(e),
            };
            pk_dst.copy_from_slice(vk.as_bytes());
            sk_dst.copy_from_slice(sk.expose_bytes());
            0
        }

        /// Signs `msg` with context `ctx` directly into WASM linear memory (hedged mode).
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
        ) -> i32 {
            let sk_bytes = match unsafe { in_slice(sk, sk_len, false) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let msg_bytes = match unsafe { in_slice(msg, msg_len, true) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let ctx_bytes = match unsafe { in_slice(ctx, ctx_len, true) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let sig_dst = match unsafe { exact_out::<{ $mod_name::SIG_LEN }>(sig_out, sig_len) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let parsed_sk = match $mod_name::SigningKey::from_bytes(sk_bytes) {
                Ok(v) => v,
                Err(e) => return map_err(e),
            };
            let mut rng = HostRng;
            match parsed_sk.sign_into(msg_bytes, ctx_bytes, &mut rng, sig_dst) {
                Ok(()) => 0,
                Err(e) => map_err(e),
            }
        }

        /// Signs `msg` with context `ctx` directly into WASM linear memory (deterministic mode).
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
        ) -> i32 {
            let sk_bytes = match unsafe { in_slice(sk, sk_len, false) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let msg_bytes = match unsafe { in_slice(msg, msg_len, true) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let ctx_bytes = match unsafe { in_slice(ctx, ctx_len, true) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let sig_dst = match unsafe { exact_out::<{ $mod_name::SIG_LEN }>(sig_out, sig_len) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let parsed_sk = match $mod_name::SigningKey::from_bytes(sk_bytes) {
                Ok(v) => v,
                Err(e) => return map_err(e),
            };
            match parsed_sk.sign_deterministic_into(msg_bytes, ctx_bytes, sig_dst) {
                Ok(()) => 0,
                Err(e) => map_err(e),
            }
        }

        /// Verifies a FIPS 205 SLH-DSA signature directly in WASM linear memory.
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
        ) -> i32 {
            let pk_bytes = match unsafe { in_slice(pk, pk_len, false) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let msg_bytes = match unsafe { in_slice(msg, msg_len, true) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let ctx_bytes = match unsafe { in_slice(ctx, ctx_len, true) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let sig_bytes = match unsafe { in_slice(sig, sig_len, false) } {
                Ok(v) => v,
                Err(rc) => return rc,
            };
            let parsed_vk = match $mod_name::VerifyingKey::from_bytes(pk_bytes) {
                Ok(v) => v,
                Err(e) => return map_err(e),
            };
            match parsed_vk.verify_bytes(msg_bytes, ctx_bytes, sig_bytes) {
                Ok(()) => 0,
                Err(e) => map_err(e),
            }
        }
    };
}

define_wasm_slh_dsa!(
    SlhDsaShake128f,
    slh_dsa_shake_128f,
    quantaegis_wasm_slh_dsa_shake_128f_keygen,
    quantaegis_wasm_slh_dsa_shake_128f_sign,
    quantaegis_wasm_slh_dsa_shake_128f_sign_deterministic,
    quantaegis_wasm_slh_dsa_shake_128f_verify
);
define_wasm_slh_dsa!(
    SlhDsaShake192f,
    slh_dsa_shake_192f,
    quantaegis_wasm_slh_dsa_shake_192f_keygen,
    quantaegis_wasm_slh_dsa_shake_192f_sign,
    quantaegis_wasm_slh_dsa_shake_192f_sign_deterministic,
    quantaegis_wasm_slh_dsa_shake_192f_verify
);
define_wasm_slh_dsa!(
    SlhDsaShake256f,
    slh_dsa_shake_256f,
    quantaegis_wasm_slh_dsa_shake_256f_keygen,
    quantaegis_wasm_slh_dsa_shake_256f_sign,
    quantaegis_wasm_slh_dsa_shake_256f_sign_deterministic,
    quantaegis_wasm_slh_dsa_shake_256f_verify
);

#[cfg(test)]
mod tests {
    use core::ptr;

    use super::*;

    #[test]
    fn wasm_abi_version_and_allocator_roundtrip() {
        assert_eq!(quantaegis_wasm_abi_version(), 2);
        assert!(quantaegis_wasm_alloc(0).is_null());

        // Null and zero-length frees are safe no-ops.
        unsafe {
            quantaegis_wasm_free(ptr::null_mut(), 0);
            quantaegis_wasm_free(ptr::null_mut(), 64);
            quantaegis_wasm_zeroize_free(ptr::null_mut(), 0);
            quantaegis_wasm_zeroize_free(ptr::null_mut(), 64);
        }

        // Freshly allocated buffer is zero-initialized, so `zeroize_free` and output writes are
        // sound even without prior caller initialization (verified under Miri).
        let len = 128;
        let fresh = ptr::NonNull::new(quantaegis_wasm_alloc(32));
        assert!(fresh.is_some());
        if let Some(fresh) = fresh {
            unsafe {
                assert_eq!(
                    quantaegis_wasm_sha3_256(b"abc".as_ptr(), 3, fresh.as_ptr(), 32),
                    0
                );
                quantaegis_wasm_zeroize_free(fresh.as_ptr(), 32);
            }
        }

        let untouched = ptr::NonNull::new(quantaegis_wasm_alloc(len));
        assert!(untouched.is_some());
        if let Some(untouched) = untouched {
            unsafe {
                quantaegis_wasm_zeroize_free(untouched.as_ptr(), len);
            }
        }

        // Standard alloc -> write -> read -> free roundtrip.
        let p = ptr::NonNull::new(quantaegis_wasm_alloc(len));
        assert!(p.is_some());
        if let Some(p) = p {
            unsafe {
                let buf = slice::from_raw_parts_mut(p.as_ptr(), len);
                buf.fill(0x5A);
                assert_eq!(buf, &[0x5Au8; 128]);
                quantaegis_wasm_free(p.as_ptr(), len);
            }
        }

        // Impossible lengths above `isize::MAX` are ignored without constructing a slice.
        let mut stack_buf = [0xCCu8; 16];
        unsafe {
            quantaegis_wasm_zeroize_free(stack_buf.as_mut_ptr(), MAX_SLICE_LEN + 1);
        }
        assert_eq!(stack_buf, [0xCCu8; 16]);
    }

    #[test]
    fn wasm_scrub_stack_executes_cleanly() {
        quantaegis_wasm_scrub_stack();
    }

    #[test]
    fn wasm_sha3_and_shake_kat_empty_and_guards() {
        let msg = b"abc";
        let expected_sha3: [u8; 32] = [
            0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2, 0x04, 0x5c, 0x17, 0x2d, 0x6b, 0xd3,
            0x90, 0xbd, 0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d, 0x52, 0x5b, 0x46, 0xbf, 0xe2, 0x45,
            0x11, 0x43, 0x15, 0x32,
        ];
        let mut digest = [0u8; 32];
        unsafe {
            assert_eq!(
                quantaegis_wasm_sha3_256(msg.as_ptr(), msg.len(), digest.as_mut_ptr(), 32),
                0
            );
            assert_eq!(digest, expected_sha3);

            // Empty null input is allowed for SHA3-256 and SHAKE256.
            assert_eq!(
                quantaegis_wasm_sha3_256(ptr::null(), 0, digest.as_mut_ptr(), 32),
                0
            );
            assert_eq!(digest, Sha3_256::digest(b""));

            // SHAKE256 roundtrip + empty/null output allowed when `out_len == 0`.
            let mut xof = [0u8; 64];
            assert_eq!(
                quantaegis_wasm_shake256(msg.as_ptr(), msg.len(), xof.as_mut_ptr(), xof.len()),
                0
            );
            let mut expected_xof = [0u8; 64];
            Shake256::xof(msg, &mut expected_xof);
            assert_eq!(xof, expected_xof);
            assert_eq!(
                quantaegis_wasm_shake256(ptr::null(), 0, ptr::null_mut(), 0),
                0
            );

            // Overlapping / in-place hashing is sound because input references end before output
            // references are created. Derive both pointers from a single mutable base pointer so
            // Stacked Borrows provenance stays valid for the in-place call.
            let mut inplace = [0u8; 64];
            inplace[..3].copy_from_slice(msg);
            let p = inplace.as_mut_ptr();
            assert_eq!(quantaegis_wasm_sha3_256(p.cast_const(), 3, p, 32), 0);
            assert_eq!(&inplace[..32], &expected_sha3);
            inplace[..3].copy_from_slice(msg);
            let p = inplace.as_mut_ptr();
            assert_eq!(quantaegis_wasm_shake256(p.cast_const(), 3, p, 64), 0);
            assert_eq!(inplace, expected_xof);

            // Null required output, wrong fixed length, and oversized lengths are rejected before
            // constructing slices, with the same status codes as the C ABI.
            assert_eq!(
                quantaegis_wasm_sha3_256(msg.as_ptr(), msg.len(), ptr::null_mut(), 32),
                -1
            );
            assert_eq!(
                quantaegis_wasm_sha3_256(msg.as_ptr(), msg.len(), digest.as_mut_ptr(), 16),
                -2
            );
            assert_eq!(
                quantaegis_wasm_sha3_256(msg.as_ptr(), MAX_SLICE_LEN + 1, digest.as_mut_ptr(), 32),
                -2
            );
            assert_eq!(
                quantaegis_wasm_sha3_256(ptr::null(), 1, digest.as_mut_ptr(), 32),
                -1
            );
            assert_eq!(
                quantaegis_wasm_shake256(msg.as_ptr(), MAX_SLICE_LEN + 1, xof.as_mut_ptr(), 64),
                -2
            );
            assert_eq!(
                quantaegis_wasm_shake256(
                    msg.as_ptr(),
                    msg.len(),
                    xof.as_mut_ptr(),
                    MAX_SLICE_LEN + 1
                ),
                -2
            );
            assert_eq!(
                quantaegis_wasm_shake256(ptr::null(), 1, xof.as_mut_ptr(), xof.len()),
                -1
            );
            assert_eq!(
                quantaegis_wasm_shake256(msg.as_ptr(), msg.len(), ptr::null_mut(), 1),
                -1
            );
        }
    }

    #[test]
    fn wasm_export_null_and_length_guards_before_slices() {
        let mut ek = [0u8; ml_kem_768::EK_LEN];
        let mut dk = [0u8; ml_kem_768::DK_LEN];
        let mut ss = [0u8; 32];
        let ct = [0u8; ml_kem_768::CT_LEN];

        unsafe {
            // Fixed-size output guards reject null and wrong/oversized lengths.
            assert_eq!(
                quantaegis_wasm_ml_kem_768_keygen(
                    ptr::null_mut(),
                    ek.len(),
                    dk.as_mut_ptr(),
                    dk.len()
                ),
                -1
            );
            assert_eq!(
                quantaegis_wasm_ml_kem_768_keygen(ek.as_mut_ptr(), 16, dk.as_mut_ptr(), dk.len()),
                -2
            );
            assert_eq!(
                quantaegis_wasm_ml_kem_768_keygen(
                    ek.as_mut_ptr(),
                    MAX_SLICE_LEN + 1,
                    dk.as_mut_ptr(),
                    dk.len()
                ),
                -2
            );
            // Decapsulation rejects null and oversized lengths before building slices.
            assert_eq!(
                quantaegis_wasm_ml_kem_768_decaps(
                    ptr::null(),
                    dk.len(),
                    ct.as_ptr(),
                    ct.len(),
                    ss.as_mut_ptr(),
                    ss.len()
                ),
                -1
            );
            assert_eq!(
                quantaegis_wasm_ml_kem_768_decaps(
                    dk.as_ptr(),
                    MAX_SLICE_LEN + 1,
                    ct.as_ptr(),
                    ct.len(),
                    ss.as_mut_ptr(),
                    ss.len()
                ),
                -2
            );
            // X-Wing deterministic export rejects oversized seed length before dereferencing.
            assert_eq!(
                quantaegis_wasm_xwing_keygen_derand(
                    ss.as_ptr(),
                    MAX_SLICE_LEN + 1,
                    ek.as_mut_ptr(),
                    xwing::EK_LEN,
                    ss.as_mut_ptr(),
                    xwing::DK_LEN
                ),
                -2
            );
        }
    }

    #[test]
    fn kem_conversions_preserve_overlapping_inputs_and_reject_short_outputs() {
        let alg = u32::from(KemAlgorithm::XWing.wire_id());
        let mut buf = [0xa5; xwing::DK_LEN + 9];
        let raw = [0xa5; xwing::DK_LEN];
        let p = buf.as_mut_ptr();
        let mut written = 123u32;
        let n = raw.len();
        unsafe {
            assert_eq!(
                quantaegis_wasm_agile_kem_secret_from_raw(3, alg, p, n, p, n + 6, &raw mut written),
                -2
            );
            assert_eq!(written, 123);
            assert_eq!(buf, [0xa5; xwing::DK_LEN + 9]);
            assert_eq!(
                quantaegis_wasm_agile_kem_secret_from_raw(3, alg, p, n, p, n + 7, &raw mut written),
                0
            );
            assert_eq!(written as usize, n + 7);
            assert_eq!(&buf[7..n + 7], &raw);
            let wire = buf;
            assert_eq!(
                quantaegis_wasm_agile_kem_secret_to_raw(3, p, n + 7, p, n - 1, &raw mut written),
                -2
            );
            assert_eq!(buf, wire);
            assert_eq!(written as usize, n + 7);
            assert_eq!(
                quantaegis_wasm_agile_kem_secret_to_raw(3, p, n + 7, p, n, &raw mut written),
                0
            );
            assert_eq!(written as usize, n);
            assert_eq!(&buf[..n], &raw);
            assert_eq!(&buf[n..], &wire[n..]);
        }
        // A valid ML-KEM polynomial encoding, followed by the X25519 bytes.
        let mut public = [0; xwing::EK_LEN + 7];
        let n = xwing::EK_LEN;
        public[3] = 0x21;
        let original = public;
        let p = public.as_mut_ptr();
        unsafe {
            assert_eq!(
                quantaegis_wasm_agile_kem_public_from_raw(3, alg, p, n, p, n + 7, &raw mut written),
                0
            );
            assert_eq!(&public[7..], &original[..n]);
            assert_eq!(
                quantaegis_wasm_agile_kem_public_to_raw(3, p, n + 7, p.add(1), n, &raw mut written),
                0
            );
            assert_eq!(&public[1..=n], &original[..n]);
        }
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::similar_names)]
    fn wasm_envelope_agile_kem_and_validate_exports_roundtrip() {
        let mut pk = [0u8; 7 + xwing::EK_LEN];
        let mut sk = [0u8; 7 + xwing::DK_LEN];
        let mut pk_len = 0u32;
        let mut sk_len = 0u32;

        unsafe {
            assert_eq!(
                quantaegis_wasm_agile_kem_keygen(
                    3, // HybridRequired
                    u32::from(KemAlgorithm::XWing.wire_id()),
                    pk.as_mut_ptr(),
                    pk.len(),
                    &raw mut pk_len,
                    sk.as_mut_ptr(),
                    sk.len(),
                    &raw mut sk_len,
                ),
                0
            );
            assert_eq!(pk_len as usize, pk.len());
            assert_eq!(sk_len as usize, sk.len());

            // ML-KEM-768 violates HybridRequired (-11)
            assert_eq!(
                quantaegis_wasm_policy_validate_kem(3, u32::from(KemAlgorithm::MlKem768.wire_id())),
                -11
            );
            assert_eq!(
                quantaegis_wasm_xwing_validate_ek(pk[7..].as_ptr(), xwing::EK_LEN),
                0
            );

            // Seal & open with ChaCha20-Poly1305 (0x02) and empty/non-empty plaintext
            let msg = b"native wasm QAEN v1 payload";
            let aad = b"aad=v2";
            let mut env = [0u8; 10 + xwing::CT_LEN + 64];
            let mut env_len = 0u32;
            assert_eq!(
                quantaegis_wasm_envelope_seal(
                    3,
                    pk.as_ptr(),
                    pk.len(),
                    2, // ChaCha20-Poly1305
                    msg.as_ptr(),
                    msg.len(),
                    aad.as_ptr(),
                    aad.len(),
                    env.as_mut_ptr(),
                    env.len(),
                    &raw mut env_len,
                ),
                0
            );

            let mut ver = 0u32;
            let mut kem_id = 0u32;
            let mut aead_id = 0u32;
            let mut ct_len = 0u32;
            assert_eq!(
                quantaegis_wasm_envelope_inspect(
                    env.as_ptr(),
                    env_len as usize,
                    &raw mut ver,
                    &raw mut kem_id,
                    &raw mut aead_id,
                    &raw mut ct_len,
                ),
                0
            );
            assert_eq!(
                (ver, kem_id, aead_id, ct_len as usize),
                (1, 0x0201, 2, xwing::CT_LEN)
            );

            let mut pt = [0u8; 64];
            let mut pt_len = 0u32;
            assert_eq!(
                quantaegis_wasm_envelope_open(
                    3,
                    sk.as_ptr(),
                    sk.len(),
                    env.as_ptr(),
                    env_len as usize,
                    aad.as_ptr(),
                    aad.len(),
                    pt.as_mut_ptr(),
                    pt.len(),
                    &raw mut pt_len,
                ),
                0
            );
            assert_eq!(&pt[..pt_len as usize], msg);

            // Tampered AAD fails with AuthenticationFailed (-14)
            assert_eq!(
                quantaegis_wasm_envelope_open(
                    3,
                    sk.as_ptr(),
                    sk.len(),
                    env.as_ptr(),
                    env_len as usize,
                    b"wrong".as_ptr(),
                    5,
                    pt.as_mut_ptr(),
                    pt.len(),
                    &raw mut pt_len,
                ),
                -14
            );
        }
        sk.zeroize();
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::similar_names)]
    fn wasm_raw_abi_null_vs_non_null_empty_slice_and_envelope_policy_order() {
        let mut legacy_pk = [0u8; 7 + ml_kem_768::EK_LEN];
        let mut legacy_sk = [0u8; 7 + ml_kem_768::DK_LEN];
        let mut legacy_pk_len = 0u32;
        let mut legacy_sk_len = 0u32;
        let mut legacy_env = [0u8; 10 + ml_kem_768::CT_LEN + 64];
        let mut legacy_env_len = 0u32;

        let mut xwing_pk = [0u8; 7 + xwing::EK_LEN];
        let mut xwing_sk = [0u8; 7 + xwing::DK_LEN];
        let mut xwing_pk_len = 0u32;
        let mut xwing_sk_len = 0u32;
        let mut xwing_env = [0u8; 10 + xwing::CT_LEN + 64];
        let mut xwing_env_len = 0u32;

        let sentinel = [0u8; 1];
        let mut ver = 0u32;
        let mut kem_id = 0u32;
        let mut aead_id = 0u32;
        let mut ct_len = 0u32;
        let mut pt = [0u8; 64];
        let mut pt_len = 0u32;

        unsafe {
            assert_eq!(
                quantaegis_wasm_agile_kem_keygen(
                    2, // CryptrecCategory3Plus
                    u32::from(KemAlgorithm::MlKem768.wire_id()),
                    legacy_pk.as_mut_ptr(),
                    legacy_pk.len(),
                    &raw mut legacy_pk_len,
                    legacy_sk.as_mut_ptr(),
                    legacy_sk.len(),
                    &raw mut legacy_sk_len,
                ),
                0
            );
            assert_eq!(
                quantaegis_wasm_envelope_seal(
                    2,
                    legacy_pk.as_ptr(),
                    legacy_pk_len as usize,
                    1, // AES-256-GCM
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    legacy_env.as_mut_ptr(),
                    legacy_env.len(),
                    &raw mut legacy_env_len,
                ),
                0
            );
            assert_eq!(
                quantaegis_wasm_agile_kem_keygen(
                    3, // HybridRequired
                    u32::from(KemAlgorithm::XWing.wire_id()),
                    xwing_pk.as_mut_ptr(),
                    xwing_pk.len(),
                    &raw mut xwing_pk_len,
                    xwing_sk.as_mut_ptr(),
                    xwing_sk.len(),
                    &raw mut xwing_sk_len,
                ),
                0
            );
            assert_eq!(
                quantaegis_wasm_envelope_seal(
                    3,
                    xwing_pk.as_ptr(),
                    xwing_pk_len as usize,
                    1, // AES-256-GCM
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    xwing_env.as_mut_ptr(),
                    xwing_env.len(),
                    &raw mut xwing_env_len,
                ),
                0
            );

            // Raw ABI v2 preserves `-1` for NULL required pointers even with length 0.
            assert_eq!(
                quantaegis_wasm_envelope_inspect(
                    ptr::null(),
                    0,
                    &raw mut ver,
                    &raw mut kem_id,
                    &raw mut aead_id,
                    &raw mut ct_len,
                ),
                -1
            );
            assert_eq!(
                quantaegis_wasm_envelope_open(
                    3,
                    ptr::null(),
                    0,
                    legacy_env.as_ptr(),
                    legacy_env_len as usize,
                    ptr::null(),
                    0,
                    pt.as_mut_ptr(),
                    pt.len(),
                    &raw mut pt_len,
                ),
                -1
            );

            // Non-null 0-length sentinel inputs surface domain/length/policy status codes.
            assert_eq!(
                quantaegis_wasm_envelope_inspect(
                    sentinel.as_ptr(),
                    0,
                    &raw mut ver,
                    &raw mut kem_id,
                    &raw mut aead_id,
                    &raw mut ct_len,
                ),
                -5
            );
            // Envelope KEM policy check (-11) runs before parsing the empty secret key (-4).
            assert_eq!(
                quantaegis_wasm_envelope_open(
                    3, // HybridRequired
                    sentinel.as_ptr(),
                    0,
                    legacy_env.as_ptr(),
                    legacy_env_len as usize,
                    ptr::null(),
                    0,
                    pt.as_mut_ptr(),
                    pt.len(),
                    &raw mut pt_len,
                ),
                -11
            );
            // When the envelope KEM satisfies policy, empty secret key reports InvalidDecapsulationKey (-4).
            assert_eq!(
                quantaegis_wasm_envelope_open(
                    3, // HybridRequired
                    sentinel.as_ptr(),
                    0,
                    xwing_env.as_ptr(),
                    xwing_env_len as usize,
                    ptr::null(),
                    0,
                    pt.as_mut_ptr(),
                    pt.len(),
                    &raw mut pt_len,
                ),
                -4
            );
            // Empty envelope with pt_cap == 0 reports InvalidCiphertext (-5).
            assert_eq!(
                quantaegis_wasm_envelope_open(
                    3,
                    xwing_sk.as_ptr(),
                    xwing_sk_len as usize,
                    sentinel.as_ptr(),
                    0,
                    ptr::null(),
                    0,
                    ptr::null_mut(),
                    0,
                    &raw mut pt_len,
                ),
                -5
            );
        }
        legacy_sk.zeroize();
        xwing_sk.zeroize();
    }

    #[test]
    #[allow(clippy::similar_names, clippy::too_many_lines)]
    fn wasm_qaen_v2_stream_handles_roundtrip_and_reject_truncation() {
        use core::ptr;
        let mut pk = [0u8; 7 + 800];
        let mut sk = [0u8; 7 + 1632];
        let mut pk_len = 0u32;
        let mut sk_len = 0u32;
        let mut prefix = [0u8; 1650];
        let mut prefix_len = 0u32;
        let mut body_part = [0u8; 128];
        let mut body_len = 0u32;
        let mut pt_out = [0u8; 128];
        let mut pt_len = 0u32;
        let mut meta = [0u32; 10];
        let mut detected_prefix_len = 0u32;
        let msg = b"miri-stream-payload";
        let aad = b"miri-aad";

        // SAFETY: All buffers are valid, disjoint stack allocations matching declared lengths.
        unsafe {
            assert_eq!(
                quantaegis_wasm_agile_kem_keygen(
                    0, // Permissive (ML-KEM-512 keeps Miri runtime fast)
                    0x0101,
                    pk.as_mut_ptr(),
                    pk.len(),
                    &raw mut pk_len,
                    sk.as_mut_ptr(),
                    sk.len(),
                    &raw mut sk_len,
                ),
                0
            );

            let sealer = quantaegis_wasm_stream_sealer_new(
                0,
                pk.as_ptr(),
                pk_len as usize,
                1, // AES-256-GCM
                1, // Derived kid
                ptr::null(),
                0,
                1, // require_kid
                0,
                1024,
                0,
                1024,
                aad.as_ptr(),
                aad.len(),
                prefix.as_mut_ptr(),
                prefix.len(),
                &raw mut prefix_len,
            );
            assert!(sealer > 0);
            assert_eq!(
                quantaegis_wasm_stream_prefix_len(
                    prefix.as_ptr(),
                    11,
                    &raw mut detected_prefix_len,
                ),
                1
            );
            assert_eq!(detected_prefix_len, prefix_len);
            assert_eq!(
                quantaegis_wasm_stream_sealer_push(
                    sealer,
                    msg.as_ptr(),
                    msg.len(),
                    body_part.as_mut_ptr(),
                    body_part.len(),
                    &raw mut body_len,
                ),
                0
            );
            assert_eq!(body_len, 0);
            assert_eq!(
                quantaegis_wasm_stream_sealer_finish(
                    sealer,
                    body_part.as_mut_ptr(),
                    body_part.len(),
                    &raw mut body_len,
                ),
                0
            );
            assert_eq!(body_len as usize, 9 + msg.len() + 16);

            // Full roundtrip succeeds.
            let opener = quantaegis_wasm_stream_opener_new(
                0,
                sk.as_ptr(),
                sk_len as usize,
                1,
                0,
                1024,
                0,
                1024,
                prefix.as_ptr(),
                prefix_len as usize,
                aad.as_ptr(),
                aad.len(),
            );
            assert!(opener > 0);
            assert_eq!(
                quantaegis_wasm_stream_opener_push(
                    opener,
                    body_part.as_ptr(),
                    body_len as usize,
                    pt_out.as_mut_ptr(),
                    pt_out.len(),
                    &raw mut pt_len,
                ),
                0
            );
            assert_eq!(&pt_out[..pt_len as usize], msg);
            assert_eq!(
                quantaegis_wasm_stream_opener_finish(opener, meta.as_mut_ptr()),
                0
            );
            assert_eq!(meta[0], 2); // version
            assert_eq!(meta[1], 0x0101); // ML-KEM-512
            assert_eq!(meta[5], 1); // has_kid
            assert_eq!(meta[6], u32::try_from(msg.len()).unwrap_or(0));
            assert_eq!(meta[8], 1); // record_count
            // Re-using closed handle fails with -1.
            assert_eq!(
                quantaegis_wasm_stream_opener_finish(opener, meta.as_mut_ptr()),
                -1
            );
        }
        sk.zeroize();
    }
}
