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

use quantaegis_core::{CryptoRng, Error, Kem, Result, Signature, Zeroize};
use quantaegis_hybrid::{MlDsa65Ed25519, XWing, mldsa65_ed25519, xwing};
use quantaegis_ml_dsa::{MlDsa44, MlDsa65, MlDsa87, ml_dsa_44, ml_dsa_65, ml_dsa_87};
use quantaegis_ml_kem::{MlKem512, MlKem768, MlKem1024, ml_kem_512, ml_kem_768, ml_kem_1024};
use quantaegis_sha3::{Sha3_256, Shake256};
use quantaegis_slh_dsa::{
    SlhDsaShake128f, SlhDsaShake192f, SlhDsaShake256f, slh_dsa_shake_128f, slh_dsa_shake_192f,
    slh_dsa_shake_256f,
};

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

/// Status code mapping matching `quantaegis-ffi` (`QUANTAEGIS_OK = 0`, negative on errors).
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
        _ => -99,
    }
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

/// Returns WASM ABI version (`1`).
#[unsafe(no_mangle)]
pub extern "C" fn quantaegis_wasm_abi_version() -> u32 {
    1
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

/// Overwrites `depth * 16 KiB` of unused shadow stack below the current WASM stack frame
/// using `Zeroize`, clearing transient secret copies left
/// by earlier Rust/LLVM stack frames in linear memory.
///
/// The post-recursion zeroize prevents tail-call optimization so all `depth` stack frames are
/// guaranteed to be materialized downward through the `wasm32` shadow stack.
#[inline(never)]
fn scrub_stack_frames(depth: usize) {
    let mut frame = [0u8; 16 * 1024];
    frame.zeroize();
    core::hint::black_box(&frame);
    if depth > 1 {
        scrub_stack_frames(depth - 1);
    }
    frame.zeroize();
    core::hint::black_box(&frame);
}

/// Scrubs up to 128 KiB of the WASM shadow stack in linear memory after secret-handling calls.
///
/// Measured peak shadow-stack usage across all exported algorithms (ML-KEM-1024, X-Wing,
/// ML-DSA-87, Composite `MLDSA65-Ed25519-SHA512`, SLH-DSA-SHAKE-256f) is 80.6 KiB, well within
/// both this 128 KiB scrub window and the default 1 MiB `wasm32` shadow stack.
#[unsafe(no_mangle)]
pub extern "C" fn quantaegis_wasm_scrub_stack() {
    scrub_stack_frames(8);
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
    ($scheme:ident, $mod_name:ident, $keygen:ident, $encaps:ident, $decaps:ident) => {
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
            let (ek, dk) = match $scheme::keygen(&mut rng) {
                Ok(p) => p,
                Err(e) => return map_err(e),
            };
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
            let parsed_ek = match $mod_name::EncapsulationKey::from_bytes(ek_bytes) {
                Ok(v) => v,
                Err(e) => return map_err(e),
            };
            let mut rng = HostRng;
            let (ct, ss) = match $scheme::encaps(&parsed_ek, &mut rng) {
                Ok(p) => p,
                Err(e) => return map_err(e),
            };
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
            let parsed_dk = match $mod_name::DecapsulationKey::from_bytes(dk_bytes) {
                Ok(v) => v,
                Err(e) => return map_err(e),
            };
            let parsed_ct = match $mod_name::Ciphertext::from_bytes(ct_bytes) {
                Ok(v) => v,
                Err(e) => return map_err(e),
            };
            let ss = match $scheme::decaps(&parsed_dk, &parsed_ct) {
                Ok(s) => s,
                Err(e) => return map_err(e),
            };
            ss_dst.copy_from_slice(ss.expose_secret());
            0
        }
    };
}

define_wasm_ml_kem!(
    MlKem512,
    ml_kem_512,
    quantaegis_wasm_ml_kem_512_keygen,
    quantaegis_wasm_ml_kem_512_encaps,
    quantaegis_wasm_ml_kem_512_decaps
);
define_wasm_ml_kem!(
    MlKem768,
    ml_kem_768,
    quantaegis_wasm_ml_kem_768_keygen,
    quantaegis_wasm_ml_kem_768_encaps,
    quantaegis_wasm_ml_kem_768_decaps
);
define_wasm_ml_kem!(
    MlKem1024,
    ml_kem_1024,
    quantaegis_wasm_ml_kem_1024_keygen,
    quantaegis_wasm_ml_kem_1024_encaps,
    quantaegis_wasm_ml_kem_1024_decaps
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
    let parsed_ct = match xwing::Ciphertext::from_bytes(ct_bytes) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    let ss = match XWing::decaps(&parsed_dk, &parsed_ct) {
        Ok(s) => s,
        Err(e) => return map_err(e),
    };
    ss_dst.copy_from_slice(ss.expose_secret());
    0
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
            let (vk, sk) = match $scheme::keygen(&mut rng) {
                Ok(p) => p,
                Err(e) => return map_err(e),
            };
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
            let (vk, sk) = $scheme::from_seed(seed_arr);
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
            let sig = match $scheme::sign(&parsed_sk, msg_bytes, ctx_bytes, &mut rng) {
                Ok(s) => s,
                Err(e) => return map_err(e),
            };
            sig_dst.copy_from_slice(sig.as_bytes());
            0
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
            let sig = match $scheme::sign_deterministic(&parsed_sk, msg_bytes, ctx_bytes) {
                Ok(s) => s,
                Err(e) => return map_err(e),
            };
            sig_dst.copy_from_slice(sig.as_bytes());
            0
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
            let parsed_sig = match $mod_name::Signature::from_bytes(sig_bytes) {
                Ok(v) => v,
                Err(e) => return map_err(e),
            };
            match $scheme::verify(&parsed_vk, msg_bytes, ctx_bytes, &parsed_sig) {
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
    let parsed_vk = match mldsa65_ed25519::VerifyingKey::from_bytes(pk_bytes) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    let parsed_sig = match mldsa65_ed25519::Signature::from_bytes(sig_bytes) {
        Ok(v) => v,
        Err(e) => return map_err(e),
    };
    match MlDsa65Ed25519::verify(&parsed_vk, msg_bytes, ctx_bytes, &parsed_sig) {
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
        assert_eq!(quantaegis_wasm_abi_version(), 1);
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
}
