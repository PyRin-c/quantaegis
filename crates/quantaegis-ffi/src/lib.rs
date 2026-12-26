//! C ABI runtime library (`cdylib` + `staticlib`) for SHA-3, SHAKE, ML-KEM, X-Wing, ML-DSA,
//! MLDSA65-Ed25519-SHA512, and the six SLH-DSA SHAKE parameter sets.
//!
//! # Safety & ABI Design
//! - **Caller-owned buffers**: All output buffers are allocated and owned by the caller, avoiding
//!   cross-allocator `malloc`/`free` mismatches across DLL boundaries. Output bytes may be
//!   uninitialized on entry.
//! - **Null & length validation**: Each pointer/length pair is validated before a slice is built
//!   from it: null pointers are rejected unless `NULL` with length 0 is allowed, fixed-size
//!   arguments must have exactly their required length, and variable-length arguments longer
//!   than `isize::MAX` bytes (the `slice::from_raw_parts` limit) are rejected. The exact lengths
//!   of variable-length key, ciphertext, and signature arguments are checked afterwards by the
//!   algorithm's parser.
//! - **No aliased outputs**: Before any slice is built, every entry point compares the raw address
//!   ranges of its buffers and returns [`PqcStatus::BufferOverlap`] if an output overlaps an input
//!   or another output.
//!   The SHA-3 and SHAKE functions accept overlapping (including in-place) input and output
//!   instead: they finish reading the input before writing any output.
//! - **Panic firewall**: Every `extern "C"` entry point catches panics so Rust never unwinds across
//!   the FFI boundary.
//! - **OS CSPRNG**: Randomized `keygen` and `encaps` functions source entropy directly from the
//!   operating system CSPRNG via `getrandom`.
//! - **Header**: See `include/quantaegis.h` for the matching C99/C11 header declarations.
//!
//! # Buffer contract
//! Every `unsafe extern "C"` function requires, for each of its `(ptr, len)` pairs, that a
//! non-null `ptr` is valid for reads (inputs) or writes (outputs) of `len` bytes for the duration
//! of the call, and that no other thread writes an input or accesses an output during the call.
//! The library itself checks everything else and reports violations as status codes:
//! - `ptr` may be null only where `NULL` with `len == 0` is allowed (message, context, SHA-3/SHAKE
//!   input, SHAKE output); any other null pointer returns [`PqcStatus::NullPointer`].
//! - A wrong fixed length, or any length above `isize::MAX`, returns [`PqcStatus::InvalidLength`].
//! - An output overlapping an input or another output returns [`PqcStatus::BufferOverlap`],
//!   except in the SHA-3 and SHAKE functions. Inputs may overlap each other, and zero-length
//!   buffers never overlap anything.

#![deny(unsafe_op_in_unsafe_fn)]

use core::ffi::{c_char, c_int};
use core::mem::MaybeUninit;
use core::panic::AssertUnwindSafe;
use core::slice;
use core::sync::atomic::{Ordering, compiler_fence};

use quantaegis_core::{
    CryptoRng, Error, Kem, Result, SecretBytes, SharedSecret, Signature, Zeroize,
};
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
#[non_exhaustive]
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
    /// An output buffer overlapped an input buffer or another output buffer.
    BufferOverlap = -10,
    /// Unexpected internal error (e.g., caught panic across FFI boundary).
    Internal = -99,
}

impl From<Error> for PqcStatus {
    fn from(err: Error) -> Self {
        match err {
            // Keeps the C ABI stable: an over-long context string is a length error for C callers.
            Error::InvalidLength { .. } | Error::ContextTooLong { .. } => Self::InvalidLength,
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

/// Largest length in bytes that a Rust slice may span (`isize::MAX`, the `slice::from_raw_parts`
/// limit).
const MAX_SLICE_LEN: usize = isize::MAX as usize;

/// Returns `true` if the address ranges `[a, a + a_len)` and `[b, b + b_len)` share at least one
/// byte. Zero-length ranges never overlap.
///
/// Only raw addresses are compared, so this can (and must) run before any reference to either
/// buffer exists. Range ends saturate instead of wrapping around the address space.
fn overlaps(a: *const u8, a_len: usize, b: *const u8, b_len: usize) -> bool {
    let (a0, b0) = (a.addr(), b.addr());
    // A nonempty intersection starts strictly before its end. This also
    // excludes empty ranges and ranges touching at just one endpoint.
    a0.max(b0) < a0.saturating_add(a_len).min(b0.saturating_add(b_len))
}

/// Returns [`PqcStatus::BufferOverlap`] if any output overlaps an input or another output.
/// Inputs may overlap each other because they are only ever read.
///
/// Must be called before any slice is built from these pointers. Null pointers and lengths above
/// [`MAX_SLICE_LEN`] do not describe a buffer and are skipped here; the per-argument checks
/// reject them with `NullPointer` / `InvalidLength`, so no slice is ever built for them.
fn ensure_disjoint(
    inputs: &[(*const u8, usize)],
    outputs: &[(*mut u8, usize)],
) -> core::result::Result<(), PqcStatus> {
    let is_buffer = |ptr: *const u8, len: usize| !ptr.is_null() && len <= MAX_SLICE_LEN;
    for (i, &(out, out_len)) in outputs.iter().enumerate() {
        let out = out.cast_const();
        if !is_buffer(out, out_len) {
            continue;
        }
        let later_outputs = outputs[i + 1..].iter().map(|&(p, l)| (p.cast_const(), l));
        let mut others = inputs.iter().copied().chain(later_outputs);
        if others.any(|(p, l)| is_buffer(p, l) && overlaps(out, out_len, p, l)) {
            return Err(PqcStatus::BufferOverlap);
        }
    }
    Ok(())
}

/// Validates a variable-length caller buffer without creating a reference to it.
///
/// Returns `NullPointer` for a null `ptr` (unless `allow_empty_null` is set and `len == 0`) and
/// `InvalidLength` for `len > isize::MAX`.
fn check_buffer(
    ptr: *const u8,
    len: usize,
    allow_empty_null: bool,
) -> core::result::Result<(), PqcStatus> {
    if ptr.is_null() && !(allow_empty_null && len == 0) {
        return Err(PqcStatus::NullPointer);
    }
    if len > MAX_SLICE_LEN {
        return Err(PqcStatus::InvalidLength);
    }
    Ok(())
}

/// Validates a fixed-size caller buffer without creating a reference to it.
///
/// Returns `NullPointer` for a null `ptr` and `InvalidLength` unless `len == N`.
fn check_exact<const N: usize>(ptr: *const u8, len: usize) -> core::result::Result<(), PqcStatus> {
    const { assert!(N <= MAX_SLICE_LEN) };
    if ptr.is_null() {
        return Err(PqcStatus::NullPointer);
    }
    if len != N {
        return Err(PqcStatus::InvalidLength);
    }
    Ok(())
}

/// Converts a raw C `const uint8_t*` + length into a Rust slice after [`check_buffer`] succeeds
/// (`NULL` with `len == 0` yields an empty slice when `allow_empty_null` is set).
///
/// # Safety
/// A non-null `ptr` must be valid for reads of `len` bytes for `'a`, and no mutable reference to
/// those bytes may exist during `'a` (see [`ensure_disjoint`]).
unsafe fn input_slice<'a>(
    ptr: *const u8,
    len: usize,
    allow_empty_null: bool,
) -> core::result::Result<&'a [u8], PqcStatus> {
    check_buffer(ptr, len, allow_empty_null)?;
    if ptr.is_null() {
        return Ok(&[]);
    }
    // SAFETY: `ptr` is non-null and `len <= isize::MAX`; the caller guarantees `ptr` is valid for
    // reads of `len` bytes for `'a` and not overlapped by any output buffer.
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

/// Converts a required C output buffer into a write-only slice after [`check_buffer`].
///
/// # Safety
/// A non-null `ptr` must be valid for writes of `len` bytes for `'a`, and no other reference to
/// those bytes may exist during `'a` (see [`ensure_disjoint`]).
unsafe fn output_slice<'a>(
    ptr: *mut u8,
    len: usize,
) -> core::result::Result<&'a mut [MaybeUninit<u8>], PqcStatus> {
    check_buffer(ptr.cast_const(), len, false)?;
    // SAFETY: `ptr` is non-null and `len <= isize::MAX`; the caller guarantees `ptr` is valid for
    // writes of `len` bytes for `'a` and not aliased by any other buffer.
    Ok(unsafe { slice::from_raw_parts_mut(ptr.cast::<MaybeUninit<u8>>(), len) })
}

/// Converts a raw C pointer into a fixed-size `N`-byte input array after [`check_exact`]
/// succeeds.
///
/// # Safety
/// Same as [`input_slice`] with `len == N`.
unsafe fn exact_input<'a, const N: usize>(
    ptr: *const u8,
    len: usize,
) -> core::result::Result<&'a [u8; N], PqcStatus> {
    check_exact::<N>(ptr, len)?;
    // SAFETY: `ptr` is non-null and `len == N`; the caller guarantees `ptr` is valid for reads of
    // `N` bytes for `'a`. `[u8; N]` has alignment 1.
    Ok(unsafe { &*ptr.cast::<[u8; N]>() })
}

/// Converts a raw C pointer into a fixed-size `N`-byte output array after [`check_exact`]
/// succeeds.
///
/// # Safety
/// Same as [`output_slice`] with `len == N`.
unsafe fn exact_output<'a, const N: usize>(
    ptr: *mut u8,
    len: usize,
) -> core::result::Result<&'a mut [MaybeUninit<u8>; N], PqcStatus> {
    check_exact::<N>(ptr.cast_const(), len)?;
    // SAFETY: `ptr` is non-null and `len == N`; the caller guarantees `ptr` is valid for writes of
    // `N` bytes for `'a` and not aliased by any other buffer. `MaybeUninit<u8>` has alignment 1
    // and permits uninitialized bytes.
    Ok(unsafe { &mut *ptr.cast::<[MaybeUninit<u8>; N]>() })
}

/// Copies initialized bytes to a write-only destination.
fn copy_output(out: &mut [MaybeUninit<u8>], bytes: &[u8]) {
    assert_eq!(out.len(), bytes.len());
    // SAFETY: Both slices have the same length, and their shared/exclusive borrows make them
    // disjoint. `MaybeUninit<u8>` has the same layout as `u8`.
    unsafe {
        bytes
            .as_ptr()
            .copy_to_nonoverlapping(out.as_mut_ptr().cast(), bytes.len());
    }
}

/// Stages a large SLH-DSA signature on the heap and commits it only after signing succeeds.
fn stage_signature<const N: usize>(
    out: &mut [MaybeUninit<u8>; N],
    sign: impl FnOnce(&mut [u8; N]) -> Result<()>,
) -> core::result::Result<(), PqcStatus> {
    let mut staging = Vec::new();
    staging
        .try_reserve_exact(N)
        .map_err(|_| PqcStatus::Internal)?;
    staging.resize(N, 0);
    let bytes = staging
        .as_mut_slice()
        .try_into()
        .map_err(|_| PqcStatus::Internal)?;
    sign(bytes).map_err(PqcStatus::from)?;
    copy_output(out, &staging);
    Ok(())
}

/// Squeezes a SHAKE reader in bounded chunks without allocating for caller storage.
fn squeeze_output(out: &mut [MaybeUninit<u8>], squeeze: impl FnMut(&mut [u8])) {
    match out.len() {
        0 => {}
        1..=128 => squeeze_chunks::<128>(out, squeeze),
        _ => squeeze_chunks::<1024>(out, squeeze),
    }
}

// Keep the large staging buffer off the short-output call path.
#[inline(never)]
fn squeeze_chunks<const N: usize>(out: &mut [MaybeUninit<u8>], mut squeeze: impl FnMut(&mut [u8])) {
    let mut staging = SecretBytes::new([0; N]);
    for dst in out.chunks_mut(N) {
        let bytes = &mut staging.expose_secret_mut()[..dst.len()];
        squeeze(bytes);
        copy_output(dst, bytes);
    }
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
        -10 => b"overlapping input/output buffers\0",
        -99 => b"internal error\0",
        _ => b"unknown status code\0",
    };
    msg.as_ptr().cast::<c_char>()
}

/// Securely zeroes `len` bytes starting at `ptr` (no-op if `ptr` is null, `len == 0`, or
/// `len > isize::MAX`, which no valid buffer can have).
///
/// # Safety
/// A non-null `ptr` must be valid for writes of `len` bytes, per the
/// [buffer contract](crate#buffer-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_zeroize(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 || len > MAX_SLICE_LEN {
        return;
    }
    let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
        // Reach natural alignment without reading potentially uninitialized bytes.
        const WIDTH: usize = size_of::<u64>();
        let prefix = ptr.align_offset(align_of::<u64>()).min(len);
        for i in 0..prefix {
            // SAFETY: Each byte lies in the caller's writable range.
            unsafe { ptr.add(i).write_volatile(0) };
        }
        let end = len - (len - prefix) % WIDTH;
        let mut i = prefix;
        while i < end {
            // SAFETY: The prefix establishes alignment. Each whole word is in
            // bounds, and all written bits are zero regardless of endianness.
            #[allow(clippy::cast_ptr_alignment)] // align_offset above guarantees this for i < end.
            unsafe {
                ptr.add(i).cast::<u64>().write_volatile(0);
            }
            i += WIDTH;
        }
        for i in end..len {
            // SAFETY: These remaining bytes are in the same writable span.
            unsafe { ptr.add(i).write_volatile(0) };
        }
        compiler_fence(Ordering::SeqCst);
    }));
}

/// Computes `SHA3-256(input)` into `out` (`out_len` must be 32).
///
/// `input` and `out` may overlap, including fully in-place hashing: the digest is computed into a
/// local array and copied to the caller after all reads of the input.
///
/// # Safety
/// `input` (`NULL` allowed when `input_len == 0`) and `out` must satisfy the
/// [buffer contract](crate#buffer-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_sha3_256(
    input: *const u8,
    input_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    ffi_guard(|| {
        check_exact::<32>(out.cast_const(), out_len)?;
        let mut digest = {
            let data = unsafe { input_slice(input, input_len, true)? };
            Sha3_256::digest(data)
        };
        // The input reference is dead here, so the output may cover the same bytes.
        let dst = unsafe { exact_output::<32>(out, out_len)? };
        copy_output(dst, &digest);
        digest.zeroize();
        Ok(())
    })
}

/// Computes `SHA3-512(input)` into `out` (`out_len` must be 64).
///
/// `input` and `out` may overlap, including fully in-place hashing (see
/// [`quantaegis_sha3_256`]).
///
/// # Safety
/// `input` (`NULL` allowed when `input_len == 0`) and `out` must satisfy the
/// [buffer contract](crate#buffer-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_sha3_512(
    input: *const u8,
    input_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    ffi_guard(|| {
        check_exact::<64>(out.cast_const(), out_len)?;
        let mut digest = {
            let data = unsafe { input_slice(input, input_len, true)? };
            Sha3_512::digest(data)
        };
        // The input reference is dead here, so the output may cover the same bytes.
        let dst = unsafe { exact_output::<64>(out, out_len)? };
        copy_output(dst, &digest);
        digest.zeroize();
        Ok(())
    })
}

/// Computes `SHAKE128(input, out_len * 8)` into `out`.
///
/// `input` and `out` may overlap, including in-place use: the whole input is absorbed into the
/// sponge before the output is squeezed in bounded chunks and copied to the caller.
///
/// # Safety
/// `input` (`NULL` allowed when `input_len == 0`) and `out` (`NULL` allowed when `out_len == 0`)
/// must satisfy the [buffer contract](crate#buffer-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_shake128(
    input: *const u8,
    input_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    ffi_guard(|| {
        if out_len == 0 {
            // An empty output may be null. Keep the input checks without absorbing it.
            return check_buffer(input, input_len, true);
        }
        check_buffer(out.cast_const(), out_len, false)?;
        let mut reader = {
            let data = unsafe { input_slice(input, input_len, true)? };
            Shake128::xof_reader_from_chunks(&[data])
        };
        // The input reference is dead here, so the output may cover the same bytes.
        let dst = unsafe { output_slice(out, out_len)? };
        squeeze_output(dst, |bytes| reader.squeeze(bytes));
        Ok(())
    })
}

/// Computes `SHAKE256(input, out_len * 8)` into `out`.
///
/// `input` and `out` may overlap, including in-place use (see [`quantaegis_shake128`]).
///
/// # Safety
/// `input` (`NULL` allowed when `input_len == 0`) and `out` (`NULL` allowed when `out_len == 0`)
/// must satisfy the [buffer contract](crate#buffer-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_shake256(
    input: *const u8,
    input_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    ffi_guard(|| {
        if out_len == 0 {
            // An empty output may be null. Keep the input checks without absorbing it.
            return check_buffer(input, input_len, true);
        }
        check_buffer(out.cast_const(), out_len, false)?;
        let mut reader = {
            let data = unsafe { input_slice(input, input_len, true)? };
            Shake256::xof_reader_from_chunks(&[data])
        };
        // The input reference is dead here, so the output may cover the same bytes.
        let dst = unsafe { output_slice(out, out_len)? };
        squeeze_output(dst, |bytes| reader.squeeze(bytes));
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
        ///
        /// # Safety
        /// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $fn_keygen(
            ek_out: *mut u8,
            ek_len: usize,
            dk_out: *mut u8,
            dk_len: usize,
        ) -> c_int {
            ffi_guard(|| {
                ensure_disjoint(&[], &[(ek_out, ek_len), (dk_out, dk_len)])?;
                let ek_dst = unsafe { exact_output::<{ $mod_path::EK_LEN }>(ek_out, ek_len)? };
                let dk_dst = unsafe { exact_output::<{ $mod_path::DK_LEN }>(dk_out, dk_len)? };
                let mut rng = OsRng;
                let mut ek = $mod_path::EncapsulationKey::zeroed();
                let mut dk = $mod_path::DecapsulationKey::zeroed();
                $kem_type::keygen_into(&mut rng, &mut ek, &mut dk).map_err(PqcStatus::from)?;
                copy_output(ek_dst, ek.as_bytes());
                copy_output(dk_dst, dk.expose_bytes());
                Ok(())
            })
        }

        /// Deterministic ML-KEM key generation (`FIPS 203, Algorithm 16`) for KAT/ACVP testing.
        ///
        /// # Safety
        /// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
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
                ensure_disjoint(
                    &[(d, d_len), (z, z_len)],
                    &[(ek_out, ek_len), (dk_out, dk_len)],
                )?;
                let d_arr = unsafe { exact_input::<32>(d, d_len)? };
                let z_arr = unsafe { exact_input::<32>(z, z_len)? };
                let ek_dst = unsafe { exact_output::<{ $mod_path::EK_LEN }>(ek_out, ek_len)? };
                let dk_dst = unsafe { exact_output::<{ $mod_path::DK_LEN }>(dk_out, dk_len)? };
                let mut ek = $mod_path::EncapsulationKey::zeroed();
                let mut dk = $mod_path::DecapsulationKey::zeroed();
                $mod_path::hazmat::keygen_internal_into(d_arr, z_arr, &mut ek, &mut dk);
                copy_output(ek_dst, ek.as_bytes());
                copy_output(dk_dst, dk.expose_bytes());
                Ok(())
            })
        }

        /// Validates `ek` per FIPS 203 Section 7.2 and encapsulates a fresh shared secret using
        /// the OS CSPRNG (`FIPS 203, Algorithm 20`).
        ///
        /// # Safety
        /// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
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
                ensure_disjoint(&[(ek, ek_len)], &[(ct_out, ct_len), (ss_out, ss_len)])?;
                let ek_bytes = unsafe { input_slice(ek, ek_len, false)? };
                let ct_dst = unsafe { exact_output::<{ $mod_path::CT_LEN }>(ct_out, ct_len)? };
                let ss_dst = unsafe { exact_output::<32>(ss_out, ss_len)? };
                let parsed_ek = $mod_path::EncapsulationKeyRef::from_bytes(ek_bytes)
                    .map_err(PqcStatus::from)?;
                let mut rng = OsRng;
                let mut ct = $mod_path::Ciphertext::zeroed();
                let mut ss = SharedSecret::new([0; 32]);
                parsed_ek
                    .encaps_into(&mut rng, &mut ct, &mut ss)
                    .map_err(PqcStatus::from)?;
                copy_output(ct_dst, ct.as_bytes());
                copy_output(ss_dst, ss.expose_secret());
                Ok(())
            })
        }

        /// Deterministic ML-KEM encapsulation (`FIPS 203, Algorithm 17`) for KAT/ACVP testing.
        ///
        /// # Safety
        /// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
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
                ensure_disjoint(
                    &[(ek, ek_len), (m, m_len)],
                    &[(ct_out, ct_len), (ss_out, ss_len)],
                )?;
                let ek_bytes = unsafe { input_slice(ek, ek_len, false)? };
                let m_arr = unsafe { exact_input::<32>(m, m_len)? };
                let ct_dst = unsafe { exact_output::<{ $mod_path::CT_LEN }>(ct_out, ct_len)? };
                let ss_dst = unsafe { exact_output::<32>(ss_out, ss_len)? };
                let parsed_ek = $mod_path::EncapsulationKeyRef::from_bytes(ek_bytes)
                    .map_err(PqcStatus::from)?;
                let mut ct = [0u8; $mod_path::CT_LEN];
                let mut ss = SharedSecret::new([0; 32]);
                $mod_path::hazmat::encaps_internal_into(&parsed_ek, m_arr, &mut ct, &mut ss);
                copy_output(ct_dst, &ct);
                copy_output(ss_dst, ss.expose_secret());
                Ok(())
            })
        }

        /// Validates `dk` per FIPS 203 Section 7.3 and decapsulates `ct` with constant-time
        /// implicit rejection (`FIPS 203, Algorithm 21`).
        ///
        /// # Safety
        /// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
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
                ensure_disjoint(&[(dk, dk_len), (ct, ct_len)], &[(ss_out, ss_len)])?;
                let dk_bytes = unsafe { input_slice(dk, dk_len, false)? };
                let ct_bytes = unsafe { input_slice(ct, ct_len, false)? };
                let ss_dst = unsafe { exact_output::<32>(ss_out, ss_len)? };
                let mut ss = SecretBytes::new([0; 32]);
                $kem_type::decaps_bytes_into(dk_bytes, ct_bytes, &mut ss)
                    .map_err(PqcStatus::from)?;
                copy_output(ss_dst, ss.expose_secret());
                Ok(())
            })
        }

        /// Validates an encapsulation key per FIPS 203 Section 7.2 without encapsulating.
        ///
        /// # Safety
        /// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $fn_validate_ek(ek: *const u8, ek_len: usize) -> c_int {
            ffi_guard(|| {
                let ek_bytes = unsafe { input_slice(ek, ek_len, false)? };
                $mod_path::EncapsulationKey::validate_bytes(ek_bytes).map_err(PqcStatus::from)?;
                Ok(())
            })
        }

        /// Validates a decapsulation key per FIPS 203 Section 7.3 without decapsulating.
        ///
        /// # Safety
        /// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $fn_validate_dk(dk: *const u8, dk_len: usize) -> c_int {
            ffi_guard(|| {
                let dk_bytes = unsafe { input_slice(dk, dk_len, false)? };
                $mod_path::DecapsulationKey::validate_bytes(dk_bytes).map_err(PqcStatus::from)?;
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
///
/// # Safety
/// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_xwing_keygen(
    ek_out: *mut u8,
    ek_len: usize,
    dk_out: *mut u8,
    dk_len: usize,
) -> c_int {
    ffi_guard(|| {
        ensure_disjoint(&[], &[(ek_out, ek_len), (dk_out, dk_len)])?;
        let ek_dst = unsafe { exact_output::<{ xwing::EK_LEN }>(ek_out, ek_len)? };
        let dk_dst = unsafe { exact_output::<{ xwing::DK_LEN }>(dk_out, dk_len)? };
        let mut rng = OsRng;
        let (ek, dk) = XWing::keygen(&mut rng).map_err(PqcStatus::from)?;
        copy_output(ek_dst, ek.as_bytes());
        copy_output(dk_dst, dk.expose_bytes());
        Ok(())
    })
}

/// Deterministic X-Wing key generation (`GenerateKeyPairDerand(sk)`) for KAT validation.
///
/// # Safety
/// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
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
        ensure_disjoint(&[(sk, sk_len)], &[(ek_out, ek_len), (dk_out, dk_len)])?;
        let sk_arr = unsafe { exact_input::<{ xwing::DK_LEN }>(sk, sk_len)? };
        let ek_dst = unsafe { exact_output::<{ xwing::EK_LEN }>(ek_out, ek_len)? };
        let dk_dst = unsafe { exact_output::<{ xwing::DK_LEN }>(dk_out, dk_len)? };
        let (ek, dk) = xwing::hazmat::keygen_derand(sk_arr);
        copy_output(ek_dst, ek.as_bytes());
        copy_output(dk_dst, dk.expose_bytes());
        Ok(())
    })
}

/// Validates an X-Wing encapsulation key and encapsulates a hybrid shared secret via OS CSPRNG.
///
/// # Safety
/// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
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
        ensure_disjoint(&[(ek, ek_len)], &[(ct_out, ct_len), (ss_out, ss_len)])?;
        let ek_bytes = unsafe { input_slice(ek, ek_len, false)? };
        let ct_dst = unsafe { exact_output::<{ xwing::CT_LEN }>(ct_out, ct_len)? };
        let ss_dst = unsafe { exact_output::<32>(ss_out, ss_len)? };
        let parsed_ek = xwing::EncapsulationKey::from_bytes(ek_bytes).map_err(PqcStatus::from)?;
        let mut rng = OsRng;
        let (ct, ss) = XWing::encaps(&parsed_ek, &mut rng).map_err(PqcStatus::from)?;
        copy_output(ct_dst, ct.as_bytes());
        copy_output(ss_dst, ss.expose_secret());
        Ok(())
    })
}

/// Deterministic X-Wing encapsulation (`EncapsulateDerand(pk, eseed)`) for KAT validation.
///
/// # Safety
/// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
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
        ensure_disjoint(
            &[(ek, ek_len), (eseed, eseed_len)],
            &[(ct_out, ct_len), (ss_out, ss_len)],
        )?;
        let ek_bytes = unsafe { input_slice(ek, ek_len, false)? };
        let eseed_arr = unsafe { exact_input::<{ xwing::ENCAPS_SEED_LEN }>(eseed, eseed_len)? };
        let ct_dst = unsafe { exact_output::<{ xwing::CT_LEN }>(ct_out, ct_len)? };
        let ss_dst = unsafe { exact_output::<32>(ss_out, ss_len)? };
        let parsed_ek = xwing::EncapsulationKey::from_bytes(ek_bytes).map_err(PqcStatus::from)?;
        let (ct, ss) =
            xwing::hazmat::encaps_derand(&parsed_ek, eseed_arr).map_err(PqcStatus::from)?;
        copy_output(ct_dst, ct.as_bytes());
        copy_output(ss_dst, ss.expose_secret());
        Ok(())
    })
}

/// Decapsulates an X-Wing ciphertext using the 32-byte X-Wing root seed `dk`.
///
/// # Safety
/// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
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
        ensure_disjoint(&[(dk, dk_len), (ct, ct_len)], &[(ss_out, ss_len)])?;
        let dk_bytes = unsafe { input_slice(dk, dk_len, false)? };
        let ct_bytes = unsafe { input_slice(ct, ct_len, false)? };
        let ss_dst = unsafe { exact_output::<32>(ss_out, ss_len)? };
        let parsed_dk = xwing::DecapsulationKey::from_bytes(dk_bytes).map_err(PqcStatus::from)?;
        let ss = XWing::decaps_bytes(&parsed_dk, ct_bytes).map_err(PqcStatus::from)?;
        copy_output(ss_dst, ss.expose_secret());
        Ok(())
    })
}

/// Validates an X-Wing public key (length 1216 + embedded ML-KEM-768 FIPS 203 Section 7.2 check).
///
/// # Safety
/// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_xwing_validate_ek(ek: *const u8, ek_len: usize) -> c_int {
    ffi_guard(|| {
        let ek_bytes = unsafe { input_slice(ek, ek_len, false)? };
        xwing::EncapsulationKey::validate_bytes(ek_bytes).map_err(PqcStatus::from)?;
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
        ///
        /// # Safety
        /// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $keygen(
            pk_out: *mut u8,
            pk_len: usize,
            sk_out: *mut u8,
            sk_len: usize,
        ) -> c_int {
            ffi_guard(|| {
                ensure_disjoint(&[], &[(pk_out, pk_len), (sk_out, sk_len)])?;
                let pk_dst = unsafe { exact_output::<{ $mod_name::PK_LEN }>(pk_out, pk_len)? };
                let sk_dst = unsafe { exact_output::<{ $mod_name::SK_LEN }>(sk_out, sk_len)? };
                let mut rng = OsRng;
                let mut vk = $mod_name::VerifyingKey::zeroed();
                let mut sk = $mod_name::SigningKey::zeroed();
                $scheme::keygen_into(&mut rng, &mut vk, &mut sk).map_err(PqcStatus::from)?;
                copy_output(pk_dst, vk.as_bytes());
                copy_output(sk_dst, sk.expose_bytes());
                Ok(())
            })
        }

        /// Derives an ML-DSA keypair deterministically from a 32-byte FIPS 204 seed `xi`.
        ///
        /// # Safety
        /// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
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
                ensure_disjoint(&[(seed, seed_len)], &[(pk_out, pk_len), (sk_out, sk_len)])?;
                let seed_arr = unsafe { exact_input::<{ $mod_name::SEED_LEN }>(seed, seed_len)? };
                let pk_dst = unsafe { exact_output::<{ $mod_name::PK_LEN }>(pk_out, pk_len)? };
                let sk_dst = unsafe { exact_output::<{ $mod_name::SK_LEN }>(sk_out, sk_len)? };
                let mut vk = $mod_name::VerifyingKey::zeroed();
                let mut sk = $mod_name::SigningKey::zeroed();
                $scheme::from_seed_into(seed_arr, &mut vk, &mut sk);
                copy_output(pk_dst, vk.as_bytes());
                copy_output(sk_dst, sk.expose_bytes());
                Ok(())
            })
        }

        /// Signs `msg` with optional context `ctx` (`|ctx| <= 255`) using OS CSPRNG (hedged mode).
        ///
        /// # Safety
        /// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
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
                ensure_disjoint(
                    &[(sk, sk_len), (msg, msg_len), (ctx, ctx_len)],
                    &[(sig_out, sig_len)],
                )?;
                let sk_bytes = unsafe { input_slice(sk, sk_len, false)? };
                let msg_bytes = unsafe { input_slice(msg, msg_len, true)? };
                let ctx_bytes = unsafe { input_slice(ctx, ctx_len, true)? };
                let sig_dst = unsafe { exact_output::<{ $mod_name::SIG_LEN }>(sig_out, sig_len)? };
                let parsed_sk =
                    $mod_name::SigningKey::from_bytes(sk_bytes).map_err(PqcStatus::from)?;
                let mut rng = OsRng;
                // The C output may be uninitialized. Publish only a completed signature.
                let mut sig = [0u8; $mod_name::SIG_LEN];
                parsed_sk
                    .sign_into(msg_bytes, ctx_bytes, &mut rng, &mut sig)
                    .map_err(PqcStatus::from)?;
                copy_output(sig_dst, &sig);
                Ok(())
            })
        }

        /// Signs `msg` with optional context `ctx` (`|ctx| <= 255`) in deterministic mode (`rnd = 0`).
        ///
        /// # Safety
        /// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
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
                ensure_disjoint(
                    &[(sk, sk_len), (msg, msg_len), (ctx, ctx_len)],
                    &[(sig_out, sig_len)],
                )?;
                let sk_bytes = unsafe { input_slice(sk, sk_len, false)? };
                let msg_bytes = unsafe { input_slice(msg, msg_len, true)? };
                let ctx_bytes = unsafe { input_slice(ctx, ctx_len, true)? };
                let sig_dst = unsafe { exact_output::<{ $mod_name::SIG_LEN }>(sig_out, sig_len)? };
                let parsed_sk =
                    $mod_name::SigningKey::from_bytes(sk_bytes).map_err(PqcStatus::from)?;
                // The C output may be uninitialized. Publish only a completed signature.
                let mut sig = [0u8; $mod_name::SIG_LEN];
                parsed_sk
                    .sign_deterministic_into(msg_bytes, ctx_bytes, &mut sig)
                    .map_err(PqcStatus::from)?;
                copy_output(sig_dst, &sig);
                Ok(())
            })
        }

        /// Verifies an ML-DSA signature over `msg` and `ctx`, returning `QUANTAEGIS_OK` (0) if valid.
        ///
        /// # Safety
        /// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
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
///
/// # Safety
/// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_mldsa65_ed25519_keygen(
    pk_out: *mut u8,
    pk_len: usize,
    sk_out: *mut u8,
    sk_len: usize,
) -> c_int {
    ffi_guard(|| {
        ensure_disjoint(&[], &[(pk_out, pk_len), (sk_out, sk_len)])?;
        let pk_dst = unsafe { exact_output::<{ mldsa65_ed25519::PK_LEN }>(pk_out, pk_len)? };
        let sk_dst = unsafe { exact_output::<{ mldsa65_ed25519::SK_LEN }>(sk_out, sk_len)? };
        let mut rng = OsRng;
        let (vk, sk) = MlDsa65Ed25519::keygen(&mut rng).map_err(PqcStatus::from)?;
        copy_output(pk_dst, vk.as_bytes());
        copy_output(sk_dst, sk.expose_bytes());
        Ok(())
    })
}

/// Derives a composite `MLDSA65-Ed25519-SHA512` keypair from a 64-byte composite seed.
///
/// # Safety
/// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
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
        ensure_disjoint(&[(seed, seed_len)], &[(pk_out, pk_len), (sk_out, sk_len)])?;
        let seed_arr = unsafe { exact_input::<{ mldsa65_ed25519::SK_LEN }>(seed, seed_len)? };
        let pk_dst = unsafe { exact_output::<{ mldsa65_ed25519::PK_LEN }>(pk_out, pk_len)? };
        let sk_dst = unsafe { exact_output::<{ mldsa65_ed25519::SK_LEN }>(sk_out, sk_len)? };
        let (vk, sk) = MlDsa65Ed25519::from_seed(seed_arr);
        copy_output(pk_dst, vk.as_bytes());
        copy_output(sk_dst, sk.expose_bytes());
        Ok(())
    })
}

/// Signs `msg` with context `ctx` using composite `MLDSA65-Ed25519-SHA512` (hedged mode).
///
/// # Safety
/// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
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
        ensure_disjoint(
            &[(sk, sk_len), (msg, msg_len), (ctx, ctx_len)],
            &[(sig_out, sig_len)],
        )?;
        let sk_bytes = unsafe { input_slice(sk, sk_len, false)? };
        let msg_bytes = unsafe { input_slice(msg, msg_len, true)? };
        let ctx_bytes = unsafe { input_slice(ctx, ctx_len, true)? };
        let sig_dst = unsafe { exact_output::<{ mldsa65_ed25519::SIG_LEN }>(sig_out, sig_len)? };
        let parsed_sk =
            mldsa65_ed25519::SigningKey::from_bytes(sk_bytes).map_err(PqcStatus::from)?;
        let mut rng = OsRng;
        let sig = MlDsa65Ed25519::sign(&parsed_sk, msg_bytes, ctx_bytes, &mut rng)
            .map_err(PqcStatus::from)?;
        copy_output(sig_dst, sig.as_bytes());
        Ok(())
    })
}

/// Signs `msg` with context `ctx` using composite `MLDSA65-Ed25519-SHA512` (deterministic mode).
///
/// # Safety
/// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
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
        ensure_disjoint(
            &[(sk, sk_len), (msg, msg_len), (ctx, ctx_len)],
            &[(sig_out, sig_len)],
        )?;
        let sk_bytes = unsafe { input_slice(sk, sk_len, false)? };
        let msg_bytes = unsafe { input_slice(msg, msg_len, true)? };
        let ctx_bytes = unsafe { input_slice(ctx, ctx_len, true)? };
        let sig_dst = unsafe { exact_output::<{ mldsa65_ed25519::SIG_LEN }>(sig_out, sig_len)? };
        let parsed_sk =
            mldsa65_ed25519::SigningKey::from_bytes(sk_bytes).map_err(PqcStatus::from)?;
        let sig = MlDsa65Ed25519::sign_deterministic(&parsed_sk, msg_bytes, ctx_bytes)
            .map_err(PqcStatus::from)?;
        copy_output(sig_dst, sig.as_bytes());
        Ok(())
    })
}

/// Verifies a composite `MLDSA65-Ed25519-SHA512` signature (requires both components to pass).
///
/// # Safety
/// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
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
        mldsa65_ed25519::VerifyingKey::verify_encoded(pk_bytes, msg_bytes, ctx_bytes, sig_bytes)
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
        ///
        /// # Safety
        /// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $keygen(
            pk_out: *mut u8,
            pk_len: usize,
            sk_out: *mut u8,
            sk_len: usize,
        ) -> c_int {
            ffi_guard(|| {
                ensure_disjoint(&[], &[(pk_out, pk_len), (sk_out, sk_len)])?;
                let pk_dst = unsafe { exact_output::<{ $mod_name::PK_LEN }>(pk_out, pk_len)? };
                let sk_dst = unsafe { exact_output::<{ $mod_name::SK_LEN }>(sk_out, sk_len)? };
                let mut rng = OsRng;
                let (vk, sk) = $scheme::keygen(&mut rng).map_err(PqcStatus::from)?;
                copy_output(pk_dst, vk.as_bytes());
                copy_output(sk_dst, sk.expose_bytes());
                Ok(())
            })
        }

        /// Signs `msg` with context `ctx` into caller-owned `sig_out` (hedged mode).
        ///
        /// # Safety
        /// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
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
                ensure_disjoint(
                    &[(sk, sk_len), (msg, msg_len), (ctx, ctx_len)],
                    &[(sig_out, sig_len)],
                )?;
                let sk_bytes = unsafe { input_slice(sk, sk_len, false)? };
                let msg_bytes = unsafe { input_slice(msg, msg_len, true)? };
                let ctx_bytes = unsafe { input_slice(ctx, ctx_len, true)? };
                let sig_dst = unsafe { exact_output::<{ $mod_name::SIG_LEN }>(sig_out, sig_len)? };
                let parsed_sk =
                    $mod_name::SigningKey::from_bytes(sk_bytes).map_err(PqcStatus::from)?;
                let mut rng = OsRng;
                stage_signature(sig_dst, |sig| {
                    parsed_sk.sign_into(msg_bytes, ctx_bytes, &mut rng, sig)
                })
            })
        }

        /// Signs `msg` with context `ctx` into caller-owned `sig_out` (deterministic mode).
        ///
        /// # Safety
        /// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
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
                ensure_disjoint(
                    &[(sk, sk_len), (msg, msg_len), (ctx, ctx_len)],
                    &[(sig_out, sig_len)],
                )?;
                let sk_bytes = unsafe { input_slice(sk, sk_len, false)? };
                let msg_bytes = unsafe { input_slice(msg, msg_len, true)? };
                let ctx_bytes = unsafe { input_slice(ctx, ctx_len, true)? };
                let sig_dst = unsafe { exact_output::<{ $mod_name::SIG_LEN }>(sig_out, sig_len)? };
                let parsed_sk =
                    $mod_name::SigningKey::from_bytes(sk_bytes).map_err(PqcStatus::from)?;
                stage_signature(sig_dst, |sig| {
                    parsed_sk.sign_deterministic_into(msg_bytes, ctx_bytes, sig)
                })
            })
        }

        /// Verifies a FIPS 205 SLH-DSA signature directly from caller-owned `sig`.
        ///
        /// # Safety
        /// Every pointer/length pair must satisfy the [buffer contract](crate#buffer-contract).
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
    fn ffi_hashes_initialize_write_only_output() {
        type Hash = unsafe extern "C" fn(*const u8, usize, *mut u8, usize) -> c_int;

        fn check<const N: usize>(hash: Hash, input: &[u8], expected: [u8; N]) {
            let mut output = MaybeUninit::<[u8; N]>::uninit();
            // SAFETY: The input is readable and the disjoint output is writable for N bytes.
            unsafe {
                assert_eq!(
                    hash(input.as_ptr(), input.len(), output.as_mut_ptr().cast(), N),
                    0
                );
                assert_eq!(output.assume_init(), expected);
            }
        }

        fn check_xof<const N: usize>(msg: &[u8]) {
            let mut expected = [0; N];
            Shake128::xof(msg, &mut expected);
            check(quantaegis_shake128, msg, expected);
            Shake256::xof(msg, &mut expected);
            check(quantaegis_shake256, msg, expected);
        }
        let msg = b"write-only output";
        check(quantaegis_sha3_256, msg, Sha3_256::digest(msg));
        check(quantaegis_sha3_512, msg, Sha3_512::digest(msg));
        check_xof::<0>(msg);
        check_xof::<1>(msg);
        check_xof::<128>(msg);
        check_xof::<129>(msg);
        check_xof::<1024>(msg);
        check_xof::<2051>(msg);
    }

    #[test]
    fn ffi_can_zeroize_unwritten_output_after_error() {
        let mut output = MaybeUninit::<[u8; 32]>::uninit();
        let out = output.as_mut_ptr().cast();
        // SAFETY: The output is writable for 32 bytes. The missing input must be rejected.
        unsafe {
            assert_eq!(
                quantaegis_sha3_256(ptr::null(), 1, out, 32),
                PqcStatus::NullPointer as c_int
            );
            quantaegis_zeroize(out, 32);
            assert_eq!(output.assume_init(), [0; 32]);
        }
    }

    #[test]
    fn ffi_slh_dsa_can_discard_an_unwritten_signature_after_error() {
        let sk = [0; slh_dsa_shake_128f::SK_LEN];
        let ctx = [0; quantaegis_slh_dsa::MAX_CTX_LEN + 1];
        let mut sig = MaybeUninit::<[u8; slh_dsa_shake_128f::SIG_LEN]>::uninit();
        let out = sig.as_mut_ptr().cast();
        // SAFETY: The key and context are readable and the disjoint output is writable.
        unsafe {
            assert_eq!(
                quantaegis_slh_dsa_shake_128f_sign_deterministic(
                    sk.as_ptr(),
                    sk.len(),
                    ptr::null(),
                    0,
                    ctx.as_ptr(),
                    ctx.len(),
                    out,
                    slh_dsa_shake_128f::SIG_LEN,
                ),
                PqcStatus::InvalidLength as c_int
            );
            quantaegis_zeroize(out, slh_dsa_shake_128f::SIG_LEN);
            assert!(sig.assume_init().iter().all(|&byte| byte == 0));
        }
    }

    #[cfg(not(miri))]
    #[test]
    fn ffi_slh_dsa_initializes_the_signature_on_success() {
        type Sign = unsafe extern "C" fn(
            *const u8,
            usize,
            *const u8,
            usize,
            *const u8,
            usize,
            *mut u8,
            usize,
        ) -> c_int;
        let mut pk = [0; slh_dsa_shake_128f::PK_LEN];
        let mut sk = [0; slh_dsa_shake_128f::SK_LEN];
        let msg = b"initialized signature";
        // SAFETY: All inputs are initialized and all output arrays are writable and disjoint.
        unsafe {
            assert_eq!(
                quantaegis_slh_dsa_shake_128f_keygen(
                    pk.as_mut_ptr(),
                    pk.len(),
                    sk.as_mut_ptr(),
                    sk.len()
                ),
                PqcStatus::Ok as c_int
            );
            for sign in [
                quantaegis_slh_dsa_shake_128f_sign as Sign,
                quantaegis_slh_dsa_shake_128f_sign_deterministic,
            ] {
                let mut sig = MaybeUninit::<[u8; slh_dsa_shake_128f::SIG_LEN]>::uninit();
                assert_eq!(
                    sign(
                        sk.as_ptr(),
                        sk.len(),
                        msg.as_ptr(),
                        msg.len(),
                        ptr::null(),
                        0,
                        sig.as_mut_ptr().cast(),
                        slh_dsa_shake_128f::SIG_LEN
                    ),
                    PqcStatus::Ok as c_int
                );
                let sig = sig.assume_init();
                assert_eq!(
                    quantaegis_slh_dsa_shake_128f_verify(
                        pk.as_ptr(),
                        pk.len(),
                        msg.as_ptr(),
                        msg.len(),
                        ptr::null(),
                        0,
                        sig.as_ptr(),
                        sig.len()
                    ),
                    PqcStatus::Ok as c_int
                );
            }
        }
    }

    #[test]
    fn ffi_ml_kem_768_derand_roundtrip_and_guards() {
        assert_eq!(quantaegis_abi_version(), 1);
        assert!(!quantaegis_version_string().is_null());

        let d = [0x11u8; 32];
        let z = [0x22u8; 32];
        let m = [0x33u8; 32];
        let mut ek = MaybeUninit::<[u8; ml_kem_768::EK_LEN]>::uninit();
        let mut dk = MaybeUninit::<[u8; ml_kem_768::DK_LEN]>::uninit();
        let mut ct = MaybeUninit::<[u8; ml_kem_768::CT_LEN]>::uninit();
        let mut ss1 = MaybeUninit::<[u8; 32]>::uninit();
        let mut ss2 = MaybeUninit::<[u8; 32]>::uninit();

        unsafe {
            assert_eq!(
                quantaegis_ml_kem_768_keygen_derand(
                    d.as_ptr(),
                    d.len(),
                    z.as_ptr(),
                    z.len(),
                    ek.as_mut_ptr().cast(),
                    ml_kem_768::EK_LEN,
                    dk.as_mut_ptr().cast(),
                    ml_kem_768::DK_LEN
                ),
                PqcStatus::Ok as c_int
            );
            let ek = ek.assume_init();
            let mut dk = dk.assume_init();
            assert_eq!(
                quantaegis_ml_kem_768_validate_ek(ek.as_ptr(), ek.len()),
                PqcStatus::Ok as c_int
            );
            assert_eq!(
                quantaegis_ml_kem_768_validate_dk(dk.as_ptr(), dk.len()),
                PqcStatus::Ok as c_int
            );
            assert_eq!(
                quantaegis_ml_kem_768_encaps_derand(
                    ek.as_ptr(),
                    ek.len(),
                    m.as_ptr(),
                    m.len(),
                    ct.as_mut_ptr().cast(),
                    ml_kem_768::CT_LEN,
                    ss1.as_mut_ptr().cast(),
                    32
                ),
                PqcStatus::Ok as c_int
            );
            let ct = ct.assume_init();
            let mut ss1 = ss1.assume_init();
            assert_eq!(
                quantaegis_ml_kem_768_decaps(
                    dk.as_ptr(),
                    dk.len(),
                    ct.as_ptr(),
                    ct.len(),
                    ss2.as_mut_ptr().cast(),
                    32
                ),
                PqcStatus::Ok as c_int
            );
            assert_eq!(ss1, ss2.assume_init());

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

    // Skipped under Miri: `getrandom` on Linux probes OS entropy / `dlsym`, which depends on
    // Miri isolation and host shims. Real OS CSPRNG coverage runs on all native CI targets.
    #[cfg(not(miri))]
    #[test]
    fn ffi_ml_kem_768_os_rng_roundtrip() {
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
        }
    }

    const OK: c_int = PqcStatus::Ok as c_int;
    const OVERLAP: c_int = PqcStatus::BufferOverlap as c_int;
    const INVALID_LENGTH: c_int = PqcStatus::InvalidLength as c_int;

    /// Signature shared by every `*_sign` / `*_sign_deterministic` entry point.
    type SignFn = unsafe extern "C" fn(
        *const u8,
        usize,
        *const u8,
        usize,
        *const u8,
        usize,
        *mut u8,
        usize,
    ) -> c_int;

    /// Signature shared by every KEM `*_encaps` entry point.
    type EncapsFn = unsafe extern "C" fn(*const u8, usize, *mut u8, usize, *mut u8, usize) -> c_int;

    /// Signature shared by every `*_keygen` entry point.
    type KeygenFn = unsafe extern "C" fn(*mut u8, usize, *mut u8, usize) -> c_int;

    /// A pointer to an arbitrary address, used only for address-range comparisons.
    fn at(addr: usize) -> *const u8 {
        ptr::without_provenance(addr)
    }

    #[test]
    fn overlaps_edge_cases() {
        // Identical, contained, and partially overlapping ranges (both argument orders).
        assert!(overlaps(at(100), 32, at(100), 32));
        assert!(overlaps(at(100), 64, at(110), 8));
        assert!(overlaps(at(110), 8, at(100), 64));
        assert!(overlaps(at(100), 32, at(131), 32));
        assert!(overlaps(at(131), 32, at(100), 32));
        // Adjacent ranges do not overlap.
        assert!(!overlaps(at(100), 32, at(132), 32));
        assert!(!overlaps(at(132), 32, at(100), 32));
        // Zero-length ranges never overlap, even at the same or an interior address.
        assert!(!overlaps(at(100), 0, at(100), 32));
        assert!(!overlaps(at(100), 32, at(116), 0));
        assert!(!overlaps(at(100), 0, at(100), 0));
        // Range ends saturate at the top of the address space instead of wrapping around.
        assert!(overlaps(at(usize::MAX - 4), 10, at(usize::MAX - 2), 10));
        assert!(!overlaps(at(usize::MAX - 4), usize::MAX, at(0), 16));
    }

    #[test]
    fn overlaps_matches_half_open_ranges() {
        // Synthetic addresses only. Compare with the original two inequalities
        // at both ends of the address space, without dereferencing a pointer.
        let addresses = [
            0,
            1,
            2,
            15,
            16,
            17,
            usize::MAX - 2,
            usize::MAX - 1,
            usize::MAX,
        ];
        let lengths = [0, 1, 2, 15, 16, 17, MAX_SLICE_LEN, usize::MAX];
        for a in addresses {
            for b in addresses {
                for n in lengths {
                    for m in lengths {
                        let expected =
                            n != 0 && m != 0 && a < b.saturating_add(m) && b < a.saturating_add(n);
                        assert_eq!(overlaps(at(a), n, at(b), m), expected);
                    }
                }
            }
        }
    }

    #[test]
    fn ensure_disjoint_checks_outputs_only() {
        let out = |addr: usize| at(addr).cast_mut();
        // Inputs may overlap each other.
        assert_eq!(
            ensure_disjoint(&[(at(100), 32), (at(100), 32)], &[(out(200), 32)]),
            Ok(())
        );
        // Output vs input and output vs output are rejected; adjacent outputs are fine.
        assert_eq!(
            ensure_disjoint(&[(at(100), 32)], &[(out(120), 32)]),
            Err(PqcStatus::BufferOverlap)
        );
        assert_eq!(
            ensure_disjoint(&[], &[(out(100), 32), (out(131), 1)]),
            Err(PqcStatus::BufferOverlap)
        );
        assert_eq!(
            ensure_disjoint(&[], &[(out(100), 32), (out(132), 32)]),
            Ok(())
        );
        // Null pointers and oversized lengths are left to the per-argument checks.
        assert_eq!(
            ensure_disjoint(&[(ptr::null(), 32)], &[(out(8), 64)]),
            Ok(())
        );
        assert_eq!(
            ensure_disjoint(&[(at(100), usize::MAX)], &[(out(200), 32)]),
            Ok(())
        );
    }

    #[test]
    fn ffi_kem_rejects_overlapping_buffers() {
        const EK: usize = ml_kem_768::EK_LEN;
        const DK: usize = ml_kem_768::DK_LEN;
        const CT: usize = ml_kem_768::CT_LEN;

        let encaps: [(EncapsFn, usize, usize); 4] = [
            (
                quantaegis_ml_kem_512_encaps,
                ml_kem_512::EK_LEN,
                ml_kem_512::CT_LEN,
            ),
            (
                quantaegis_ml_kem_768_encaps,
                ml_kem_768::EK_LEN,
                ml_kem_768::CT_LEN,
            ),
            (
                quantaegis_ml_kem_1024_encaps,
                ml_kem_1024::EK_LEN,
                ml_kem_1024::CT_LEN,
            ),
            (quantaegis_xwing_encaps, xwing::EK_LEN, xwing::CT_LEN),
        ];
        for (f, ek_len, ct_len) in encaps {
            let mut buf = vec![0u8; ek_len + ct_len + 32];
            let base = buf.as_mut_ptr();
            let mut ss = [0u8; 32];
            unsafe {
                // Identical start, partial overlap, and output overlapping another output.
                assert_eq!(f(base, ek_len, base, ct_len, ss.as_mut_ptr(), 32), OVERLAP);
                let tail = base.add(ek_len - 1);
                assert_eq!(f(base, ek_len, tail, ct_len, ss.as_mut_ptr(), 32), OVERLAP);
                let ct = base.add(ek_len);
                assert_eq!(f(base, ek_len, ct, ct_len, ct.add(10), 32), OVERLAP);
            }
        }

        let keygens: [(KeygenFn, usize); 4] = [
            (quantaegis_ml_kem_768_keygen, ml_kem_768::EK_LEN),
            (quantaegis_xwing_keygen, xwing::EK_LEN),
            (quantaegis_ml_dsa_44_keygen, ml_dsa_44::PK_LEN),
            (
                quantaegis_slh_dsa_shake_128f_keygen,
                slh_dsa_shake_128f::PK_LEN,
            ),
        ];
        for (f, first_len) in keygens {
            let mut buf = vec![0u8; first_len + 8];
            let base = buf.as_mut_ptr();
            // The second output starts inside the first one; its length is irrelevant here.
            unsafe {
                assert_eq!(f(base, first_len, base.add(first_len - 1), 8), OVERLAP);
            }
        }

        // Adjacent, non-overlapping buffers (`ek | ct | ss_enc | ss_dec`) are accepted, while the
        // decaps shared-secret output must not overlap the ciphertext input. Uses deterministic
        // exports so the test stays self-contained under Miri isolation.
        let d = [0x44u8; 32];
        let z = [0x55u8; 32];
        let m = [0x66u8; 32];
        let mut buf = vec![0u8; EK + CT + 32 + 32];
        let base = buf.as_mut_ptr();
        let mut dk = [0u8; DK];
        unsafe {
            let (ek, ct) = (base, base.add(EK));
            let (ss_enc, ss_dec) = (base.add(EK + CT), base.add(EK + CT + 32));
            assert_eq!(
                quantaegis_ml_kem_768_keygen_derand(
                    d.as_ptr(),
                    d.len(),
                    z.as_ptr(),
                    z.len(),
                    ek,
                    EK,
                    dk.as_mut_ptr(),
                    DK
                ),
                OK
            );
            assert_eq!(
                quantaegis_ml_kem_768_encaps_derand(
                    ek,
                    EK,
                    m.as_ptr(),
                    m.len(),
                    ct,
                    CT,
                    ss_enc,
                    32
                ),
                OK
            );
            assert_eq!(
                quantaegis_ml_kem_768_decaps(dk.as_ptr(), DK, ct, CT, ct, 32),
                OVERLAP
            );
            assert_eq!(
                quantaegis_ml_kem_768_decaps(dk.as_ptr(), DK, ct, CT, ss_dec, 32),
                OK
            );
        }
        assert_eq!(buf[EK + CT..EK + CT + 32], buf[EK + CT + 32..]);
    }

    #[test]
    fn ffi_sign_rejects_overlapping_buffers() {
        const PK: usize = ml_dsa_44::PK_LEN;
        const SK: usize = ml_dsa_44::SK_LEN;
        const SIG: usize = ml_dsa_44::SIG_LEN;

        let signers: [(SignFn, usize, usize); 6] = [
            (
                quantaegis_ml_dsa_44_sign,
                ml_dsa_44::SK_LEN,
                ml_dsa_44::SIG_LEN,
            ),
            (
                quantaegis_ml_dsa_87_sign_deterministic,
                ml_dsa_87::SK_LEN,
                ml_dsa_87::SIG_LEN,
            ),
            (
                quantaegis_mldsa65_ed25519_sign,
                mldsa65_ed25519::SK_LEN,
                mldsa65_ed25519::SIG_LEN,
            ),
            (
                quantaegis_mldsa65_ed25519_sign_deterministic,
                mldsa65_ed25519::SK_LEN,
                mldsa65_ed25519::SIG_LEN,
            ),
            (
                quantaegis_slh_dsa_shake_128f_sign,
                slh_dsa_shake_128f::SK_LEN,
                slh_dsa_shake_128f::SIG_LEN,
            ),
            (
                quantaegis_slh_dsa_shake_128f_sign_deterministic,
                slh_dsa_shake_128f::SK_LEN,
                slh_dsa_shake_128f::SIG_LEN,
            ),
        ];
        let null = ptr::null();
        for (f, sk_len, sig_len) in signers {
            // Overlap is rejected before the key is parsed, so an all-zero key suffices.
            let sk_store = vec![0u8; sk_len];
            let sk = sk_store.as_ptr();
            let mut buf = vec![0u8; sk_len + sig_len + 64];
            let base = buf.as_mut_ptr();
            unsafe {
                let sig = base.add(64);
                // `msg` identical to the start of `sig_out`, or overlapping its last byte.
                assert_eq!(f(sk, sk_len, sig, 64, null, 0, sig, sig_len), OVERLAP);
                let last = sig.add(sig_len - 1);
                assert_eq!(f(sk, sk_len, last, 64, null, 0, sig, sig_len), OVERLAP);
                // `msg` ending right before `sig_out` does not overlap; `ctx` inside it does.
                assert_eq!(
                    f(sk, sk_len, base, 64, sig.add(8), 8, sig, sig_len),
                    OVERLAP
                );
                // The signing key overlapping `sig_out`.
                assert_eq!(
                    f(base, sk_len, null, 0, null, 0, base.add(1), sig_len),
                    OVERLAP
                );
            }
        }

        // Adjacent buffers, and `msg` and `ctx` sharing bytes (input/input), are accepted.
        let seed = [7u8; 32];
        let mut pk = [0u8; PK];
        let mut buf = vec![0u8; SK + SIG + 64];
        let base = buf.as_mut_ptr();
        unsafe {
            let (sk, sig, msg) = (base, base.add(SK), base.add(SK + SIG));
            let (msg_len, ctx, ctx_len) = (64, msg.add(16), 16);
            assert_eq!(
                quantaegis_ml_dsa_44_keygen_from_seed(
                    seed.as_ptr(),
                    32,
                    pk.as_mut_ptr(),
                    PK,
                    sk,
                    SK
                ),
                OK
            );
            assert_eq!(
                quantaegis_ml_dsa_44_sign_deterministic(
                    sk, SK, msg, msg_len, ctx, ctx_len, sig, SIG
                ),
                OK
            );
            assert_eq!(
                quantaegis_ml_dsa_44_verify(pk.as_ptr(), PK, msg, msg_len, ctx, ctx_len, sig, SIG),
                OK
            );
        }
    }

    /// Runs `f` on a fresh copy of `msg` and returns the buffer afterwards.
    fn in_place(msg: &[u8], f: impl FnOnce(*mut u8) -> c_int) -> Vec<u8> {
        let mut buf = msg.to_vec();
        assert_eq!(f(buf.as_mut_ptr()), OK);
        buf
    }

    #[test]
    fn ffi_sha3_and_shake_support_overlapping_buffers() {
        let msg: Vec<u8> = (0..200u8).collect();

        // Fully in place: the 32-byte input buffer is replaced by its own digest.
        let buf = in_place(&msg[..32], |p| unsafe { quantaegis_sha3_256(p, 32, p, 32) });
        assert_eq!(buf, Sha3_256::digest(&msg[..32]));
        let buf = in_place(&msg[..64], |p| unsafe { quantaegis_sha3_512(p, 64, p, 64) });
        assert_eq!(buf, Sha3_512::digest(&msg[..64]));

        // Same start, output shorter than the input.
        let buf = in_place(&msg, |p| unsafe { quantaegis_sha3_256(p, 200, p, 32) });
        assert_eq!(buf[..32], Sha3_256::digest(&msg));
        assert_eq!(buf[32..], msg[32..]);

        // Partial overlaps: output inside the input, and output covering the input's head.
        let buf = in_place(&msg, |p| unsafe {
            quantaegis_sha3_512(p, 200, p.add(100), 64)
        });
        assert_eq!(buf[100..164], Sha3_512::digest(&msg));
        let buf = in_place(&msg, |p| unsafe {
            quantaegis_sha3_256(p.add(16), 100, p, 32)
        });
        assert_eq!(buf[..32], Sha3_256::digest(&msg[16..116]));

        // SHAKE: output longer than the input it overwrites, and a partial overlap.
        let buf = in_place(&msg, |p| unsafe { quantaegis_shake128(p, 50, p, 200) });
        let mut expected = [0u8; 200];
        Shake128::xof(&msg[..50], &mut expected);
        assert_eq!(buf, expected);
        let buf = in_place(&msg, |p| unsafe {
            quantaegis_shake256(p.add(100), 100, p.add(50), 150)
        });
        let mut expected = [0u8; 150];
        Shake256::xof(&msg[100..], &mut expected);
        assert_eq!(buf[50..], expected);
    }

    #[test]
    fn ffi_rejects_lengths_above_isize_max_before_building_slices() {
        let mut ek = [0u8; ml_kem_768::EK_LEN];
        let mut dk = [0u8; ml_kem_768::DK_LEN];
        let sk = [0u8; ml_dsa_44::SK_LEN];
        let mut sig = [0u8; ml_dsa_44::SIG_LEN];
        let mut out = [0xAAu8; 64];
        let msg = [0u8; 32];
        let null = ptr::null();
        for len in [MAX_SLICE_LEN + 1, usize::MAX] {
            unsafe {
                // Variable-length inputs (keys, messages, hash input).
                assert_eq!(
                    quantaegis_ml_kem_768_validate_ek(ek.as_ptr(), len),
                    INVALID_LENGTH
                );
                assert_eq!(
                    quantaegis_ml_dsa_44_sign(
                        sk.as_ptr(),
                        len,
                        null,
                        0,
                        null,
                        0,
                        sig.as_mut_ptr(),
                        sig.len()
                    ),
                    INVALID_LENGTH
                );
                assert_eq!(
                    quantaegis_ml_dsa_44_sign(
                        sk.as_ptr(),
                        sk.len(),
                        msg.as_ptr(),
                        len,
                        null,
                        0,
                        sig.as_mut_ptr(),
                        sig.len()
                    ),
                    INVALID_LENGTH
                );
                assert_eq!(
                    quantaegis_sha3_256(msg.as_ptr(), len, out.as_mut_ptr(), 32),
                    INVALID_LENGTH
                );
                // Variable-length output.
                assert_eq!(
                    quantaegis_shake128(msg.as_ptr(), 32, out.as_mut_ptr(), len),
                    INVALID_LENGTH
                );
                // Fixed-size input and output.
                assert_eq!(
                    quantaegis_ml_kem_768_keygen_derand(
                        msg.as_ptr(),
                        len,
                        msg.as_ptr(),
                        32,
                        ek.as_mut_ptr(),
                        ek.len(),
                        dk.as_mut_ptr(),
                        dk.len()
                    ),
                    INVALID_LENGTH
                );
                assert_eq!(
                    quantaegis_ml_kem_768_keygen(ek.as_mut_ptr(), len, dk.as_mut_ptr(), dk.len()),
                    INVALID_LENGTH
                );
                // `quantaegis_zeroize` has no status code and ignores impossible lengths.
                quantaegis_zeroize(out.as_mut_ptr(), len);
            }
        }
        assert_eq!(out, [0xAAu8; 64]);
        assert_eq!(
            unsafe { core::ffi::CStr::from_ptr(quantaegis_status_message(OVERLAP)) }.to_bytes(),
            b"overlapping input/output buffers"
        );
    }

    #[test]
    fn ffi_zeroize_clears_only_the_requested_unaligned_span() {
        for start in 1..=16 {
            for len in 0..=129 {
                let mut bytes = [0xa5; 146];
                // SAFETY: Even the largest subrange ends before the last sentinel.
                unsafe { quantaegis_zeroize(bytes.as_mut_ptr().add(start), len) };
                assert!(bytes[..start].iter().all(|&b| b == 0xa5));
                assert!(bytes[start..start + len].iter().all(|&b| b == 0));
                assert!(bytes[start + len..].iter().all(|&b| b == 0xa5));
            }
        }
    }

    #[test]
    fn ffi_zeroize_null_and_zero_len_are_safe_noops() {
        let mut sentinel = [0xA5u8; 32];
        // SAFETY: NULL pointers and zero lengths are explicitly safe no-ops per contract.
        unsafe {
            quantaegis_zeroize(ptr::null_mut(), 0);
            quantaegis_zeroize(ptr::null_mut(), 32);
            quantaegis_zeroize(sentinel.as_mut_ptr(), 0);
        }
        assert_eq!(sentinel, [0xA5u8; 32]);
    }

    #[test]
    fn ffi_empty_shake_output_still_validates_input() {
        type Xof = unsafe extern "C" fn(*const u8, usize, *mut u8, usize) -> c_int;
        for hash in [quantaegis_shake128 as Xof, quantaegis_shake256] {
            let mut bytes = [0xa5; 32];
            let p = bytes.as_mut_ptr();
            // SAFETY: The array is initialized. Null and oversized inputs must
            // be rejected before any slice creation. No output bytes are used.
            unsafe {
                assert_eq!(hash(ptr::null(), 0, ptr::null_mut(), 0), 0);
                assert_eq!(hash(p, 32, ptr::null_mut(), 0), 0);
                assert_eq!(hash(p, 32, p, 0), 0);
                assert_eq!(hash(ptr::null(), 1, p, 0), PqcStatus::NullPointer as c_int);
                assert_eq!(
                    hash(p, MAX_SLICE_LEN + 1, p, 0),
                    PqcStatus::InvalidLength as c_int
                );
                assert_eq!(
                    hash(ptr::null(), usize::MAX, p, 0),
                    PqcStatus::NullPointer as c_int
                );
                // Output errors still take precedence for nonempty requests.
                assert_eq!(
                    hash(ptr::null(), 1, p, usize::MAX),
                    PqcStatus::InvalidLength as c_int
                );
                assert_eq!(
                    hash(p, usize::MAX, ptr::null_mut(), 1),
                    PqcStatus::NullPointer as c_int
                );
            }
            assert_eq!(bytes, [0xa5; 32]);
        }
    }

    #[test]
    fn ffi_status_and_version_match_the_c_contract() {
        assert_eq!(quantaegis_abi_version(), 1);
        // SAFETY: The version is a NUL-terminated static string.
        let version = unsafe { core::ffi::CStr::from_ptr(quantaegis_version_string()) };
        assert_eq!(version.to_bytes(), env!("CARGO_PKG_VERSION").as_bytes());
        for (error, code) in [
            (
                Error::InvalidLength {
                    expected: 1,
                    actual: 2,
                },
                -2,
            ),
            (
                Error::ContextTooLong {
                    max: 255,
                    actual: 256,
                },
                -2,
            ),
            (Error::InvalidEncapsulationKey, -3),
            (Error::InvalidDecapsulationKey, -4),
            (Error::InvalidCiphertext, -5),
            (Error::RngFailure, -6),
            (Error::InvalidVerifyingKey, -7),
            (Error::InvalidSigningKey, -8),
            (Error::InvalidSignature, -9),
            (Error::UnsupportedAlgorithm, -99),
        ] {
            assert_eq!(PqcStatus::from(error) as c_int, code);
        }
        assert_eq!(
            check_exact::<32>(ptr::null(), 0),
            Err(PqcStatus::NullPointer)
        );
        assert_eq!(check_exact::<32>(at(1), 31), Err(PqcStatus::InvalidLength));
        assert_eq!(check_exact::<32>(at(1), 32), Ok(()));
    }

    #[test]
    fn ffi_status_message_covers_all_known_and_unknown_codes() {
        let known: [(c_int, &str); 12] = [
            (PqcStatus::Ok as c_int, "ok"),
            (PqcStatus::NullPointer as c_int, "null pointer argument"),
            (PqcStatus::InvalidLength as c_int, "invalid buffer length"),
            (
                PqcStatus::InvalidEncapsulationKey as c_int,
                "invalid encapsulation key",
            ),
            (
                PqcStatus::InvalidDecapsulationKey as c_int,
                "invalid decapsulation key",
            ),
            (PqcStatus::InvalidCiphertext as c_int, "invalid ciphertext"),
            (PqcStatus::RngFailure as c_int, "OS CSPRNG failure"),
            (
                PqcStatus::InvalidVerifyingKey as c_int,
                "invalid verifying key",
            ),
            (PqcStatus::InvalidSigningKey as c_int, "invalid signing key"),
            (PqcStatus::InvalidSignature as c_int, "invalid signature"),
            (
                PqcStatus::BufferOverlap as c_int,
                "overlapping input/output buffers",
            ),
            (PqcStatus::Internal as c_int, "internal error"),
        ];
        for (code, expected) in known {
            let msg_ptr = quantaegis_status_message(code);
            assert!(!msg_ptr.is_null());
            // SAFETY: `quantaegis_status_message` always returns a static NUL-terminated string.
            let cstr = unsafe { core::ffi::CStr::from_ptr(msg_ptr) };
            assert_eq!(cstr.to_str(), Ok(expected));
        }

        for unknown in [-999, 1, -11, c_int::MIN, c_int::MAX] {
            let msg_ptr = quantaegis_status_message(unknown);
            assert!(!msg_ptr.is_null());
            // SAFETY: `quantaegis_status_message` always returns a static NUL-terminated string.
            let cstr = unsafe { core::ffi::CStr::from_ptr(msg_ptr) };
            assert_eq!(cstr.to_str(), Ok("unknown status code"));
        }
    }

    /// Verifies that a two-output entry point rejects `exact - 1` and `exact + 1` on each
    /// output independently with `InvalidLength` and leaves both buffers untouched.
    fn check_two_outputs(
        first_exact: usize,
        second_exact: usize,
        mut call: impl FnMut(*mut u8, usize, *mut u8, usize) -> c_int,
    ) {
        const SENTINEL: u8 = 0xA5;
        let mut first = vec![SENTINEL; first_exact + 1];
        let mut second = vec![SENTINEL; second_exact + 1];
        let bad_cases = [
            (first_exact - 1, second_exact),
            (first_exact + 1, second_exact),
            (first_exact, second_exact - 1),
            (first_exact, second_exact + 1),
        ];
        for (len1, len2) in bad_cases {
            assert_eq!(
                call(first.as_mut_ptr(), len1, second.as_mut_ptr(), len2),
                INVALID_LENGTH
            );
            assert!(first.iter().all(|&b| b == SENTINEL));
            assert!(second.iter().all(|&b| b == SENTINEL));
        }
    }

    /// Verifies that a single-output entry point rejects `exact - 1` and `exact + 1` with
    /// `InvalidLength` and leaves the output buffer untouched.
    fn check_one_output(exact: usize, mut call: impl FnMut(*mut u8, usize) -> c_int) {
        const SENTINEL: u8 = 0xA5;
        let mut out = vec![SENTINEL; exact + 1];
        for bad_len in [exact - 1, exact + 1] {
            assert_eq!(call(out.as_mut_ptr(), bad_len), INVALID_LENGTH);
            assert!(out.iter().all(|&b| b == SENTINEL));
        }
    }

    #[test]
    fn ffi_kem_keygen_output_length_boundaries_leave_buffers_untouched() {
        let kem_keygens: [(KeygenFn, usize, usize); 4] = [
            (
                quantaegis_ml_kem_512_keygen,
                ml_kem_512::EK_LEN,
                ml_kem_512::DK_LEN,
            ),
            (
                quantaegis_ml_kem_768_keygen,
                ml_kem_768::EK_LEN,
                ml_kem_768::DK_LEN,
            ),
            (
                quantaegis_ml_kem_1024_keygen,
                ml_kem_1024::EK_LEN,
                ml_kem_1024::DK_LEN,
            ),
            (quantaegis_xwing_keygen, xwing::EK_LEN, xwing::DK_LEN),
        ];
        for (f, ek_len, dk_len) in kem_keygens {
            check_two_outputs(ek_len, dk_len, |ek, l1, dk, l2| unsafe {
                f(ek, l1, dk, l2)
            });
        }

        let seed = [0x11u8; 32];
        check_two_outputs(
            ml_kem_768::EK_LEN,
            ml_kem_768::DK_LEN,
            |ek, l1, dk, l2| unsafe {
                quantaegis_ml_kem_768_keygen_derand(
                    seed.as_ptr(),
                    32,
                    seed.as_ptr(),
                    32,
                    ek,
                    l1,
                    dk,
                    l2,
                )
            },
        );
        check_two_outputs(xwing::EK_LEN, xwing::DK_LEN, |ek, l1, dk, l2| unsafe {
            quantaegis_xwing_keygen_derand(seed.as_ptr(), 32, ek, l1, dk, l2)
        });
    }

    #[test]
    fn ffi_kem_encaps_and_decaps_output_length_boundaries_leave_buffers_untouched() {
        type DecapsFn =
            unsafe extern "C" fn(*const u8, usize, *const u8, usize, *mut u8, usize) -> c_int;

        let kem_encaps: [(EncapsFn, usize, usize); 4] = [
            (
                quantaegis_ml_kem_512_encaps,
                ml_kem_512::EK_LEN,
                ml_kem_512::CT_LEN,
            ),
            (
                quantaegis_ml_kem_768_encaps,
                ml_kem_768::EK_LEN,
                ml_kem_768::CT_LEN,
            ),
            (
                quantaegis_ml_kem_1024_encaps,
                ml_kem_1024::EK_LEN,
                ml_kem_1024::CT_LEN,
            ),
            (quantaegis_xwing_encaps, xwing::EK_LEN, xwing::CT_LEN),
        ];
        for (f, ek_len, ct_len) in kem_encaps {
            let ek = vec![0u8; ek_len];
            check_two_outputs(ct_len, 32, |ct, l1, ss, l2| unsafe {
                f(ek.as_ptr(), ek_len, ct, l1, ss, l2)
            });
        }

        let seed = [0x11u8; 32];
        let eseed = [0x22u8; xwing::ENCAPS_SEED_LEN];
        let ek768 = vec![0u8; ml_kem_768::EK_LEN];
        check_two_outputs(ml_kem_768::CT_LEN, 32, |ct, l1, ss, l2| unsafe {
            quantaegis_ml_kem_768_encaps_derand(
                ek768.as_ptr(),
                ek768.len(),
                seed.as_ptr(),
                32,
                ct,
                l1,
                ss,
                l2,
            )
        });
        let ek_xwing = vec![0u8; xwing::EK_LEN];
        check_two_outputs(xwing::CT_LEN, 32, |ct, l1, ss, l2| unsafe {
            quantaegis_xwing_encaps_derand(
                ek_xwing.as_ptr(),
                ek_xwing.len(),
                eseed.as_ptr(),
                eseed.len(),
                ct,
                l1,
                ss,
                l2,
            )
        });

        let kem_decaps: [(DecapsFn, usize, usize); 4] = [
            (
                quantaegis_ml_kem_512_decaps,
                ml_kem_512::DK_LEN,
                ml_kem_512::CT_LEN,
            ),
            (
                quantaegis_ml_kem_768_decaps,
                ml_kem_768::DK_LEN,
                ml_kem_768::CT_LEN,
            ),
            (
                quantaegis_ml_kem_1024_decaps,
                ml_kem_1024::DK_LEN,
                ml_kem_1024::CT_LEN,
            ),
            (quantaegis_xwing_decaps, xwing::DK_LEN, xwing::CT_LEN),
        ];
        for (f, dk_len, ct_len) in kem_decaps {
            let dk = vec![0u8; dk_len];
            let ct = vec![0u8; ct_len];
            check_one_output(32, |ss, l| unsafe {
                f(dk.as_ptr(), dk_len, ct.as_ptr(), ct_len, ss, l)
            });
        }
    }

    #[test]
    fn ffi_signature_keygen_output_length_boundaries_leave_buffers_untouched() {
        let sig_keygens: [(KeygenFn, usize, usize); 10] = [
            (
                quantaegis_ml_dsa_44_keygen,
                ml_dsa_44::PK_LEN,
                ml_dsa_44::SK_LEN,
            ),
            (
                quantaegis_ml_dsa_65_keygen,
                ml_dsa_65::PK_LEN,
                ml_dsa_65::SK_LEN,
            ),
            (
                quantaegis_ml_dsa_87_keygen,
                ml_dsa_87::PK_LEN,
                ml_dsa_87::SK_LEN,
            ),
            (
                quantaegis_mldsa65_ed25519_keygen,
                mldsa65_ed25519::PK_LEN,
                mldsa65_ed25519::SK_LEN,
            ),
            (
                quantaegis_slh_dsa_shake_128s_keygen,
                slh_dsa_shake_128s::PK_LEN,
                slh_dsa_shake_128s::SK_LEN,
            ),
            (
                quantaegis_slh_dsa_shake_128f_keygen,
                slh_dsa_shake_128f::PK_LEN,
                slh_dsa_shake_128f::SK_LEN,
            ),
            (
                quantaegis_slh_dsa_shake_192s_keygen,
                slh_dsa_shake_192s::PK_LEN,
                slh_dsa_shake_192s::SK_LEN,
            ),
            (
                quantaegis_slh_dsa_shake_192f_keygen,
                slh_dsa_shake_192f::PK_LEN,
                slh_dsa_shake_192f::SK_LEN,
            ),
            (
                quantaegis_slh_dsa_shake_256s_keygen,
                slh_dsa_shake_256s::PK_LEN,
                slh_dsa_shake_256s::SK_LEN,
            ),
            (
                quantaegis_slh_dsa_shake_256f_keygen,
                slh_dsa_shake_256f::PK_LEN,
                slh_dsa_shake_256f::SK_LEN,
            ),
        ];
        for (f, pk_len, sk_len) in sig_keygens {
            check_two_outputs(pk_len, sk_len, |pk, l1, sk, l2| unsafe {
                f(pk, l1, sk, l2)
            });
        }

        let seed64 = [0x33u8; 64];
        check_two_outputs(
            ml_dsa_65::PK_LEN,
            ml_dsa_65::SK_LEN,
            |pk, l1, sk, l2| unsafe {
                quantaegis_ml_dsa_65_keygen_from_seed(seed64.as_ptr(), 32, pk, l1, sk, l2)
            },
        );
        check_two_outputs(
            mldsa65_ed25519::PK_LEN,
            mldsa65_ed25519::SK_LEN,
            |pk, l1, sk, l2| unsafe {
                quantaegis_mldsa65_ed25519_keygen_from_seed(seed64.as_ptr(), 64, pk, l1, sk, l2)
            },
        );
    }

    #[test]
    fn ffi_signature_sign_and_hash_output_length_boundaries_leave_buffers_untouched() {
        let signers: [(SignFn, usize, usize); 14] = [
            (
                quantaegis_ml_dsa_44_sign,
                ml_dsa_44::SK_LEN,
                ml_dsa_44::SIG_LEN,
            ),
            (
                quantaegis_ml_dsa_44_sign_deterministic,
                ml_dsa_44::SK_LEN,
                ml_dsa_44::SIG_LEN,
            ),
            (
                quantaegis_ml_dsa_65_sign,
                ml_dsa_65::SK_LEN,
                ml_dsa_65::SIG_LEN,
            ),
            (
                quantaegis_ml_dsa_65_sign_deterministic,
                ml_dsa_65::SK_LEN,
                ml_dsa_65::SIG_LEN,
            ),
            (
                quantaegis_ml_dsa_87_sign,
                ml_dsa_87::SK_LEN,
                ml_dsa_87::SIG_LEN,
            ),
            (
                quantaegis_ml_dsa_87_sign_deterministic,
                ml_dsa_87::SK_LEN,
                ml_dsa_87::SIG_LEN,
            ),
            (
                quantaegis_mldsa65_ed25519_sign,
                mldsa65_ed25519::SK_LEN,
                mldsa65_ed25519::SIG_LEN,
            ),
            (
                quantaegis_mldsa65_ed25519_sign_deterministic,
                mldsa65_ed25519::SK_LEN,
                mldsa65_ed25519::SIG_LEN,
            ),
            (
                quantaegis_slh_dsa_shake_128s_sign,
                slh_dsa_shake_128s::SK_LEN,
                slh_dsa_shake_128s::SIG_LEN,
            ),
            (
                quantaegis_slh_dsa_shake_128f_sign_deterministic,
                slh_dsa_shake_128f::SK_LEN,
                slh_dsa_shake_128f::SIG_LEN,
            ),
            (
                quantaegis_slh_dsa_shake_192s_sign,
                slh_dsa_shake_192s::SK_LEN,
                slh_dsa_shake_192s::SIG_LEN,
            ),
            (
                quantaegis_slh_dsa_shake_192f_sign_deterministic,
                slh_dsa_shake_192f::SK_LEN,
                slh_dsa_shake_192f::SIG_LEN,
            ),
            (
                quantaegis_slh_dsa_shake_256s_sign,
                slh_dsa_shake_256s::SK_LEN,
                slh_dsa_shake_256s::SIG_LEN,
            ),
            (
                quantaegis_slh_dsa_shake_256f_sign_deterministic,
                slh_dsa_shake_256f::SK_LEN,
                slh_dsa_shake_256f::SIG_LEN,
            ),
        ];
        let msg = b"output-length-boundary";
        for (f, sk_len, sig_len) in signers {
            let sk = vec![0u8; sk_len];
            check_one_output(sig_len, |sig, l| unsafe {
                f(
                    sk.as_ptr(),
                    sk_len,
                    msg.as_ptr(),
                    msg.len(),
                    ptr::null(),
                    0,
                    sig,
                    l,
                )
            });
        }

        // Fixed-size SHA-3 output boundaries
        check_one_output(32, |out, l| unsafe {
            quantaegis_sha3_256(msg.as_ptr(), msg.len(), out, l)
        });
        check_one_output(64, |out, l| unsafe {
            quantaegis_sha3_512(msg.as_ptr(), msg.len(), out, l)
        });
    }
}
