//! Exact 26-symbol C11 ABI (`include/quantaegis_fips.h`) for `libquantaegis_fips.so`.
//!
//! Every exported function uses `#[unsafe(no_mangle)] pub unsafe extern "C" fn` (or safe
//! `pub extern "C" fn` where no pointers are accepted), validates all caller pointers, alignments,
//! lengths, and buffer non-overlap prior to accessing memory, computes outputs into initialized
//! Rust buffers before copying via `ptr::copy_nonoverlapping` (avoiding UB on uninitialized C
//! output buffers and preserving caller buffers on error), and translates every boundary or core
//! error into a stable negative `i32` status code without unwinding across the FFI boundary.

use core::ffi::c_char;
use core::mem::size_of;
use core::ptr;
use core::slice;

use quantaegis_core::{Error, SecretBytes};
use quantaegis_fips::{
    FipsModuleState, KemKeyUsage, KeyAlgorithm, KeyHandle, MlDsaParam, MlKemParam, SlhDsaParam,
};

use crate::state::{
    BoundaryError, BoundaryResult, init_module, show_status_with, static_version_info,
    with_active_module, zeroize_module,
};

/// Current C ABI version returned by [`quantaegis_fips_abi_version`].
pub const QUANTAEGIS_FIPS_ABI_VERSION: u32 = 1;

// Stable C ABI status/error codes (matching `include/quantaegis_fips.h`).
/// Operation succeeded.
pub const QUANTAEGIS_FIPS_OK: i32 = 0;
/// Null/misaligned pointer, overlapping buffers, unknown parameter set, or out-of-range length.
pub const QUANTAEGIS_FIPS_ERR_INVALID_ARG: i32 = -1;
/// Buffer length does not match the algorithm parameter specification.
pub const QUANTAEGIS_FIPS_ERR_INVALID_LENGTH: i32 = -2;
/// Malformed key or ciphertext encoding.
pub const QUANTAEGIS_FIPS_ERR_INVALID_ENCODING: i32 = -3;
/// Signature or HMAC tag verification failed.
pub const QUANTAEGIS_FIPS_ERR_INVALID_SIGNATURE: i32 = -4;
/// Context string exceeds the FIPS 204 / FIPS 205 255-byte limit.
pub const QUANTAEGIS_FIPS_ERR_CONTEXT_TOO_LONG: i32 = -5;
/// Policy violation (invalid/stale/mismatched handle, handle table full, or unsupported platform).
pub const QUANTAEGIS_FIPS_ERR_POLICY_VIOLATION: i32 = -6;
/// Pre-operational/conditional/integrity self-test failed or module not operational.
pub const QUANTAEGIS_FIPS_ERR_SELF_TEST_FAILED: i32 = -7;
/// Module is permanently locked in `ErrorState`; process restart is required.
pub const QUANTAEGIS_FIPS_ERR_MODULE_IN_ERROR_STATE: i32 = -8;
/// Post-`fork()` child process detected before acquiring module locks.
pub const QUANTAEGIS_FIPS_ERR_FORK_DETECTED: i32 = -9;
/// Parent RBGC or operational DRBG health check / entropy failure.
pub const QUANTAEGIS_FIPS_ERR_ENTROPY_FAILED: i32 = -10;
/// Pairwise consistency test (PCT) failure during key generation.
pub const QUANTAEGIS_FIPS_ERR_PCT_FAILED: i32 = -11;
/// Fallible heap allocation failure inside the C ABI staging buffer.
pub const QUANTAEGIS_FIPS_ERR_ALLOC_FAILED: i32 = -12;

// Module FSM state wire values (`quantaegis_fips_status_t.state`).
/// Newly loaded; pre-operational self-tests have not run yet.
pub const QUANTAEGIS_FIPS_STATE_UNINITIALIZED: u32 = 0;
/// Executing pre-operational self-tests.
pub const QUANTAEGIS_FIPS_STATE_PRE_OP_SELF_TEST: u32 = 1;
/// Operational in Approved-Only mode.
pub const QUANTAEGIS_FIPS_STATE_OPERATIONAL_APPROVED: u32 = 2;
/// Explicitly zeroized via `quantaegis_fips_zeroize_all`.
pub const QUANTAEGIS_FIPS_STATE_ZEROIZED: u32 = 3;
/// Permanently locked after a fatal self-test, integrity, PCT, or RBG failure.
pub const QUANTAEGIS_FIPS_STATE_ERROR: u32 = 4;

// Algorithm parameter set wire identifiers (matching `include/quantaegis_fips.h`).
/// `ML-KEM-512` (FIPS 203).
pub const QUANTAEGIS_FIPS_ML_KEM_512: u32 = 1;
/// `ML-KEM-768` (FIPS 203).
pub const QUANTAEGIS_FIPS_ML_KEM_768: u32 = 2;
/// `ML-KEM-1024` (FIPS 203).
pub const QUANTAEGIS_FIPS_ML_KEM_1024: u32 = 3;

/// Static ML-KEM key handle (`SP 800-227` / `IG D.S Scenario 1`).
pub const QUANTAEGIS_FIPS_KEM_USAGE_STATIC: u32 = 1;
/// Single-use ephemeral ML-KEM key handle (`SP 800-227 §4.2`).
pub const QUANTAEGIS_FIPS_KEM_USAGE_EPHEMERAL: u32 = 2;

/// `ML-DSA-44` (FIPS 204).
pub const QUANTAEGIS_FIPS_ML_DSA_44: u32 = 1;
/// `ML-DSA-65` (FIPS 204).
pub const QUANTAEGIS_FIPS_ML_DSA_65: u32 = 2;
/// `ML-DSA-87` (FIPS 204).
pub const QUANTAEGIS_FIPS_ML_DSA_87: u32 = 3;

/// `SLH-DSA-SHAKE-128s` (FIPS 205).
pub const QUANTAEGIS_FIPS_SLH_DSA_SHAKE_128S: u32 = 1;
/// `SLH-DSA-SHAKE-128f` (FIPS 205).
pub const QUANTAEGIS_FIPS_SLH_DSA_SHAKE_128F: u32 = 2;
/// `SLH-DSA-SHAKE-192s` (FIPS 205).
pub const QUANTAEGIS_FIPS_SLH_DSA_SHAKE_192S: u32 = 3;
/// `SLH-DSA-SHAKE-192f` (FIPS 205).
pub const QUANTAEGIS_FIPS_SLH_DSA_SHAKE_192F: u32 = 4;
/// `SLH-DSA-SHAKE-256s` (FIPS 205).
pub const QUANTAEGIS_FIPS_SLH_DSA_SHAKE_256S: u32 = 5;
/// `SLH-DSA-SHAKE-256f` (FIPS 205).
pub const QUANTAEGIS_FIPS_SLH_DSA_SHAKE_256F: u32 = 6;

/// Opaque 24-byte C wire handle for module-owned SSPs (`KeyHandle` with lossless 64-bit generation).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct QuantaegisFipsHandle {
    /// Owning `HandleTable` instance identifier.
    pub table_id: u32,
    /// Slot index inside the handle table.
    pub slot: u32,
    /// Monotonic 64-bit generation counter preventing ABA reuse.
    pub generation: u64,
    /// Bound algorithm discriminant.
    pub algorithm: u8,
    /// Bound key usage discriminant.
    pub usage: u8,
    /// Explicit zero-filled reserved padding bytes.
    pub reserved: [u8; 6],
}

const _: () = assert!(size_of::<QuantaegisFipsHandle>() == 24);

impl QuantaegisFipsHandle {
    fn from_core(handle: KeyHandle) -> Self {
        let (table_id, slot, generation, algorithm, usage) = handle.to_raw_parts();
        Self {
            table_id,
            slot,
            generation,
            algorithm,
            usage,
            reserved: [0u8; 6],
        }
    }

    fn to_core(self) -> BoundaryResult<KeyHandle> {
        if self.reserved != [0u8; 6] {
            return Err(BoundaryError::Fips(Error::PolicyViolation));
        }
        KeyHandle::from_raw_parts(
            self.table_id,
            self.slot,
            self.generation,
            self.algorithm,
            self.usage,
        )
        .ok_or(BoundaryError::Fips(Error::PolicyViolation))
    }
}

/// Caller-owned status struct populated by [`quantaegis_fips_show_status`].
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct QuantaegisFipsStatus {
    /// Current module FSM state (`QUANTAEGIS_FIPS_STATE_*`).
    pub state: u32,
    /// IG 2.4.C explicit approved-mode indicator (`1` ONLY when `OperationalApproved` AND
    /// production submission build; ALWAYS `0` on `dev-os-getrandom` or non-Linux builds).
    pub approved_mode: u8,
    /// Reserved zero bytes.
    pub reserved: [u8; 3],
    /// Number of currently active module-owned SSP key handles.
    pub active_handles: usize,
}

/// Caller-owned static version struct populated by [`quantaegis_fips_show_version`].
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct QuantaegisFipsVersion {
    /// C ABI version (`QUANTAEGIS_FIPS_ABI_VERSION`).
    pub abi_version: u32,
    /// Target FIPS 140-3 security level (`1`).
    pub security_level: u8,
    /// `1` for production IG D.U Case 4 `AF_ALG` builds, `0` for `dev-os-getrandom` / stubs.
    pub fips_submission_build: u8,
    /// Reserved zero bytes.
    pub reserved: u16,
    /// NUL-terminated canonical module name.
    pub name: [c_char; 64],
    /// NUL-terminated semantic version string.
    pub version: [c_char; 32],
    /// NUL-terminated RBG profile description.
    pub rbg_profile: [c_char; 96],
}

fn map_error(err: BoundaryError) -> i32 {
    match err {
        BoundaryError::InvalidArg => QUANTAEGIS_FIPS_ERR_INVALID_ARG,
        BoundaryError::AllocFailed => QUANTAEGIS_FIPS_ERR_ALLOC_FAILED,
        BoundaryError::ForkDetected => QUANTAEGIS_FIPS_ERR_FORK_DETECTED,
        BoundaryError::Fips(core_err) => match core_err {
            Error::InvalidLength { .. } => QUANTAEGIS_FIPS_ERR_INVALID_LENGTH,
            Error::InvalidEncapsulationKey
            | Error::InvalidDecapsulationKey
            | Error::InvalidCiphertext
            | Error::InvalidVerifyingKey
            | Error::InvalidSigningKey => QUANTAEGIS_FIPS_ERR_INVALID_ENCODING,
            Error::InvalidSignature => QUANTAEGIS_FIPS_ERR_INVALID_SIGNATURE,
            Error::ContextTooLong { .. } => QUANTAEGIS_FIPS_ERR_CONTEXT_TOO_LONG,
            Error::PolicyViolation | Error::NonApprovedService => {
                QUANTAEGIS_FIPS_ERR_POLICY_VIOLATION
            }
            Error::SelfTestFailed => QUANTAEGIS_FIPS_ERR_SELF_TEST_FAILED,
            Error::ModuleInErrorState => QUANTAEGIS_FIPS_ERR_MODULE_IN_ERROR_STATE,
            Error::PairwiseConsistencyFailed => QUANTAEGIS_FIPS_ERR_PCT_FAILED,
            Error::RngFailure
            | Error::EntropyHealthCheckFailed
            | Error::DrbgReseedRequired
            | Error::DrbgInvalidRequest => QUANTAEGIS_FIPS_ERR_ENTROPY_FAILED,
            _ => QUANTAEGIS_FIPS_ERR_POLICY_VIOLATION,
        },
    }
}

fn map_result(res: BoundaryResult<()>) -> i32 {
    match res {
        Ok(()) => QUANTAEGIS_FIPS_OK,
        Err(err) => map_error(err),
    }
}

const fn map_state(state: FipsModuleState) -> u32 {
    match state {
        FipsModuleState::Uninitialized => QUANTAEGIS_FIPS_STATE_UNINITIALIZED,
        FipsModuleState::PreOpSelfTest => QUANTAEGIS_FIPS_STATE_PRE_OP_SELF_TEST,
        FipsModuleState::OperationalApproved => QUANTAEGIS_FIPS_STATE_OPERATIONAL_APPROVED,
        FipsModuleState::Zeroized => QUANTAEGIS_FIPS_STATE_ZEROIZED,
        FipsModuleState::ErrorState => QUANTAEGIS_FIPS_STATE_ERROR,
    }
}

fn decode_ml_kem_param(param: u32) -> BoundaryResult<MlKemParam> {
    match param {
        QUANTAEGIS_FIPS_ML_KEM_512 => Ok(MlKemParam::MlKem512),
        QUANTAEGIS_FIPS_ML_KEM_768 => Ok(MlKemParam::MlKem768),
        QUANTAEGIS_FIPS_ML_KEM_1024 => Ok(MlKemParam::MlKem1024),
        _ => Err(BoundaryError::InvalidArg),
    }
}

fn decode_kem_usage(usage: u32) -> BoundaryResult<KemKeyUsage> {
    match usage {
        QUANTAEGIS_FIPS_KEM_USAGE_STATIC => Ok(KemKeyUsage::Static),
        QUANTAEGIS_FIPS_KEM_USAGE_EPHEMERAL => Ok(KemKeyUsage::Ephemeral),
        _ => Err(BoundaryError::InvalidArg),
    }
}

fn decode_ml_dsa_param(param: u32) -> BoundaryResult<MlDsaParam> {
    match param {
        QUANTAEGIS_FIPS_ML_DSA_44 => Ok(MlDsaParam::MlDsa44),
        QUANTAEGIS_FIPS_ML_DSA_65 => Ok(MlDsaParam::MlDsa65),
        QUANTAEGIS_FIPS_ML_DSA_87 => Ok(MlDsaParam::MlDsa87),
        _ => Err(BoundaryError::InvalidArg),
    }
}

fn decode_slh_dsa_param(param: u32) -> BoundaryResult<SlhDsaParam> {
    match param {
        QUANTAEGIS_FIPS_SLH_DSA_SHAKE_128S => Ok(SlhDsaParam::Shake128s),
        QUANTAEGIS_FIPS_SLH_DSA_SHAKE_128F => Ok(SlhDsaParam::Shake128f),
        QUANTAEGIS_FIPS_SLH_DSA_SHAKE_192S => Ok(SlhDsaParam::Shake192s),
        QUANTAEGIS_FIPS_SLH_DSA_SHAKE_192F => Ok(SlhDsaParam::Shake192f),
        QUANTAEGIS_FIPS_SLH_DSA_SHAKE_256S => Ok(SlhDsaParam::Shake256s),
        QUANTAEGIS_FIPS_SLH_DSA_SHAKE_256F => Ok(SlhDsaParam::Shake256f),
        _ => Err(BoundaryError::InvalidArg),
    }
}

#[inline]
fn max_slice_len() -> usize {
    usize::try_from(isize::MAX).unwrap_or(usize::MAX / 2)
}

#[inline]
fn validate_span(ptr: *const u8, len: usize) -> BoundaryResult<(usize, usize)> {
    if len == 0 {
        return Ok((0, 0));
    }
    if ptr.is_null() || len > max_slice_len() {
        return Err(BoundaryError::InvalidArg);
    }
    let start = ptr.addr();
    let end = start.checked_add(len).ok_or(BoundaryError::InvalidArg)?;
    Ok((start, end))
}

#[inline]
fn validate_typed_out<T>(ptr: *mut T) -> BoundaryResult<(usize, usize)> {
    if ptr.is_null() || !ptr.is_aligned() {
        return Err(BoundaryError::InvalidArg);
    }
    validate_span(ptr.cast::<u8>().cast_const(), size_of::<T>())
}

#[inline]
fn spans_overlap(a: (usize, usize), b: (usize, usize)) -> bool {
    a.0 < a.1 && b.0 < b.1 && a.0 < b.1 && b.0 < a.1
}

/// Fallibly allocates an initialized zeroed byte vector of `len` bytes.
fn try_alloc_zeroed(len: usize) -> BoundaryResult<Vec<u8>> {
    let mut v = Vec::new();
    v.try_reserve_exact(len)
        .map_err(|_| BoundaryError::AllocFailed)?;
    v.resize(len, 0);
    Ok(v)
}

/// Validates and borrows a caller-provided read-only C buffer.
///
/// Allows `ptr == NULL` ONLY when `len == 0` (returning `&[]`).
///
/// # Safety
/// Caller must ensure that if `len > 0`, `ptr` points to `len` readable initialized bytes for the
/// lifetime `'a`.
unsafe fn c_input_slice<'a>(ptr: *const u8, len: usize) -> BoundaryResult<&'a [u8]> {
    if len == 0 {
        return Ok(&[]);
    }
    let _ = validate_span(ptr, len)?;
    // SAFETY: Non-null, `len <= isize::MAX`, no address wrap, and caller guarantees readable memory.
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

/// Copies an initialized Rust byte slice into a validated caller-provided raw C output buffer
/// without ever creating a `&mut [u8]` over uninitialized caller memory.
///
/// # Safety
/// Caller must ensure `dst` is valid for writes of `src.len()` bytes and does not overlap `src`.
unsafe fn copy_to_c_out(src: &[u8], dst: *mut u8) {
    if !src.is_empty() {
        // SAFETY: `dst` was validated non-null, non-wrapping, and disjoint from all inputs and
        // from our freshly allocated/stack Rust buffer `src`.
        unsafe {
            ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len());
        }
    }
}

fn copy_c_str<const N: usize>(src: &str, dst: &mut [c_char; N]) {
    dst.fill(0);
    let bytes = src.as_bytes();
    let max_copy = N.saturating_sub(1).min(bytes.len());
    for (i, &b) in bytes[..max_copy].iter().enumerate() {
        dst[i] = c_char::from_ne_bytes([b]);
    }
}

// ============================================================================
// Management Services (8 exported symbols)
// ============================================================================

/// Returns the C ABI version number (`1`). Lock-free and safe in any state.
#[unsafe(no_mangle)]
pub extern "C" fn quantaegis_fips_abi_version() -> u32 {
    QUANTAEGIS_FIPS_ABI_VERSION
}

/// Runs the mandatory pre-operational self-tests (`HMAC-SHA-256` CAST -> ELF integrity -> base
/// CASTs -> disposable DRBG CAST -> operational Case 4 DRBG init) and enters `OperationalApproved`.
#[unsafe(no_mangle)]
pub extern "C" fn quantaegis_fips_init() -> i32 {
    map_result(init_module())
}

/// Populates `*status_out` with current module FSM state, IG 2.4.C approved-mode indicator, and
/// active SSP handle count.
///
/// # Safety
/// `status_out` must be a valid, aligned, writable pointer to `QuantaegisFipsStatus`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_fips_show_status(status_out: *mut QuantaegisFipsStatus) -> i32 {
    if status_out.is_null() || !status_out.is_aligned() {
        return QUANTAEGIS_FIPS_ERR_INVALID_ARG;
    }
    if validate_typed_out(status_out).is_err() {
        return QUANTAEGIS_FIPS_ERR_INVALID_ARG;
    }
    let Some(out_ptr) = ptr::NonNull::new(status_out) else {
        return QUANTAEGIS_FIPS_ERR_INVALID_ARG;
    };
    map_result(show_status_with(|st| {
        let wire = QuantaegisFipsStatus {
            state: map_state(st.state),
            approved_mode: u8::from(st.approved_mode),
            reserved: [0u8; 3],
            active_handles: st.active_handles,
        };
        // SAFETY: `out_ptr` was validated non-null, aligned, and caller guarantees valid
        // writable storage; committed inside `MODULE.lock()` (or lock-free fast path).
        unsafe {
            out_ptr.write(wire);
        }
    }))
}

/// Populates `*version_out` with static module name, version, security level, submission build
/// indicator, and RBG profile. 100% lock-free and safe in any state.
///
/// # Safety
/// `version_out` must be a valid, aligned, writable pointer to `QuantaegisFipsVersion`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_fips_show_version(
    version_out: *mut QuantaegisFipsVersion,
) -> i32 {
    if version_out.is_null() || !version_out.is_aligned() {
        return QUANTAEGIS_FIPS_ERR_INVALID_ARG;
    }
    if validate_typed_out(version_out).is_err() {
        return QUANTAEGIS_FIPS_ERR_INVALID_ARG;
    }
    let Some(out_ptr) = ptr::NonNull::new(version_out) else {
        return QUANTAEGIS_FIPS_ERR_INVALID_ARG;
    };
    let info = static_version_info();
    let mut wire = QuantaegisFipsVersion {
        abi_version: QUANTAEGIS_FIPS_ABI_VERSION,
        security_level: info.security_level,
        fips_submission_build: u8::from(info.fips_submission_build),
        reserved: 0,
        name: [0; 64],
        version: [0; 32],
        rbg_profile: [0; 96],
    };
    copy_c_str(info.name, &mut wire.name);
    copy_c_str(info.version, &mut wire.version);
    copy_c_str(info.rbg_profile, &mut wire.rbg_profile);
    // SAFETY: `out_ptr` was validated non-null, aligned, and caller guarantees valid storage.
    unsafe {
        out_ptr.write(wire);
    }
    QUANTAEGIS_FIPS_OK
}

/// Immediately zeroizes all module-owned SSPs (key handles and operational DRBG), resets
/// persistent parent RBGC descriptors, and transitions to `Zeroized`.
#[unsafe(no_mangle)]
pub extern "C" fn quantaegis_fips_zeroize_all() -> i32 {
    map_result(zeroize_module())
}

/// Destroys and zeroizes a single module-owned SSP key handle.
#[unsafe(no_mangle)]
pub extern "C" fn quantaegis_fips_destroy_handle(handle: QuantaegisFipsHandle) -> i32 {
    map_result(with_active_module(|module| {
        let core_handle = handle.to_core()?;
        module.destroy_handle(core_handle)?;
        Ok(())
    }))
}

/// On-demand self-test running base CASTs, runtime ELF integrity verification, disposable DRBG
/// CAST, and all previously activated conditional PQC CASTs.
#[unsafe(no_mangle)]
pub extern "C" fn quantaegis_fips_perform_self_test() -> i32 {
    map_result(with_active_module(|module| {
        module.perform_self_test()?;
        Ok(())
    }))
}

/// Exhaustive on-demand self-test running base CASTs, runtime ELF integrity verification,
/// disposable DRBG CAST, AND all 12 PQC parameter-set CASTs immediately.
#[unsafe(no_mangle)]
pub extern "C" fn quantaegis_fips_perform_full_self_test() -> i32 {
    map_result(with_active_module(|module| {
        module.perform_full_self_test()?;
        Ok(())
    }))
}

// ============================================================================
// Approved Hash & XOF Services (5 exported symbols)
// ============================================================================

/// Approved FIPS 180-4 `SHA-256` digest service (`out_len` must be `32`).
///
/// # Safety
/// `msg` (if `msg_len > 0`) must point to `msg_len` readable bytes; `out` must point to `out_len`
/// writable bytes disjoint from `msg`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_fips_sha256(
    msg: *const u8,
    msg_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    map_result((|| {
        let msg_span = validate_span(msg, msg_len)?;
        if out.is_null() {
            return Err(BoundaryError::InvalidArg);
        }
        let out_span = validate_span(out.cast_const(), out_len)?;
        if spans_overlap(msg_span, out_span) {
            return Err(BoundaryError::InvalidArg);
        }
        if out_len != 32 {
            return Err(BoundaryError::Fips(Error::InvalidLength {
                expected: 32,
                actual: out_len,
            }));
        }
        // SAFETY: Validated non-overlapping input span.
        let msg_slice = unsafe { c_input_slice(msg, msg_len)? };
        with_active_module(|module| {
            let mut digest = SecretBytes::new([0u8; 32]);
            let _ind = module.sha256(msg_slice, digest.expose_secret_mut())?;
            // SAFETY: `out` is validated non-null, writable for 32 bytes, and disjoint from `msg`;
            // committed and `digest` dropped/zeroized inside the module lock.
            unsafe {
                copy_to_c_out(digest.expose_secret(), out);
            }
            Ok(())
        })
    })())
}

/// Approved FIPS 202 `SHA3-256` digest service (`out_len` must be `32`).
///
/// # Safety
/// `msg` (if `msg_len > 0`) must point to `msg_len` readable bytes; `out` must point to `out_len`
/// writable bytes disjoint from `msg`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_fips_sha3_256(
    msg: *const u8,
    msg_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    map_result((|| {
        let msg_span = validate_span(msg, msg_len)?;
        if out.is_null() {
            return Err(BoundaryError::InvalidArg);
        }
        let out_span = validate_span(out.cast_const(), out_len)?;
        if spans_overlap(msg_span, out_span) {
            return Err(BoundaryError::InvalidArg);
        }
        if out_len != 32 {
            return Err(BoundaryError::Fips(Error::InvalidLength {
                expected: 32,
                actual: out_len,
            }));
        }
        // SAFETY: Validated non-overlapping input span.
        let msg_slice = unsafe { c_input_slice(msg, msg_len)? };
        with_active_module(|module| {
            let mut digest = SecretBytes::new([0u8; 32]);
            let _ind = module.sha3_256(msg_slice, digest.expose_secret_mut())?;
            // SAFETY: `out` is validated non-null, writable for 32 bytes, and disjoint from `msg`;
            // committed and `digest` dropped/zeroized inside the module lock.
            unsafe {
                copy_to_c_out(digest.expose_secret(), out);
            }
            Ok(())
        })
    })())
}

/// Approved FIPS 202 `SHA3-512` digest service (`out_len` must be `64`).
///
/// # Safety
/// `msg` (if `msg_len > 0`) must point to `msg_len` readable bytes; `out` must point to `out_len`
/// writable bytes disjoint from `msg`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_fips_sha3_512(
    msg: *const u8,
    msg_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    map_result((|| {
        let msg_span = validate_span(msg, msg_len)?;
        if out.is_null() {
            return Err(BoundaryError::InvalidArg);
        }
        let out_span = validate_span(out.cast_const(), out_len)?;
        if spans_overlap(msg_span, out_span) {
            return Err(BoundaryError::InvalidArg);
        }
        if out_len != 64 {
            return Err(BoundaryError::Fips(Error::InvalidLength {
                expected: 64,
                actual: out_len,
            }));
        }
        // SAFETY: Validated non-overlapping input span.
        let msg_slice = unsafe { c_input_slice(msg, msg_len)? };
        with_active_module(|module| {
            let mut digest = SecretBytes::new([0u8; 64]);
            let _ind = module.sha3_512(msg_slice, digest.expose_secret_mut())?;
            // SAFETY: `out` is validated non-null, writable for 64 bytes, and disjoint from `msg`;
            // committed and `digest` dropped/zeroized inside the module lock.
            unsafe {
                copy_to_c_out(digest.expose_secret(), out);
            }
            Ok(())
        })
    })())
}

/// Approved FIPS 202 `SHAKE128` XOF service (`out_len` arbitrary, `0` permitted).
///
/// # Safety
/// `msg` (if `msg_len > 0`) must point to `msg_len` readable bytes; `out` (if `out_len > 0`) must
/// point to `out_len` writable bytes disjoint from `msg`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_fips_shake128(
    msg: *const u8,
    msg_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    map_result((|| {
        let msg_span = validate_span(msg, msg_len)?;
        let out_span = validate_span(out.cast_const(), out_len)?;
        if spans_overlap(msg_span, out_span) {
            return Err(BoundaryError::InvalidArg);
        }
        // SAFETY: Validated non-overlapping input span.
        let msg_slice = unsafe { c_input_slice(msg, msg_len)? };
        with_active_module(|module| {
            let mut offset = 0usize;
            let _ind = module.shake128_stream(msg_slice, out_len, |chunk| {
                // SAFETY: `out` is validated non-null (when `out_len > 0`), non-wrapping, writable
                // for `out_len` bytes, and disjoint from `msg_slice`; `shake128_stream` delivers
                // exactly `out_len` total bytes, so `offset + chunk.len() <= out_len`.
                unsafe {
                    copy_to_c_out(chunk, out.add(offset));
                }
                offset += chunk.len();
            })?;
            Ok(())
        })
    })())
}

/// Approved FIPS 202 `SHAKE256` XOF service (`out_len` arbitrary, `0` permitted).
///
/// # Safety
/// `msg` (if `msg_len > 0`) must point to `msg_len` readable bytes; `out` (if `out_len > 0`) must
/// point to `out_len` writable bytes disjoint from `msg`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_fips_shake256(
    msg: *const u8,
    msg_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    map_result((|| {
        let msg_span = validate_span(msg, msg_len)?;
        let out_span = validate_span(out.cast_const(), out_len)?;
        if spans_overlap(msg_span, out_span) {
            return Err(BoundaryError::InvalidArg);
        }
        // SAFETY: Validated non-overlapping input span.
        let msg_slice = unsafe { c_input_slice(msg, msg_len)? };
        with_active_module(|module| {
            let mut offset = 0usize;
            let _ind = module.shake256_stream(msg_slice, out_len, |chunk| {
                // SAFETY: `out` is validated non-null (when `out_len > 0`), non-wrapping, writable
                // for `out_len` bytes, and disjoint from `msg_slice`; `shake256_stream` delivers
                // exactly `out_len` total bytes, so `offset + chunk.len() <= out_len`.
                unsafe {
                    copy_to_c_out(chunk, out.add(offset));
                }
                offset += chunk.len();
            })?;
            Ok(())
        })
    })())
}

// ============================================================================
// Approved HMAC-SHA-256 Services (3 exported symbols)
// ============================================================================

/// Approved FIPS 198-1 `HMAC-SHA-256` key generation returning an opaque 256-bit key handle.
///
/// # Safety
/// `handle_out` must be a valid, aligned, writable pointer to `QuantaegisFipsHandle`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_fips_hmac_sha256_keygen(
    handle_out: *mut QuantaegisFipsHandle,
) -> i32 {
    if validate_typed_out(handle_out).is_err() {
        return QUANTAEGIS_FIPS_ERR_INVALID_ARG;
    }
    map_result(with_active_module(|module| {
        let (handle, _ind) = module.hmac_sha256_keygen()?;
        // SAFETY: `handle_out` was validated non-null, aligned, and writable.
        unsafe {
            handle_out.write(QuantaegisFipsHandle::from_core(handle));
        }
        Ok(())
    }))
}

/// Approved FIPS 198-1 `HMAC-SHA-256` MAC generation (`tag_len` must be `32`).
///
/// # Safety
/// `msg` (if `msg_len > 0`) must point to `msg_len` readable bytes; `tag_out` must point to
/// `tag_len` writable bytes disjoint from `msg`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_fips_hmac_sha256_mac(
    handle: QuantaegisFipsHandle,
    msg: *const u8,
    msg_len: usize,
    tag_out: *mut u8,
    tag_len: usize,
) -> i32 {
    map_result((|| {
        let msg_span = validate_span(msg, msg_len)?;
        if tag_out.is_null() {
            return Err(BoundaryError::InvalidArg);
        }
        let tag_span = validate_span(tag_out.cast_const(), tag_len)?;
        if spans_overlap(msg_span, tag_span) {
            return Err(BoundaryError::InvalidArg);
        }
        if tag_len != 32 {
            return Err(BoundaryError::Fips(Error::InvalidLength {
                expected: 32,
                actual: tag_len,
            }));
        }
        // SAFETY: Validated non-overlapping input span.
        let msg_slice = unsafe { c_input_slice(msg, msg_len)? };
        with_active_module(|module| {
            let core_handle = handle.to_core()?;
            let mut tag = SecretBytes::new([0u8; 32]);
            let _ind = module.hmac_sha256_mac(core_handle, msg_slice, tag.expose_secret_mut())?;
            // SAFETY: `tag_out` is validated non-null, writable for 32 bytes, and disjoint from
            // `msg`; committed and `tag` dropped/zeroized inside the module lock.
            unsafe {
                copy_to_c_out(tag.expose_secret(), tag_out);
            }
            Ok(())
        })
    })())
}

/// Approved FIPS 198-1 `HMAC-SHA-256` constant-time MAC verification (`tag_len` must be `32`).
///
/// # Safety
/// `msg` (if `msg_len > 0`) and `tag` (if `tag_len > 0`) must point to valid readable buffers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_fips_hmac_sha256_verify(
    handle: QuantaegisFipsHandle,
    msg: *const u8,
    msg_len: usize,
    tag: *const u8,
    tag_len: usize,
) -> i32 {
    map_result((|| {
        // SAFETY: Validated readable input span.
        let msg_slice = unsafe { c_input_slice(msg, msg_len)? };
        if tag.is_null() {
            return Err(BoundaryError::InvalidArg);
        }
        if tag_len != 32 {
            return Err(BoundaryError::Fips(Error::InvalidLength {
                expected: 32,
                actual: tag_len,
            }));
        }
        // SAFETY: Validated 32-byte readable span.
        let tag_slice = unsafe { c_input_slice(tag, tag_len)? };
        let tag_arr: &[u8; 32] = tag_slice
            .try_into()
            .map_err(|_| BoundaryError::InvalidArg)?;
        with_active_module(|module| {
            let core_handle = handle.to_core()?;
            let _ind = module.hmac_sha256_verify(core_handle, msg_slice, tag_arr)?;
            Ok(())
        })
    })())
}

// ============================================================================
// Approved ML-KEM Services (4 exported symbols)
// ============================================================================

/// Approved FIPS 203 / SP 800-227 `ML-KEM.KeyGen` service with mandatory PCT.
///
/// # Safety
/// `ek_out` must point to `ek_len` writable bytes; `handle_out` must be a valid, aligned, writable
/// pointer to `QuantaegisFipsHandle` disjoint from `ek_out`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_fips_ml_kem_keygen(
    param: u32,
    usage: u32,
    ek_out: *mut u8,
    ek_len: usize,
    handle_out: *mut QuantaegisFipsHandle,
) -> i32 {
    map_result((|| {
        let kem_param = decode_ml_kem_param(param)?;
        let kem_usage = decode_kem_usage(usage)?;
        if ek_out.is_null() {
            return Err(BoundaryError::InvalidArg);
        }
        let ek_span = validate_span(ek_out.cast_const(), ek_len)?;
        let h_span = validate_typed_out(handle_out)?;
        if spans_overlap(ek_span, h_span) {
            return Err(BoundaryError::InvalidArg);
        }
        if ek_len != kem_param.ek_len() {
            return Err(BoundaryError::Fips(Error::InvalidLength {
                expected: kem_param.ek_len(),
                actual: ek_len,
            }));
        }
        with_active_module(|module| {
            let (handle, _ind) =
                module.ml_kem_keygen_with(kem_param, kem_usage, ek_len, |key| {
                    assert_eq!(key.len(), ek_len);
                    // SAFETY: The validated, disjoint output is writable for exactly
                    // the checked public key length. This runs only after the PCT.
                    unsafe { copy_to_c_out(key, ek_out) }
                })?;
            // SAFETY: Checked for alignment, writability and disjointness above.
            unsafe { handle_out.write(QuantaegisFipsHandle::from_core(handle)) };
            Ok(())
        })
    })())
}

/// Approved FIPS 203 / SP 800-227 `ML-KEM.Encaps` service (`ss_len` must be `32`).
///
/// # Safety
/// `ek` must point to `ek_len` readable bytes; `ct_out` and `ss_out` must point to mutually
/// disjoint writable buffers that also do not overlap `ek`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_fips_ml_kem_encaps(
    param: u32,
    ek: *const u8,
    ek_len: usize,
    ct_out: *mut u8,
    ct_len: usize,
    ss_out: *mut u8,
    ss_len: usize,
) -> i32 {
    map_result((|| {
        let kem_param = decode_ml_kem_param(param)?;
        if ek.is_null() || ct_out.is_null() || ss_out.is_null() {
            return Err(BoundaryError::InvalidArg);
        }
        let ek_span = validate_span(ek, ek_len)?;
        let ct_span = validate_span(ct_out.cast_const(), ct_len)?;
        let ss_span = validate_span(ss_out.cast_const(), ss_len)?;
        if spans_overlap(ek_span, ct_span)
            || spans_overlap(ek_span, ss_span)
            || spans_overlap(ct_span, ss_span)
        {
            return Err(BoundaryError::InvalidArg);
        }
        if ss_len != 32 {
            return Err(BoundaryError::Fips(Error::InvalidLength {
                expected: 32,
                actual: ss_len,
            }));
        }
        if ct_len != kem_param.ct_len() {
            return Err(BoundaryError::Fips(Error::InvalidLength {
                expected: kem_param.ct_len(),
                actual: ct_len,
            }));
        }
        // SAFETY: Validated readable `ek` buffer disjoint from outputs.
        let ek_slice = unsafe { c_input_slice(ek, ek_len)? };
        with_active_module(|module| {
            let mut ss_buf = SecretBytes::new([0u8; 32]);
            let _ind = module.ml_kem_encaps_with(
                kem_param,
                ek_slice,
                ct_len,
                ss_buf.expose_secret_mut(),
                |ct| {
                    assert_eq!(ct.len(), ct_len);
                    // SAFETY: The validated output is disjoint from both other
                    // buffers. The module checks the ciphertext length before commit.
                    unsafe { copy_to_c_out(ct, ct_out) }
                },
            )?;
            // SAFETY: Validated writable 32-byte output, committed under the lock.
            unsafe { copy_to_c_out(ss_buf.expose_secret(), ss_out) };
            Ok(())
        })
    })())
}

/// Approved FIPS 203 / SP 800-227 `ML-KEM.Decaps` service for **static** key handles (`ss_len` = 32).
///
/// # Safety
/// `ct` (if `ct_len > 0`) must point to `ct_len` readable bytes; `ss_out` must point to 32
/// writable bytes disjoint from `ct`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_fips_ml_kem_decaps(
    handle: QuantaegisFipsHandle,
    ct: *const u8,
    ct_len: usize,
    ss_out: *mut u8,
    ss_len: usize,
) -> i32 {
    map_result((|| {
        if ss_out.is_null() {
            return Err(BoundaryError::InvalidArg);
        }
        let ct_span = validate_span(ct, ct_len)?;
        let ss_span = validate_span(ss_out.cast_const(), ss_len)?;
        if spans_overlap(ct_span, ss_span) {
            return Err(BoundaryError::InvalidArg);
        }
        if ss_len != 32 {
            return Err(BoundaryError::Fips(Error::InvalidLength {
                expected: 32,
                actual: ss_len,
            }));
        }
        // SAFETY: Validated readable `ct` buffer disjoint from `ss_out`.
        let ct_slice = unsafe { c_input_slice(ct, ct_len)? };
        with_active_module(|module| {
            let core_handle = handle.to_core()?;
            let mut ss_buf = SecretBytes::new([0u8; 32]);
            let _ind = module.ml_kem_decaps(core_handle, ct_slice, ss_buf.expose_secret_mut())?;
            // SAFETY: `ss_out` was validated non-null and writable for 32 bytes; committed and
            // `ss_buf` dropped/zeroized inside the module lock.
            unsafe {
                copy_to_c_out(ss_buf.expose_secret(), ss_out);
            }
            Ok(())
        })
    })())
}

/// Approved FIPS 203 / SP 800-227 §4.2 `ML-KEM.Decaps` service for **single-use ephemeral** key
/// handles (`ss_len` = 32).
///
/// Unconditionally destroys and zeroizes any valid ephemeral key handle on the first decapsulation
/// attempt, including on ANY malformed ciphertext or output parameter (`(NULL, 0)`, `(NULL, >0)`,
/// `ct_len > isize::MAX`, wrong `ct_len`, buffer overlap, or bad `ss_out`/`ss_len`).
///
/// # Safety
/// `ct` (if non-null and `ct_len > 0`) must point to `ct_len` readable bytes; `ss_out` must point
/// to 32 writable bytes disjoint from `ct`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_fips_ml_kem_decaps_ephemeral(
    handle: QuantaegisFipsHandle,
    ct: *const u8,
    ct_len: usize,
    ss_out: *mut u8,
    ss_len: usize,
) -> i32 {
    map_result(with_active_module(|module| {
        let core_handle = handle.to_core()?;
        let expected_ct_len = match core_handle.algorithm() {
            KeyAlgorithm::MlKem512 => MlKemParam::MlKem512.ct_len(),
            KeyAlgorithm::MlKem768 => MlKemParam::MlKem768.ct_len(),
            KeyAlgorithm::MlKem1024 => MlKemParam::MlKem1024.ct_len(),
            _ => return Err(BoundaryError::Fips(Error::PolicyViolation)),
        };

        // Determine if caller arguments are valid BEFORE borrowing `ct`. On ANY argument error
        // (bad `ss_out`, bad `ss_len`, null `ct`, wrong `ct_len`, wrapping span, or overlap),
        // pass `&[]` to `module.ml_kem_decaps_ephemeral` so SP 800-227 §4.2 single-use
        // consumption STILL destroys and zeroizes the ephemeral key handle!
        let arg_err: Option<BoundaryError> = if ss_out.is_null() {
            Some(BoundaryError::InvalidArg)
        } else if ss_len != 32 {
            Some(BoundaryError::Fips(Error::InvalidLength {
                expected: 32,
                actual: ss_len,
            }))
        } else if let Err(e) = validate_span(ss_out.cast_const(), ss_len) {
            Some(e)
        } else if ct_len != expected_ct_len {
            if ct_len > 0 && ct.is_null() {
                Some(BoundaryError::InvalidArg)
            } else {
                Some(BoundaryError::Fips(Error::InvalidLength {
                    expected: expected_ct_len,
                    actual: ct_len,
                }))
            }
        } else if ct.is_null() {
            Some(BoundaryError::InvalidArg)
        } else {
            match (
                validate_span(ct, ct_len),
                validate_span(ss_out.cast_const(), ss_len),
            ) {
                (Ok(ct_span), Ok(ss_span)) if !spans_overlap(ct_span, ss_span) => None,
                _ => Some(BoundaryError::InvalidArg),
            }
        };

        let ct_slice: &[u8] = if arg_err.is_some() {
            &[]
        } else {
            // SAFETY: `ct_len == expected_ct_len`, `ct` is non-null, non-wrapping, and disjoint
            // from `ss_out`.
            unsafe { c_input_slice(ct, ct_len)? }
        };

        let mut ss_buf = SecretBytes::new([0u8; 32]);
        let core_res =
            module.ml_kem_decaps_ephemeral(core_handle, ct_slice, ss_buf.expose_secret_mut());

        match (core_res, arg_err) {
            (Ok(_ind), None) => {
                // SAFETY: `ss_out` was validated non-null and writable for 32 bytes; committed and
                // `ss_buf` dropped/zeroized inside the module lock.
                unsafe {
                    copy_to_c_out(ss_buf.expose_secret(), ss_out);
                }
                Ok(())
            }
            (Err(Error::InvalidLength { .. }) | Ok(_), Some(override_err)) => Err(override_err),
            (Err(err), _) => Err(BoundaryError::Fips(err)),
        }
    }))
}

// ============================================================================
// Approved ML-DSA Services (3 exported symbols)
// ============================================================================

/// Approved FIPS 204 `ML-DSA.KeyGen` service with mandatory sign-then-verify PCT.
///
/// # Safety
/// `vk_out` must point to `vk_len` writable bytes; `handle_out` must be a valid, aligned, writable
/// pointer to `QuantaegisFipsHandle` disjoint from `vk_out`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_fips_ml_dsa_keygen(
    param: u32,
    vk_out: *mut u8,
    vk_len: usize,
    handle_out: *mut QuantaegisFipsHandle,
) -> i32 {
    map_result((|| {
        let dsa_param = decode_ml_dsa_param(param)?;
        if vk_out.is_null() {
            return Err(BoundaryError::InvalidArg);
        }
        let vk_span = validate_span(vk_out.cast_const(), vk_len)?;
        let h_span = validate_typed_out(handle_out)?;
        if spans_overlap(vk_span, h_span) {
            return Err(BoundaryError::InvalidArg);
        }
        if vk_len != dsa_param.pk_len() {
            return Err(BoundaryError::Fips(Error::InvalidLength {
                expected: dsa_param.pk_len(),
                actual: vk_len,
            }));
        }
        with_active_module(|module| {
            let (handle, _ind) = module.ml_dsa_keygen_with(dsa_param, vk_len, |key| {
                assert_eq!(key.len(), vk_len);
                // SAFETY: The validated, disjoint output is writable for exactly
                // the checked public key length. This runs only after the PCT.
                unsafe { copy_to_c_out(key, vk_out) }
            })?;
            // SAFETY: Checked for alignment, writability and disjointness above.
            unsafe { handle_out.write(QuantaegisFipsHandle::from_core(handle)) };
            Ok(())
        })
    })())
}

/// Approved FIPS 204 `ML-DSA.Sign` service (hedged mode using operational DRBG).
///
/// # Safety
/// `msg` (if `msg_len > 0`) and `ctx` (if `ctx_len > 0`) must point to valid readable buffers;
/// `sig_out` must point to `sig_len` writable bytes disjoint from both `msg` and `ctx`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_fips_ml_dsa_sign(
    handle: QuantaegisFipsHandle,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig_out: *mut u8,
    sig_len: usize,
) -> i32 {
    map_result((|| {
        if sig_out.is_null() {
            return Err(BoundaryError::InvalidArg);
        }
        let msg_span = validate_span(msg, msg_len)?;
        let ctx_span = validate_span(ctx, ctx_len)?;
        let sig_span = validate_span(sig_out.cast_const(), sig_len)?;
        if spans_overlap(msg_span, sig_span) || spans_overlap(ctx_span, sig_span) {
            return Err(BoundaryError::InvalidArg);
        }
        // SAFETY: Validated non-overlapping input spans.
        let msg_slice = unsafe { c_input_slice(msg, msg_len)? };
        // SAFETY: Validated non-overlapping input spans.
        let ctx_slice = unsafe { c_input_slice(ctx, ctx_len)? };
        let core_handle = handle.to_core()?;
        let dsa_param = match core_handle.algorithm() {
            KeyAlgorithm::MlDsa44 => MlDsaParam::MlDsa44,
            KeyAlgorithm::MlDsa65 => MlDsaParam::MlDsa65,
            KeyAlgorithm::MlDsa87 => MlDsaParam::MlDsa87,
            _ => return Err(BoundaryError::Fips(Error::PolicyViolation)),
        };
        if sig_len != dsa_param.sig_len() {
            return Err(BoundaryError::Fips(Error::InvalidLength {
                expected: dsa_param.sig_len(),
                actual: sig_len,
            }));
        }
        let sig_buf = try_alloc_zeroed(sig_len)?;
        with_active_module(|module| {
            let _ind =
                module.ml_dsa_sign_staged(core_handle, msg_slice, ctx_slice, sig_buf, |sig| {
                    assert_eq!(sig.len(), sig_len);
                    // SAFETY: The validated output is writable and disjoint. The module
                    // commits exactly sig_len bytes under the lock after the state check.
                    unsafe { copy_to_c_out(sig, sig_out) }
                })?;
            Ok(())
        })
    })())
}

/// Approved FIPS 204 `ML-DSA.Verify` service.
///
/// # Safety
/// `vk`, `sig`, `msg` (if `msg_len > 0`), and `ctx` (if `ctx_len > 0`) must point to valid
/// readable buffers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_fips_ml_dsa_verify(
    param: u32,
    vk: *const u8,
    vk_len: usize,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    map_result((|| {
        let dsa_param = decode_ml_dsa_param(param)?;
        if vk.is_null() || sig.is_null() {
            return Err(BoundaryError::InvalidArg);
        }
        // SAFETY: Validated readable input buffers.
        let vk_slice = unsafe { c_input_slice(vk, vk_len)? };
        // SAFETY: Validated readable input buffer.
        let msg_slice = unsafe { c_input_slice(msg, msg_len)? };
        // SAFETY: Validated readable input buffer.
        let ctx_slice = unsafe { c_input_slice(ctx, ctx_len)? };
        // SAFETY: Validated readable input buffer.
        let sig_slice = unsafe { c_input_slice(sig, sig_len)? };
        with_active_module(|module| {
            let _ind =
                module.ml_dsa_verify(dsa_param, vk_slice, msg_slice, ctx_slice, sig_slice)?;
            Ok(())
        })
    })())
}

// ============================================================================
// Approved SLH-DSA Services (3 exported symbols)
// ============================================================================

/// Approved FIPS 205 `SLH-DSA.KeyGen` service with mandatory IG 10.3.A `PK.seed` PCT.
///
/// # Safety
/// `vk_out` must point to `vk_len` writable bytes; `handle_out` must be a valid, aligned, writable
/// pointer to `QuantaegisFipsHandle` disjoint from `vk_out`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_fips_slh_dsa_keygen(
    param: u32,
    vk_out: *mut u8,
    vk_len: usize,
    handle_out: *mut QuantaegisFipsHandle,
) -> i32 {
    map_result((|| {
        let slh_param = decode_slh_dsa_param(param)?;
        if vk_out.is_null() {
            return Err(BoundaryError::InvalidArg);
        }
        let vk_span = validate_span(vk_out.cast_const(), vk_len)?;
        let h_span = validate_typed_out(handle_out)?;
        if spans_overlap(vk_span, h_span) {
            return Err(BoundaryError::InvalidArg);
        }
        if vk_len != slh_param.pk_len() {
            return Err(BoundaryError::Fips(Error::InvalidLength {
                expected: slh_param.pk_len(),
                actual: vk_len,
            }));
        }
        let mut vk_buf = [0u8; 64];
        let vk_slice = &mut vk_buf[..vk_len];
        with_active_module(|module| {
            let (handle, _ind) = module.slh_dsa_keygen(slh_param, vk_slice)?;
            // SAFETY: `vk_out` and `handle_out` were validated non-null, aligned, writable, and
            // disjoint; committed inside the module lock before releasing `MODULE`.
            unsafe {
                copy_to_c_out(vk_slice, vk_out);
                handle_out.write(QuantaegisFipsHandle::from_core(handle));
            }
            Ok(())
        })
    })())
}

/// Approved FIPS 205 `SLH-DSA.Sign` service (hedged mode, heap-allocated signature buffer).
///
/// # Safety
/// `msg` (if `msg_len > 0`) and `ctx` (if `ctx_len > 0`) must point to valid readable buffers;
/// `sig_out` must point to `sig_len` writable bytes disjoint from both `msg` and `ctx`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_fips_slh_dsa_sign(
    handle: QuantaegisFipsHandle,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig_out: *mut u8,
    sig_len: usize,
) -> i32 {
    map_result((|| {
        if sig_out.is_null() {
            return Err(BoundaryError::InvalidArg);
        }
        let msg_span = validate_span(msg, msg_len)?;
        let ctx_span = validate_span(ctx, ctx_len)?;
        let sig_span = validate_span(sig_out.cast_const(), sig_len)?;
        if spans_overlap(msg_span, sig_span) || spans_overlap(ctx_span, sig_span) {
            return Err(BoundaryError::InvalidArg);
        }
        // SAFETY: Validated non-overlapping input spans.
        let msg_slice = unsafe { c_input_slice(msg, msg_len)? };
        // SAFETY: Validated non-overlapping input spans.
        let ctx_slice = unsafe { c_input_slice(ctx, ctx_len)? };
        let core_handle = handle.to_core()?;
        let slh_param = match core_handle.algorithm() {
            KeyAlgorithm::SlhDsaShake128s => SlhDsaParam::Shake128s,
            KeyAlgorithm::SlhDsaShake128f => SlhDsaParam::Shake128f,
            KeyAlgorithm::SlhDsaShake192s => SlhDsaParam::Shake192s,
            KeyAlgorithm::SlhDsaShake192f => SlhDsaParam::Shake192f,
            KeyAlgorithm::SlhDsaShake256s => SlhDsaParam::Shake256s,
            KeyAlgorithm::SlhDsaShake256f => SlhDsaParam::Shake256f,
            _ => return Err(BoundaryError::Fips(Error::PolicyViolation)),
        };
        if sig_len != slh_param.sig_len() {
            return Err(BoundaryError::Fips(Error::InvalidLength {
                expected: slh_param.sig_len(),
                actual: sig_len,
            }));
        }
        let sig_buf = try_alloc_zeroed(sig_len)?;
        with_active_module(|module| {
            let _ind =
                module.slh_dsa_sign_staged(core_handle, msg_slice, ctx_slice, sig_buf, |sig| {
                    assert_eq!(sig.len(), sig_len);
                    // SAFETY: The validated output is writable and disjoint. The module
                    // commits exactly sig_len bytes under the lock after the state check.
                    unsafe { copy_to_c_out(sig, sig_out) }
                })?;
            Ok(())
        })
    })())
}

/// Approved FIPS 205 `SLH-DSA.Verify` service.
///
/// # Safety
/// `vk`, `sig`, `msg` (if `msg_len > 0`), and `ctx` (if `ctx_len > 0`) must point to valid
/// readable buffers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn quantaegis_fips_slh_dsa_verify(
    param: u32,
    vk: *const u8,
    vk_len: usize,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    map_result((|| {
        let slh_param = decode_slh_dsa_param(param)?;
        if vk.is_null() || sig.is_null() {
            return Err(BoundaryError::InvalidArg);
        }
        // SAFETY: Validated readable input buffers.
        let vk_slice = unsafe { c_input_slice(vk, vk_len)? };
        // SAFETY: Validated readable input buffer.
        let msg_slice = unsafe { c_input_slice(msg, msg_len)? };
        // SAFETY: Validated readable input buffer.
        let ctx_slice = unsafe { c_input_slice(ctx, ctx_len)? };
        // SAFETY: Validated readable input buffer.
        let sig_slice = unsafe { c_input_slice(sig, sig_len)? };
        with_active_module(|module| {
            let _ind =
                module.slh_dsa_verify(slh_param, vk_slice, msg_slice, ctx_slice, sig_slice)?;
            Ok(())
        })
    })())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_api_abi_version_version_struct_null_and_misaligned_guards_work() {
        assert_eq!(quantaegis_fips_abi_version(), 1);

        let mut ver = QuantaegisFipsVersion {
            abi_version: 0,
            security_level: 0,
            fips_submission_build: 99,
            reserved: 99,
            name: [0; 64],
            version: [0; 32],
            rbg_profile: [0; 96],
        };
        // SAFETY: `ver` is a valid stack-allocated aligned struct.
        let rc = unsafe { quantaegis_fips_show_version(&raw mut ver) };
        assert_eq!(rc, QUANTAEGIS_FIPS_OK);
        assert_eq!(ver.abi_version, 1);
        assert_eq!(ver.security_level, 1);
        assert_eq!(ver.reserved, 0);
        assert_eq!(ver.name[63], 0);
        assert_eq!(ver.version[31], 0);
        assert_eq!(ver.rbg_profile[95], 0);

        // Null pointer guards return `INVALID_ARG`.
        assert_eq!(
            // SAFETY: Testing explicit null handling.
            unsafe { quantaegis_fips_show_status(core::ptr::null_mut()) },
            QUANTAEGIS_FIPS_ERR_INVALID_ARG
        );
        assert_eq!(
            // SAFETY: Testing explicit null handling.
            unsafe { quantaegis_fips_show_version(core::ptr::null_mut()) },
            QUANTAEGIS_FIPS_ERR_INVALID_ARG
        );

        // Misaligned typed output pointer MUST return `INVALID_ARG`.
        // A byte array can start at any address. Shift only an aligned base.
        let mut raw_buf = [0u8; size_of::<QuantaegisFipsStatus>() + 1];
        #[allow(clippy::cast_ptr_alignment)]
        let base = raw_buf.as_mut_ptr().cast::<QuantaegisFipsStatus>();
        let misaligned = base.wrapping_byte_add(usize::from(base.is_aligned()));
        assert!(!misaligned.is_aligned());
        assert_eq!(
            // SAFETY: Testing explicit misalignment guard before any write.
            unsafe { quantaegis_fips_show_status(misaligned) },
            QUANTAEGIS_FIPS_ERR_INVALID_ARG
        );

        // Non-zero reserved bytes on wire handle are rejected cleanly.
        let bad_handle = QuantaegisFipsHandle {
            table_id: 1,
            slot: 0,
            generation: 1,
            algorithm: 1,
            usage: 1,
            reserved: [1, 0, 0, 0, 0, 0],
        };
        assert_eq!(
            bad_handle.to_core(),
            Err(BoundaryError::Fips(Error::PolicyViolation))
        );
    }

    #[test]
    fn c_api_overlap_detection_blocks_aliasing_buffers() {
        let mut buf = [0u8; 64];
        // SAFETY: Testing overlap rejection before creating aliasing slices.
        let rc = unsafe { quantaegis_fips_sha256(buf.as_ptr(), 32, buf.as_mut_ptr().add(16), 32) };
        assert_eq!(rc, QUANTAEGIS_FIPS_ERR_INVALID_ARG);
    }

    #[test]
    fn c_api_hash_xof_and_hmac_null_and_length_guards_work() {
        let msg = b"abc";
        let mut out64 = [0xCCu8; 64];
        let dummy_handle = QuantaegisFipsHandle {
            table_id: 1,
            slot: 0,
            generation: 1,
            algorithm: KeyAlgorithm::HmacSha256.to_u8(),
            usage: 1,
            reserved: [0u8; 6],
        };

        // Null output pointers rejected with INVALID_ARG.
        // SAFETY: Testing explicit null-output validation before any dereference.
        unsafe {
            assert_eq!(
                quantaegis_fips_sha256(msg.as_ptr(), msg.len(), ptr::null_mut(), 32),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_sha3_256(msg.as_ptr(), msg.len(), ptr::null_mut(), 32),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_sha3_512(msg.as_ptr(), msg.len(), ptr::null_mut(), 64),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_hmac_sha256_mac(
                    dummy_handle,
                    msg.as_ptr(),
                    msg.len(),
                    ptr::null_mut(),
                    32
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_shake128(msg.as_ptr(), msg.len(), ptr::null_mut(), 1),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_shake256(msg.as_ptr(), msg.len(), ptr::null_mut(), 1),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
        }

        // Fixed-output length mismatches rejected with INVALID_LENGTH.
        // SAFETY: Output buffer is valid and disjoint from `msg`.
        unsafe {
            assert_eq!(
                quantaegis_fips_sha256(msg.as_ptr(), msg.len(), out64.as_mut_ptr(), 31),
                QUANTAEGIS_FIPS_ERR_INVALID_LENGTH
            );
            assert_eq!(
                quantaegis_fips_sha3_256(msg.as_ptr(), msg.len(), out64.as_mut_ptr(), 33),
                QUANTAEGIS_FIPS_ERR_INVALID_LENGTH
            );
            assert_eq!(
                quantaegis_fips_sha3_512(msg.as_ptr(), msg.len(), out64.as_mut_ptr(), 32),
                QUANTAEGIS_FIPS_ERR_INVALID_LENGTH
            );
            assert_eq!(
                quantaegis_fips_hmac_sha256_mac(
                    dummy_handle,
                    msg.as_ptr(),
                    msg.len(),
                    out64.as_mut_ptr(),
                    16
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_LENGTH
            );
        }
        assert_eq!(out64, [0xCCu8; 64]);
    }

    #[test]
    fn c_api_hash_xof_and_hmac_overlap_and_overflow_guards_work() {
        let mut out64 = [0xCCu8; 64];
        let dummy_handle = QuantaegisFipsHandle {
            table_id: 1,
            slot: 0,
            generation: 1,
            algorithm: KeyAlgorithm::HmacSha256.to_u8(),
            usage: 1,
            reserved: [0u8; 6],
        };

        // Overlap detection and `out_len > isize::MAX` rejected with INVALID_ARG.
        // SAFETY: Testing span overlap and length overflow checks before any memory access.
        unsafe {
            assert_eq!(
                quantaegis_fips_sha3_256(out64.as_ptr(), 32, out64.as_mut_ptr().add(16), 32),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_sha3_512(out64.as_ptr(), 16, out64.as_mut_ptr(), 64),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_hmac_sha256_mac(
                    dummy_handle,
                    out64.as_ptr(),
                    32,
                    out64.as_mut_ptr().add(8),
                    32
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_shake128(out64.as_ptr(), 32, out64.as_mut_ptr().add(16), 32),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_shake256(out64.as_ptr(), 32, out64.as_mut_ptr().add(16), 32),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_shake128(
                    ptr::null(),
                    0,
                    out64.as_mut_ptr(),
                    max_slice_len().saturating_add(1)
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_shake256(
                    ptr::null(),
                    0,
                    out64.as_mut_ptr(),
                    max_slice_len().saturating_add(1)
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
        }
        assert_eq!(out64, [0xCCu8; 64]);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn c_api_ml_kem_argument_guards_work_without_mutating_global_state() {
        let mut handle_out = QuantaegisFipsHandle {
            table_id: 0x1111_2222,
            slot: 0x3333_4444,
            generation: 0x5555_6666_7777_8888,
            algorithm: 0,
            usage: 0,
            reserved: [0; 6],
        };
        let handle_sentinel = handle_out;
        let dummy_kem_handle = QuantaegisFipsHandle {
            table_id: 1,
            slot: 0,
            generation: 1,
            algorithm: KeyAlgorithm::MlKem768.to_u8(),
            usage: quantaegis_fips::KeyUsage::MlKemStatic.to_u8(),
            reserved: [0; 6],
        };

        let mut buf = vec![0xAAu8; MlKemParam::MlKem1024.ek_len() + 64];
        let ek_in = vec![0x55u8; MlKemParam::MlKem1024.ek_len()];
        let mut ss_out = [0xBBu8; 64];

        // 1. ml_kem_keygen: invalid param (0, 99), invalid usage (0, 99), NULL outputs,
        //    misaligned handle_out, overlap(ek_out, handle_out), and ek_len == exact ± 1.
        // A byte array can start at any address. Shift only an aligned base.
        let mut raw_h = [0u8; size_of::<QuantaegisFipsHandle>() + 1];
        #[allow(clippy::cast_ptr_alignment)]
        let base = raw_h.as_mut_ptr().cast::<QuantaegisFipsHandle>();
        let misaligned_h = base.wrapping_byte_add(usize::from(base.is_aligned()));
        assert!(!misaligned_h.is_aligned());

        // SAFETY: All calls fail argument validation before accessing or writing memory.
        unsafe {
            for bad_param in [0u32, 99u32] {
                assert_eq!(
                    quantaegis_fips_ml_kem_keygen(
                        bad_param,
                        QUANTAEGIS_FIPS_KEM_USAGE_STATIC,
                        buf.as_mut_ptr(),
                        MlKemParam::MlKem768.ek_len(),
                        &raw mut handle_out,
                    ),
                    QUANTAEGIS_FIPS_ERR_INVALID_ARG
                );
            }
            for bad_usage in [0u32, 99u32] {
                assert_eq!(
                    quantaegis_fips_ml_kem_keygen(
                        QUANTAEGIS_FIPS_ML_KEM_768,
                        bad_usage,
                        buf.as_mut_ptr(),
                        MlKemParam::MlKem768.ek_len(),
                        &raw mut handle_out,
                    ),
                    QUANTAEGIS_FIPS_ERR_INVALID_ARG
                );
            }
            assert_eq!(
                quantaegis_fips_ml_kem_keygen(
                    QUANTAEGIS_FIPS_ML_KEM_768,
                    QUANTAEGIS_FIPS_KEM_USAGE_STATIC,
                    ptr::null_mut(),
                    MlKemParam::MlKem768.ek_len(),
                    &raw mut handle_out,
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_ml_kem_keygen(
                    QUANTAEGIS_FIPS_ML_KEM_768,
                    QUANTAEGIS_FIPS_KEM_USAGE_STATIC,
                    buf.as_mut_ptr(),
                    MlKemParam::MlKem768.ek_len(),
                    ptr::null_mut(),
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_ml_kem_keygen(
                    QUANTAEGIS_FIPS_ML_KEM_768,
                    QUANTAEGIS_FIPS_KEM_USAGE_STATIC,
                    buf.as_mut_ptr(),
                    MlKemParam::MlKem768.ek_len(),
                    misaligned_h,
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            // Overlapping ek_out and handle_out (both inside aligned handle_out storage).
            let h_bytes = (&raw mut handle_out).cast::<u8>();
            assert_eq!(
                quantaegis_fips_ml_kem_keygen(
                    QUANTAEGIS_FIPS_ML_KEM_512,
                    QUANTAEGIS_FIPS_KEM_USAGE_STATIC,
                    h_bytes,
                    size_of::<QuantaegisFipsHandle>(),
                    &raw mut handle_out,
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );

            for (wire, param) in [
                (QUANTAEGIS_FIPS_ML_KEM_512, MlKemParam::MlKem512),
                (QUANTAEGIS_FIPS_ML_KEM_768, MlKemParam::MlKem768),
                (QUANTAEGIS_FIPS_ML_KEM_1024, MlKemParam::MlKem1024),
            ] {
                for bad_len in [param.ek_len() - 1, param.ek_len() + 1] {
                    assert_eq!(
                        quantaegis_fips_ml_kem_keygen(
                            wire,
                            QUANTAEGIS_FIPS_KEM_USAGE_EPHEMERAL,
                            buf.as_mut_ptr(),
                            bad_len,
                            &raw mut handle_out,
                        ),
                        QUANTAEGIS_FIPS_ERR_INVALID_LENGTH
                    );
                }
            }

            // 2. ml_kem_encaps: invalid param (0, 99), NULL pointers, overlaps, ct_len ± 1, ss_len ± 1.
            for bad_param in [0u32, 99u32] {
                assert_eq!(
                    quantaegis_fips_ml_kem_encaps(
                        bad_param,
                        ek_in.as_ptr(),
                        MlKemParam::MlKem768.ek_len(),
                        buf.as_mut_ptr(),
                        MlKemParam::MlKem768.ct_len(),
                        ss_out.as_mut_ptr(),
                        32,
                    ),
                    QUANTAEGIS_FIPS_ERR_INVALID_ARG
                );
            }
            assert_eq!(
                quantaegis_fips_ml_kem_encaps(
                    QUANTAEGIS_FIPS_ML_KEM_768,
                    ptr::null(),
                    MlKemParam::MlKem768.ek_len(),
                    buf.as_mut_ptr(),
                    MlKemParam::MlKem768.ct_len(),
                    ss_out.as_mut_ptr(),
                    32,
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_ml_kem_encaps(
                    QUANTAEGIS_FIPS_ML_KEM_768,
                    ek_in.as_ptr(),
                    MlKemParam::MlKem768.ek_len(),
                    ptr::null_mut(),
                    MlKemParam::MlKem768.ct_len(),
                    ss_out.as_mut_ptr(),
                    32,
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_ml_kem_encaps(
                    QUANTAEGIS_FIPS_ML_KEM_768,
                    ek_in.as_ptr(),
                    MlKemParam::MlKem768.ek_len(),
                    buf.as_mut_ptr(),
                    MlKemParam::MlKem768.ct_len(),
                    ptr::null_mut(),
                    32,
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            // Overlaps: (ek, ct_out), (ek, ss_out), (ct_out, ss_out).
            assert_eq!(
                quantaegis_fips_ml_kem_encaps(
                    QUANTAEGIS_FIPS_ML_KEM_512,
                    buf.as_ptr(),
                    MlKemParam::MlKem512.ek_len(),
                    buf.as_mut_ptr().add(16),
                    MlKemParam::MlKem512.ct_len(),
                    ss_out.as_mut_ptr(),
                    32,
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_ml_kem_encaps(
                    QUANTAEGIS_FIPS_ML_KEM_512,
                    buf.as_ptr(),
                    MlKemParam::MlKem512.ek_len(),
                    buf.as_mut_ptr().add(MlKemParam::MlKem512.ek_len()),
                    MlKemParam::MlKem512.ct_len(),
                    buf.as_mut_ptr().add(8),
                    32,
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_ml_kem_encaps(
                    QUANTAEGIS_FIPS_ML_KEM_512,
                    ek_in.as_ptr(),
                    MlKemParam::MlKem512.ek_len(),
                    buf.as_mut_ptr(),
                    MlKemParam::MlKem512.ct_len(),
                    buf.as_mut_ptr().add(16),
                    32,
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            for bad_ss_len in [31usize, 33usize] {
                assert_eq!(
                    quantaegis_fips_ml_kem_encaps(
                        QUANTAEGIS_FIPS_ML_KEM_768,
                        ek_in.as_ptr(),
                        MlKemParam::MlKem768.ek_len(),
                        buf.as_mut_ptr(),
                        MlKemParam::MlKem768.ct_len(),
                        ss_out.as_mut_ptr(),
                        bad_ss_len,
                    ),
                    QUANTAEGIS_FIPS_ERR_INVALID_LENGTH
                );
            }
            for (wire, param) in [
                (QUANTAEGIS_FIPS_ML_KEM_512, MlKemParam::MlKem512),
                (QUANTAEGIS_FIPS_ML_KEM_768, MlKemParam::MlKem768),
                (QUANTAEGIS_FIPS_ML_KEM_1024, MlKemParam::MlKem1024),
            ] {
                for bad_len in [param.ct_len() - 1, param.ct_len() + 1] {
                    assert_eq!(
                        quantaegis_fips_ml_kem_encaps(
                            wire,
                            ek_in.as_ptr(),
                            param.ek_len(),
                            buf.as_mut_ptr(),
                            bad_len,
                            ss_out.as_mut_ptr(),
                            32,
                        ),
                        QUANTAEGIS_FIPS_ERR_INVALID_LENGTH
                    );
                }
            }

            // 3. ml_kem_decaps: NULL ss_out, NULL ct with len > 0, overlap(ct, ss_out), ss_len ± 1.
            assert_eq!(
                quantaegis_fips_ml_kem_decaps(
                    dummy_kem_handle,
                    ek_in.as_ptr(),
                    MlKemParam::MlKem768.ct_len(),
                    ptr::null_mut(),
                    32,
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_ml_kem_decaps(
                    dummy_kem_handle,
                    ptr::null(),
                    MlKemParam::MlKem768.ct_len(),
                    ss_out.as_mut_ptr(),
                    32,
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_ml_kem_decaps(
                    dummy_kem_handle,
                    buf.as_ptr(),
                    MlKemParam::MlKem768.ct_len(),
                    buf.as_mut_ptr().add(32),
                    32,
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            for bad_ss_len in [31usize, 33usize] {
                assert_eq!(
                    quantaegis_fips_ml_kem_decaps(
                        dummy_kem_handle,
                        ek_in.as_ptr(),
                        MlKemParam::MlKem768.ct_len(),
                        ss_out.as_mut_ptr(),
                        bad_ss_len,
                    ),
                    QUANTAEGIS_FIPS_ERR_INVALID_LENGTH
                );
            }
        }

        assert_eq!(handle_out, handle_sentinel);
        assert!(buf.iter().all(|&b| b == 0xAA));
        assert_eq!(ss_out, [0xBBu8; 64]);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn c_api_ml_dsa_and_slh_dsa_argument_guards_work_without_mutating_global_state() {
        let mut handle_out = QuantaegisFipsHandle {
            table_id: 7,
            slot: 8,
            generation: 9,
            algorithm: 0,
            usage: 0,
            reserved: [0; 6],
        };
        let handle_sentinel = handle_out;
        let mut buf = vec![0xCCu8; SlhDsaParam::Shake256f.sig_len() + 64];
        let msg = b"pqc-c-api-guard-msg";
        let ctx = b"ctx";

        let hmac_handle = QuantaegisFipsHandle {
            table_id: 1,
            slot: 0,
            generation: 1,
            algorithm: KeyAlgorithm::HmacSha256.to_u8(),
            usage: quantaegis_fips::KeyUsage::HmacSha256.to_u8(),
            reserved: [0; 6],
        };

        // SAFETY: All calls fail argument validation before accessing or writing memory.
        unsafe {
            // 1. ml_dsa_keygen: invalid param (0, 99), NULL outputs, overlap, vk_len == exact ± 1.
            for bad_param in [0u32, 99u32] {
                assert_eq!(
                    quantaegis_fips_ml_dsa_keygen(
                        bad_param,
                        buf.as_mut_ptr(),
                        MlDsaParam::MlDsa65.pk_len(),
                        &raw mut handle_out,
                    ),
                    QUANTAEGIS_FIPS_ERR_INVALID_ARG
                );
            }
            assert_eq!(
                quantaegis_fips_ml_dsa_keygen(
                    QUANTAEGIS_FIPS_ML_DSA_65,
                    ptr::null_mut(),
                    MlDsaParam::MlDsa65.pk_len(),
                    &raw mut handle_out,
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_ml_dsa_keygen(
                    QUANTAEGIS_FIPS_ML_DSA_65,
                    buf.as_mut_ptr(),
                    MlDsaParam::MlDsa65.pk_len(),
                    ptr::null_mut(),
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_ml_dsa_keygen(
                    QUANTAEGIS_FIPS_ML_DSA_44,
                    (&raw mut handle_out).cast::<u8>(),
                    size_of::<QuantaegisFipsHandle>(),
                    &raw mut handle_out,
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            for (wire, param) in [
                (QUANTAEGIS_FIPS_ML_DSA_44, MlDsaParam::MlDsa44),
                (QUANTAEGIS_FIPS_ML_DSA_65, MlDsaParam::MlDsa65),
                (QUANTAEGIS_FIPS_ML_DSA_87, MlDsaParam::MlDsa87),
            ] {
                for bad_len in [param.pk_len() - 1, param.pk_len() + 1] {
                    assert_eq!(
                        quantaegis_fips_ml_dsa_keygen(
                            wire,
                            buf.as_mut_ptr(),
                            bad_len,
                            &raw mut handle_out,
                        ),
                        QUANTAEGIS_FIPS_ERR_INVALID_LENGTH
                    );
                }
            }

            // 2. ml_dsa_sign: NULL sig_out, overlap(msg, sig), overlap(ctx, sig), wrong handle
            //    algorithm, and sig_len == exact ± 1 across all 3 parameter sets.
            let dsa65_handle = QuantaegisFipsHandle {
                table_id: 1,
                slot: 0,
                generation: 1,
                algorithm: KeyAlgorithm::MlDsa65.to_u8(),
                usage: quantaegis_fips::KeyUsage::MlDsaSigning.to_u8(),
                reserved: [0; 6],
            };
            assert_eq!(
                quantaegis_fips_ml_dsa_sign(
                    dsa65_handle,
                    msg.as_ptr(),
                    msg.len(),
                    ctx.as_ptr(),
                    ctx.len(),
                    ptr::null_mut(),
                    MlDsaParam::MlDsa65.sig_len(),
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_ml_dsa_sign(
                    dsa65_handle,
                    buf.as_ptr(),
                    16,
                    ctx.as_ptr(),
                    ctx.len(),
                    buf.as_mut_ptr().add(8),
                    MlDsaParam::MlDsa65.sig_len(),
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_ml_dsa_sign(
                    dsa65_handle,
                    msg.as_ptr(),
                    msg.len(),
                    buf.as_ptr(),
                    16,
                    buf.as_mut_ptr().add(8),
                    MlDsaParam::MlDsa65.sig_len(),
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_ml_dsa_sign(
                    hmac_handle,
                    msg.as_ptr(),
                    msg.len(),
                    ctx.as_ptr(),
                    ctx.len(),
                    buf.as_mut_ptr(),
                    MlDsaParam::MlDsa65.sig_len(),
                ),
                QUANTAEGIS_FIPS_ERR_POLICY_VIOLATION
            );
            for param in [
                MlDsaParam::MlDsa44,
                MlDsaParam::MlDsa65,
                MlDsaParam::MlDsa87,
            ] {
                let h = QuantaegisFipsHandle {
                    table_id: 1,
                    slot: 0,
                    generation: 1,
                    algorithm: param.algorithm().to_u8(),
                    usage: quantaegis_fips::KeyUsage::MlDsaSigning.to_u8(),
                    reserved: [0; 6],
                };
                for bad_len in [param.sig_len() - 1, param.sig_len() + 1] {
                    assert_eq!(
                        quantaegis_fips_ml_dsa_sign(
                            h,
                            msg.as_ptr(),
                            msg.len(),
                            ctx.as_ptr(),
                            ctx.len(),
                            buf.as_mut_ptr(),
                            bad_len,
                        ),
                        QUANTAEGIS_FIPS_ERR_INVALID_LENGTH
                    );
                }
            }

            // 3. ml_dsa_verify: invalid param (0, 99), NULL vk/sig, NULL msg/ctx with len > 0.
            for bad_param in [0u32, 99u32] {
                assert_eq!(
                    quantaegis_fips_ml_dsa_verify(
                        bad_param,
                        buf.as_ptr(),
                        MlDsaParam::MlDsa65.pk_len(),
                        msg.as_ptr(),
                        msg.len(),
                        ctx.as_ptr(),
                        ctx.len(),
                        buf.as_ptr(),
                        MlDsaParam::MlDsa65.sig_len(),
                    ),
                    QUANTAEGIS_FIPS_ERR_INVALID_ARG
                );
            }
            assert_eq!(
                quantaegis_fips_ml_dsa_verify(
                    QUANTAEGIS_FIPS_ML_DSA_65,
                    ptr::null(),
                    MlDsaParam::MlDsa65.pk_len(),
                    msg.as_ptr(),
                    msg.len(),
                    ctx.as_ptr(),
                    ctx.len(),
                    buf.as_ptr(),
                    MlDsaParam::MlDsa65.sig_len(),
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_ml_dsa_verify(
                    QUANTAEGIS_FIPS_ML_DSA_65,
                    buf.as_ptr(),
                    MlDsaParam::MlDsa65.pk_len(),
                    msg.as_ptr(),
                    msg.len(),
                    ctx.as_ptr(),
                    ctx.len(),
                    ptr::null(),
                    MlDsaParam::MlDsa65.sig_len(),
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_ml_dsa_verify(
                    QUANTAEGIS_FIPS_ML_DSA_65,
                    buf.as_ptr(),
                    MlDsaParam::MlDsa65.pk_len(),
                    ptr::null(),
                    1,
                    ctx.as_ptr(),
                    ctx.len(),
                    buf.as_ptr(),
                    MlDsaParam::MlDsa65.sig_len(),
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );

            // 4. slh_dsa_keygen: invalid param (0, 99), NULL outputs, overlap, vk_len == exact ± 1.
            for bad_param in [0u32, 99u32] {
                assert_eq!(
                    quantaegis_fips_slh_dsa_keygen(
                        bad_param,
                        buf.as_mut_ptr(),
                        SlhDsaParam::Shake128f.pk_len(),
                        &raw mut handle_out,
                    ),
                    QUANTAEGIS_FIPS_ERR_INVALID_ARG
                );
            }
            assert_eq!(
                quantaegis_fips_slh_dsa_keygen(
                    QUANTAEGIS_FIPS_SLH_DSA_SHAKE_128F,
                    ptr::null_mut(),
                    SlhDsaParam::Shake128f.pk_len(),
                    &raw mut handle_out,
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_slh_dsa_keygen(
                    QUANTAEGIS_FIPS_SLH_DSA_SHAKE_128F,
                    buf.as_mut_ptr(),
                    SlhDsaParam::Shake128f.pk_len(),
                    ptr::null_mut(),
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_slh_dsa_keygen(
                    QUANTAEGIS_FIPS_SLH_DSA_SHAKE_128F,
                    (&raw mut handle_out).cast::<u8>(),
                    size_of::<QuantaegisFipsHandle>(),
                    &raw mut handle_out,
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            for (wire, param) in [
                (QUANTAEGIS_FIPS_SLH_DSA_SHAKE_128S, SlhDsaParam::Shake128s),
                (QUANTAEGIS_FIPS_SLH_DSA_SHAKE_128F, SlhDsaParam::Shake128f),
                (QUANTAEGIS_FIPS_SLH_DSA_SHAKE_192S, SlhDsaParam::Shake192s),
                (QUANTAEGIS_FIPS_SLH_DSA_SHAKE_192F, SlhDsaParam::Shake192f),
                (QUANTAEGIS_FIPS_SLH_DSA_SHAKE_256S, SlhDsaParam::Shake256s),
                (QUANTAEGIS_FIPS_SLH_DSA_SHAKE_256F, SlhDsaParam::Shake256f),
            ] {
                for bad_len in [param.pk_len() - 1, param.pk_len() + 1] {
                    assert_eq!(
                        quantaegis_fips_slh_dsa_keygen(
                            wire,
                            buf.as_mut_ptr(),
                            bad_len,
                            &raw mut handle_out,
                        ),
                        QUANTAEGIS_FIPS_ERR_INVALID_LENGTH
                    );
                }
            }

            // 5. slh_dsa_sign: NULL sig_out, overlaps, wrong handle algorithm, sig_len == exact ± 1.
            let slh128f_handle = QuantaegisFipsHandle {
                table_id: 1,
                slot: 0,
                generation: 1,
                algorithm: KeyAlgorithm::SlhDsaShake128f.to_u8(),
                usage: quantaegis_fips::KeyUsage::SlhDsaSigning.to_u8(),
                reserved: [0; 6],
            };
            assert_eq!(
                quantaegis_fips_slh_dsa_sign(
                    slh128f_handle,
                    msg.as_ptr(),
                    msg.len(),
                    ctx.as_ptr(),
                    ctx.len(),
                    ptr::null_mut(),
                    SlhDsaParam::Shake128f.sig_len(),
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_slh_dsa_sign(
                    slh128f_handle,
                    buf.as_ptr(),
                    16,
                    ctx.as_ptr(),
                    ctx.len(),
                    buf.as_mut_ptr().add(8),
                    SlhDsaParam::Shake128f.sig_len(),
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_slh_dsa_sign(
                    slh128f_handle,
                    msg.as_ptr(),
                    msg.len(),
                    buf.as_ptr(),
                    16,
                    buf.as_mut_ptr().add(8),
                    SlhDsaParam::Shake128f.sig_len(),
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_slh_dsa_sign(
                    hmac_handle,
                    msg.as_ptr(),
                    msg.len(),
                    ctx.as_ptr(),
                    ctx.len(),
                    buf.as_mut_ptr(),
                    SlhDsaParam::Shake128f.sig_len(),
                ),
                QUANTAEGIS_FIPS_ERR_POLICY_VIOLATION
            );
            for param in [
                SlhDsaParam::Shake128s,
                SlhDsaParam::Shake128f,
                SlhDsaParam::Shake192s,
                SlhDsaParam::Shake192f,
                SlhDsaParam::Shake256s,
                SlhDsaParam::Shake256f,
            ] {
                let h = QuantaegisFipsHandle {
                    table_id: 1,
                    slot: 0,
                    generation: 1,
                    algorithm: param.algorithm().to_u8(),
                    usage: quantaegis_fips::KeyUsage::SlhDsaSigning.to_u8(),
                    reserved: [0; 6],
                };
                for bad_len in [param.sig_len() - 1, param.sig_len() + 1] {
                    assert_eq!(
                        quantaegis_fips_slh_dsa_sign(
                            h,
                            msg.as_ptr(),
                            msg.len(),
                            ctx.as_ptr(),
                            ctx.len(),
                            buf.as_mut_ptr(),
                            bad_len,
                        ),
                        QUANTAEGIS_FIPS_ERR_INVALID_LENGTH
                    );
                }
            }

            // 6. slh_dsa_verify: invalid param (0, 99), NULL vk/sig, NULL msg/ctx with len > 0.
            for bad_param in [0u32, 99u32] {
                assert_eq!(
                    quantaegis_fips_slh_dsa_verify(
                        bad_param,
                        buf.as_ptr(),
                        SlhDsaParam::Shake128f.pk_len(),
                        msg.as_ptr(),
                        msg.len(),
                        ctx.as_ptr(),
                        ctx.len(),
                        buf.as_ptr(),
                        SlhDsaParam::Shake128f.sig_len(),
                    ),
                    QUANTAEGIS_FIPS_ERR_INVALID_ARG
                );
            }
            assert_eq!(
                quantaegis_fips_slh_dsa_verify(
                    QUANTAEGIS_FIPS_SLH_DSA_SHAKE_128F,
                    ptr::null(),
                    SlhDsaParam::Shake128f.pk_len(),
                    msg.as_ptr(),
                    msg.len(),
                    ctx.as_ptr(),
                    ctx.len(),
                    buf.as_ptr(),
                    SlhDsaParam::Shake128f.sig_len(),
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_slh_dsa_verify(
                    QUANTAEGIS_FIPS_SLH_DSA_SHAKE_128F,
                    buf.as_ptr(),
                    SlhDsaParam::Shake128f.pk_len(),
                    msg.as_ptr(),
                    msg.len(),
                    ctx.as_ptr(),
                    ctx.len(),
                    ptr::null(),
                    SlhDsaParam::Shake128f.sig_len(),
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
            assert_eq!(
                quantaegis_fips_slh_dsa_verify(
                    QUANTAEGIS_FIPS_SLH_DSA_SHAKE_128F,
                    buf.as_ptr(),
                    SlhDsaParam::Shake128f.pk_len(),
                    msg.as_ptr(),
                    msg.len(),
                    ptr::null(),
                    1,
                    buf.as_ptr(),
                    SlhDsaParam::Shake128f.sig_len(),
                ),
                QUANTAEGIS_FIPS_ERR_INVALID_ARG
            );
        }

        assert_eq!(handle_out, handle_sentinel);
        assert!(buf.iter().all(|&b| b == 0xCC));
    }
}
