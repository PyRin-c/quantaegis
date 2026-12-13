//! Isolated integration test binary for process-wide global-state transitions in
//! `quantaegis-fips-cdylib`.
//!
//! Runs in its own OS process (`harness = false`, so `src/*` `#[cfg(test)]` unit tests are not
//! linked into this binary) so mutating the process-wide `MODULE` / `INIT_PID` / `LOCKED_ERROR`
//! statics (`Uninitialized -> Zeroized -> ErrorState`) cannot race with or pollute the pure
//! unit-test binary (`state::tests::static_version_and_pre_init_status_work_without_locking`).

#![allow(dead_code, missing_docs, unused_imports, clippy::wrong_self_convention)]

#[path = "../src/c_api.rs"]
mod c_api;
#[path = "../src/integrity.rs"]
mod integrity;
#[path = "../src/parent_rbg.rs"]
mod parent_rbg;
#[path = "../src/state.rs"]
mod state;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64"
))]
#[path = "../src/sys_linux.rs"]
mod sys_linux;

use core::ptr;

use c_api::{
    QUANTAEGIS_FIPS_ERR_MODULE_IN_ERROR_STATE, QUANTAEGIS_FIPS_ERR_SELF_TEST_FAILED,
    QUANTAEGIS_FIPS_OK, QUANTAEGIS_FIPS_STATE_ERROR, QUANTAEGIS_FIPS_STATE_UNINITIALIZED,
    QUANTAEGIS_FIPS_STATE_ZEROIZED, QuantaegisFipsStatus, quantaegis_fips_init,
    quantaegis_fips_shake128, quantaegis_fips_shake256, quantaegis_fips_show_status,
    quantaegis_fips_zeroize_all,
};

fn c_api_shake_non_operational_states_reject_huge_out_len_before_alloc() {
    let mut buf = [0xAAu8; 64];
    buf[..3].copy_from_slice(b"abc");
    // SAFETY: `buf` has 64 bytes; offset 32 is strictly past `buf[..3]` so `out_span` cannot
    // overlap `msg_span` even for `isize::MAX`.
    let out_ptr = unsafe { buf.as_mut_ptr().add(32) };
    let max_len = usize::try_from(isize::MAX).unwrap_or(usize::MAX / 2);
    let huge_len = max_len.min(usize::MAX - out_ptr.addr());
    assert!(huge_len >= (1usize << 30));

    // Confirm initial state is Uninitialized with 0 active handles before mutating global state.
    let mut st = QuantaegisFipsStatus {
        state: 99,
        approved_mode: 99,
        reserved: [0; 3],
        active_handles: 99,
    };
    assert_eq!(
        // SAFETY: `st` is a valid aligned stack struct.
        unsafe { quantaegis_fips_show_status(&raw mut st) },
        QUANTAEGIS_FIPS_OK
    );
    assert_eq!(st.state, QUANTAEGIS_FIPS_STATE_UNINITIALIZED);
    assert_eq!(st.approved_mode, 0);
    assert_eq!(st.active_handles, 0);

    // 1. Uninitialized: MUST return SELF_TEST_FAILED (-7), NOT ALLOC_FAILED (-12).
    // SAFETY: Non-operational module fails before touching `out_ptr`.
    unsafe {
        assert_eq!(
            quantaegis_fips_shake128(ptr::null(), 0, out_ptr, huge_len),
            QUANTAEGIS_FIPS_ERR_SELF_TEST_FAILED
        );
        assert_eq!(
            quantaegis_fips_shake256(ptr::null(), 0, out_ptr, huge_len),
            QUANTAEGIS_FIPS_ERR_SELF_TEST_FAILED
        );
        assert_eq!(
            quantaegis_fips_shake128(buf.as_ptr(), 3, out_ptr, huge_len),
            QUANTAEGIS_FIPS_ERR_SELF_TEST_FAILED
        );
        assert_eq!(
            quantaegis_fips_shake256(buf.as_ptr(), 3, out_ptr, huge_len),
            QUANTAEGIS_FIPS_ERR_SELF_TEST_FAILED
        );
    }
    assert_eq!(buf[32], 0xAA);

    // 2. Zeroized: MUST return SELF_TEST_FAILED (-7), NOT ALLOC_FAILED (-12).
    assert_eq!(quantaegis_fips_zeroize_all(), QUANTAEGIS_FIPS_OK);
    assert_eq!(
        // SAFETY: `st` is a valid aligned stack struct.
        unsafe { quantaegis_fips_show_status(&raw mut st) },
        QUANTAEGIS_FIPS_OK
    );
    assert_eq!(st.state, QUANTAEGIS_FIPS_STATE_ZEROIZED);

    // SAFETY: Zeroized module fails before touching `out_ptr`.
    unsafe {
        assert_eq!(
            quantaegis_fips_shake128(ptr::null(), 0, out_ptr, huge_len),
            QUANTAEGIS_FIPS_ERR_SELF_TEST_FAILED
        );
        assert_eq!(
            quantaegis_fips_shake256(ptr::null(), 0, out_ptr, huge_len),
            QUANTAEGIS_FIPS_ERR_SELF_TEST_FAILED
        );
        assert_eq!(
            quantaegis_fips_shake128(buf.as_ptr(), 3, out_ptr, huge_len),
            QUANTAEGIS_FIPS_ERR_SELF_TEST_FAILED
        );
        assert_eq!(
            quantaegis_fips_shake256(buf.as_ptr(), 3, out_ptr, huge_len),
            QUANTAEGIS_FIPS_ERR_SELF_TEST_FAILED
        );
    }
    assert_eq!(buf[32], 0xAA);

    // 3. ErrorState (unsealed test binary or non-Linux stub fails integrity and latches
    //    permanent ErrorState): MUST return MODULE_IN_ERROR_STATE (-8), NOT ALLOC_FAILED (-12).
    assert_eq!(quantaegis_fips_init(), QUANTAEGIS_FIPS_ERR_SELF_TEST_FAILED);
    assert_eq!(
        // SAFETY: `st` is a valid aligned stack struct.
        unsafe { quantaegis_fips_show_status(&raw mut st) },
        QUANTAEGIS_FIPS_OK
    );
    assert_eq!(st.state, QUANTAEGIS_FIPS_STATE_ERROR);
    assert_eq!(st.approved_mode, 0);
    assert_eq!(st.active_handles, 0);

    // SAFETY: ErrorState module fails before touching `out_ptr`.
    unsafe {
        assert_eq!(
            quantaegis_fips_shake128(ptr::null(), 0, out_ptr, huge_len),
            QUANTAEGIS_FIPS_ERR_MODULE_IN_ERROR_STATE
        );
        assert_eq!(
            quantaegis_fips_shake256(ptr::null(), 0, out_ptr, huge_len),
            QUANTAEGIS_FIPS_ERR_MODULE_IN_ERROR_STATE
        );
        assert_eq!(
            quantaegis_fips_shake128(buf.as_ptr(), 3, out_ptr, huge_len),
            QUANTAEGIS_FIPS_ERR_MODULE_IN_ERROR_STATE
        );
        assert_eq!(
            quantaegis_fips_shake256(buf.as_ptr(), 3, out_ptr, huge_len),
            QUANTAEGIS_FIPS_ERR_MODULE_IN_ERROR_STATE
        );
    }
    assert_eq!(buf[32], 0xAA);
}

fn main() {
    c_api_shake_non_operational_states_reject_huge_out_len_before_alloc();
}
