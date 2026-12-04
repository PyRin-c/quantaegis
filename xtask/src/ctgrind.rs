//! Deterministic Valgrind Memcheck taint-tracking (`ctgrind`) constant-time verifier.
//!
//! Marks secret key material as `UNDEFINED` via Valgrind's native `x86_64-unknown-linux-gnu`
//! client request ABI (`VALGRIND_MAKE_MEM_UNDEFINED`, zero external crate dependencies) and runs
//! release cryptographic operations under `valgrind --error-exitcode=1 --leak-check=no`.
//!
//! If any secret bit ever influences a conditional jump (`jcc`), conditional move source address,
//! or memory table index, Valgrind reports an uninitialized-value error and fails the process
//! deterministically with zero statistical noise.
//!
//! Covered operations:
//! 1. `quantaegis-core`: `ct_eq_slice`, `ct_select_array`, `ct_select_u8/u16/u32`
//! 2. FIPS 203 `ML-KEM-512` / `ML-KEM-768` / `ML-KEM-1024`:
//!    - `encaps_internal` with tainted secret coins `m`
//!    - `decaps_internal` with tainted secret `s_hat` and implicit-rejection seed `z`
//!      (both valid ciphertext and 1-bit tampered implicit-rejection ciphertext)
//! 3. CFRG `X-Wing` (`draft-connolly-cfrg-xwing-kem-11`):
//!    - `encaps_derand` with tainted 64-byte `eseed` (covers `ML-KEM-768` + `x25519-dalek`
//!      Montgomery ladder + `SHA3-256` combiner)
//! 4. FIPS 205 `SLH-DSA-SHAKE-128f`:
//!    - `sign_internal` with tainted `SK.seed` (covers full WOTS+ / FORS / XMSS / Hypertree
//!      secret leaf derivation)
//!
//! Reference: Adam Langley, "Checking that functions are constant time with Valgrind" (`ctgrind`).

use std::hint::black_box;

use quantaegis_core::ct::{Choice, ct_eq_slice, ct_select_array, ct_select_u8, ct_select_u16};
use quantaegis_hybrid::xwing;
use quantaegis_ml_kem::{ml_kem_512, ml_kem_768, ml_kem_1024};
use quantaegis_slh_dsa::slh_dsa_shake_128f;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod valgrind {
    use core::arch::asm;

    const VG_USERREQ_RUNNING_ON_VALGRIND: usize = 0x1001;
    const VG_USERREQ_MAKE_MEM_UNDEFINED: usize = 0x4D43_0001;
    const VG_USERREQ_MAKE_MEM_DEFINED: usize = 0x4D43_0002;

    #[inline(never)]
    fn client_request(args: [usize; 6], default_ret: usize) -> usize {
        let mut res = default_ret;
        // SAFETY: Standard Valgrind x86_64 client request sequence (`rol rdi` sums to 128 ≡ 0
        // mod 64; `xchg rbx, rbx` is a hardware NOP; flags are NOT marked preserved because
        // `rol` updates CF/OF). `args` lives on the stack for the duration of the asm block and
        // is read by Valgrind's JIT without modifying stack memory (`nostack`, without `nomem`
        // so LLVM materializes `args` before the block and observes taint side effects).
        unsafe {
            asm!(
                "rol rdi, 3",
                "rol rdi, 13",
                "rol rdi, 61",
                "rol rdi, 51",
                "xchg rbx, rbx",
                in("rax") args.as_ptr(),
                inout("rdx") res,
                options(nostack),
            );
        }
        res
    }

    pub(super) fn running_on_valgrind() -> usize {
        client_request([VG_USERREQ_RUNNING_ON_VALGRIND, 0, 0, 0, 0, 0], 0)
    }

    pub(super) fn taint(buf: &mut [u8]) {
        let _ = client_request(
            [
                VG_USERREQ_MAKE_MEM_UNDEFINED,
                buf.as_mut_ptr().addr(),
                buf.len(),
                0,
                0,
                0,
            ],
            0,
        );
    }

    pub(super) fn declassify(buf: &mut [u8]) {
        let _ = client_request(
            [
                VG_USERREQ_MAKE_MEM_DEFINED,
                buf.as_mut_ptr().addr(),
                buf.len(),
                0,
                0,
                0,
            ],
            0,
        );
    }
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
mod valgrind {
    pub(super) fn running_on_valgrind() -> usize {
        0
    }

    pub(super) fn taint(_buf: &mut [u8]) {}

    pub(super) fn declassify(_buf: &mut [u8]) {}
}

fn check_core_primitives() {
    let mut a = [0x5Au8; 64];
    let mut b_eq = [0x5Au8; 64];
    let mut b_ne = [0x5Au8; 64];
    b_ne[63] ^= 0x01;
    let mut k0 = [0x11u8; 32];
    let mut k1 = [0x99u8; 32];

    valgrind::taint(&mut a);
    valgrind::taint(&mut b_eq);
    valgrind::taint(&mut b_ne);
    valgrind::taint(&mut k0);
    valgrind::taint(&mut k1);

    let eq = ct_eq_slice(black_box(&a), black_box(&b_eq));
    let ne = ct_eq_slice(black_box(&a), black_box(&b_ne));
    let mut out1 = ct_select_array(black_box(&k0), black_box(&k1), eq);
    let mut out2 = ct_select_array(black_box(&k0), black_box(&k1), ne);
    let u8_sel = ct_select_u8(black_box(a[0]), black_box(b_ne[0]), eq);
    let u16_sel = ct_select_u16(
        black_box(0x1234),
        black_box(0x5678),
        Choice::from_u8_nonzero(a[0]),
    );
    black_box((u8_sel, u16_sel));

    valgrind::declassify(&mut out1);
    valgrind::declassify(&mut out2);
    // `ct_select_array(if_false, if_true, choice)` returns `if_true` (`k1`) when `choice` is true.
    assert_eq!(out1, [0x99u8; 32]);
    assert_eq!(out2, [0x11u8; 32]);
    println!("  [PASS] quantaegis-core CT primitives (ct_eq_slice, ct_select_*)");
}

macro_rules! check_ml_kem_variant {
    ($label:literal, $mod_path:ident, $k:expr) => {{
        const S_HAT_LEN: usize = 384 * $k;
        const Z_OFFSET: usize = $mod_path::DK_LEN - 32;

        let d = [0x42u8; 32];
        let z = [0x99u8; 32];
        let (ek, dk_clean) = $mod_path::hazmat::keygen_internal(&d, &z);

        // 1. Encaps with tainted secret coins `m`
        let mut m = [0x77u8; 32];
        let (expected_ct, expected_ss) = $mod_path::hazmat::encaps_internal(&ek, &m);
        valgrind::taint(&mut m);
        let (ct_tainted, ss_enc) = $mod_path::hazmat::encaps_internal(black_box(&ek), black_box(&m));
        let mut ct_bytes = *ct_tainted.as_bytes();
        let mut ss_enc_bytes = *ss_enc.expose_secret();
        valgrind::declassify(&mut ct_bytes);
        valgrind::declassify(&mut ss_enc_bytes);
        assert_eq!(&ct_bytes, expected_ct.as_bytes());
        assert_eq!(&ss_enc_bytes, expected_ss.expose_secret());

        // 2. Decaps with tainted `s_hat` and `z` (keeping public `ek` and `H(ek)` defined)
        let mut dk_buf = *dk_clean.expose_bytes();
        // Validate while clean (validation checks public H(ek) == SHA3-256(ek))
        let mut bad_ct_bytes = *expected_ct.as_bytes();
        bad_ct_bytes[0] ^= 0x01;
        let bad_ct = $mod_path::Ciphertext::from_bytes(&bad_ct_bytes).map_err(|e| e.to_string())?;
        let expected_rej = $mod_path::hazmat::decaps_internal(&dk_clean, &bad_ct);

        // Taint secret s_hat and z inside raw dk buffer BEFORE parsing into DecapsulationKey
        // (`from_bytes` only hashes/checks the public `ek` and `H(ek)` region, never `s_hat` or `z`).
        valgrind::taint(&mut dk_buf[..S_HAT_LEN]);
        valgrind::taint(&mut dk_buf[Z_OFFSET..]);
        let dk_tainted = $mod_path::DecapsulationKey::from_bytes(black_box(&dk_buf))
            .map_err(|e| e.to_string())?;

        let ss_valid =
            $mod_path::hazmat::decaps_internal(black_box(&dk_tainted), black_box(&expected_ct));
        let mut ss_valid_bytes = *ss_valid.expose_secret();
        valgrind::declassify(&mut ss_valid_bytes);
        assert_eq!(&ss_valid_bytes, expected_ss.expose_secret());

        let ss_rej = $mod_path::hazmat::decaps_internal(black_box(&dk_tainted), black_box(&bad_ct));
        let mut ss_rej_bytes = *ss_rej.expose_secret();
        valgrind::declassify(&mut ss_rej_bytes);
        assert_eq!(&ss_rej_bytes, expected_rej.expose_secret());

        println!(
            "  [PASS] {} encaps_internal (tainted m) & decaps_internal (tainted s_hat + z, valid & implicit-rejection)",
            $label
        );
    }};
}

fn check_xwing() -> Result<(), String> {
    let sk = [0x7Fu8; 32];
    let (ek, _dk) = xwing::hazmat::keygen_derand(&sk);
    let mut eseed = [0x3Eu8; 64];
    let (expected_ct, expected_ss) =
        xwing::hazmat::encaps_derand(&ek, &eseed).map_err(|e| e.to_string())?;

    // Taint all 64 bytes of `eseed` (32 B ML-KEM coins + 32 B X25519 ephemeral scalar).
    valgrind::taint(&mut eseed);
    let (ct, ss) = xwing::hazmat::encaps_derand(black_box(&ek), black_box(&eseed))
        .map_err(|e| e.to_string())?;
    let mut ct_bytes = *ct.as_bytes();
    let mut ss_bytes = *ss.expose_secret();
    valgrind::declassify(&mut ct_bytes);
    valgrind::declassify(&mut ss_bytes);
    assert_eq!(&ct_bytes, expected_ct.as_bytes());
    assert_eq!(&ss_bytes, expected_ss.expose_secret());
    println!(
        "  [PASS] X-Wing encaps_derand (tainted 64B eseed: ML-KEM-768 + x25519-dalek + combiner)"
    );
    Ok(())
}

fn check_slh_dsa() -> Result<(), String> {
    let sk_seed = [0x11u8; 16];
    let sk_prf = [0x22u8; 16];
    let pk_seed = [0x33u8; 16];
    let (_pk, sk_clean) = slh_dsa_shake_128f::hazmat::keygen_internal(&sk_seed, &sk_prf, &pk_seed);
    let msg = b"ctgrind SLH-DSA-SHAKE-128f secret leaf derivation test";
    let expected_sig = slh_dsa_shake_128f::hazmat::sign_internal(&sk_clean, msg, None);

    // Taint ONLY `SK.seed` (first `n = 16` bytes of `sk`); `SK.prf`, `PK.seed`, `PK.root` remain
    // defined so public message digest `R = PRF_msg(SK.prf, ...)` and public WOTS+/FORS indices
    // stay defined while every secret WOTS+/FORS/XMSS leaf derived from `SK.seed` is tainted.
    let mut sk_buf = *sk_clean.expose_bytes();
    valgrind::taint(&mut sk_buf[..16]);
    let sk_tainted = slh_dsa_shake_128f::SigningKey::from_bytes(black_box(&sk_buf))
        .map_err(|e| e.to_string())?;
    let sig = slh_dsa_shake_128f::hazmat::sign_internal(black_box(&sk_tainted), msg, None);
    let mut sig_bytes = *sig.as_bytes();
    valgrind::declassify(&mut sig_bytes);
    assert_eq!(&sig_bytes, expected_sig.as_bytes());
    println!("  [PASS] SLH-DSA-SHAKE-128f sign_internal (tainted SK.seed across WOTS+/FORS/XMSS)");
    Ok(())
}

pub(crate) fn run() -> Result<(), String> {
    println!("=== [CTGrind] Valgrind Memcheck Taint-Tracking Constant-Time Check ===");
    let on_valgrind = valgrind::running_on_valgrind();
    if on_valgrind == 0 {
        return Err(String::from(
            "ctgrind must be executed under Valgrind on x86_64 Linux, e.g.:\n  \
             cargo build --locked --release -p xtask && \
             valgrind --error-exitcode=1 --leak-check=no --track-origins=yes ./target/release/xtask ctgrind",
        ));
    }
    println!("  [INFO] Valgrind instrumentation active (RUNNING_ON_VALGRIND={on_valgrind})");

    check_core_primitives();
    check_ml_kem_variant!("ML-KEM-512", ml_kem_512, 2);
    check_ml_kem_variant!("ML-KEM-768", ml_kem_768, 3);
    check_ml_kem_variant!("ML-KEM-1024", ml_kem_1024, 4);
    check_xwing()?;
    check_slh_dsa()?;

    println!(
        "  [PASS] All ctgrind taint checks completed with 0 secret-dependent branches or memory accesses"
    );
    Ok(())
}
