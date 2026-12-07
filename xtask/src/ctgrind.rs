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
//!    - `encaps_derand` with tainted 64-byte `eseed` against both a valid peer key and an
//!      all-zero X25519 peer point (covers `ML-KEM-768` + `x25519-dalek` Montgomery ladder
//!      including the low-order zero-point path + `SHA3-256` combiner)
//! 4. FIPS 205 `SLH-DSA-SHAKE-128f`:
//!    - `keygen_internal` with tainted `SK.seed` and `SK.prf` (covers full WOTS+ secret leaf
//!      generation, `PRF`, `F`, `H`, `T_l`, and XMSS Merkle treehash without public
//!      signature-reconstructed `R` / `pk_fors` / XMSS root digest confounders; `sign_internal`
//!      is additionally timed end-to-end by `xtask ct-check` / `dudect`)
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

    pub(super) fn taint(buf: &[u8]) {
        let _ = client_request(
            [
                VG_USERREQ_MAKE_MEM_UNDEFINED,
                buf.as_ptr().addr(),
                buf.len(),
                0,
                0,
                0,
            ],
            0,
        );
    }

    pub(super) fn declassify(buf: &[u8]) {
        let _ = client_request(
            [
                VG_USERREQ_MAKE_MEM_DEFINED,
                buf.as_ptr().addr(),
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

    pub(super) fn taint(_buf: &[u8]) {}

    pub(super) fn declassify(_buf: &[u8]) {}
}

fn check_core_primitives() {
    let a = [0x5Au8; 64];
    let b_eq = [0x5Au8; 64];
    let mut b_ne = [0x5Au8; 64];
    b_ne[63] ^= 0x01;
    let k0 = [0x11u8; 32];
    let k1 = [0x99u8; 32];

    let a_ref = black_box(&a);
    let b_eq_ref = black_box(&b_eq);
    let b_ne_ref = black_box(&b_ne);
    let k0_ref = black_box(&k0);
    let k1_ref = black_box(&k1);

    valgrind::taint(a_ref);
    valgrind::taint(b_eq_ref);
    valgrind::taint(b_ne_ref);
    valgrind::taint(k0_ref);
    valgrind::taint(k1_ref);

    let eq = ct_eq_slice(black_box(a_ref), black_box(b_eq_ref));
    let ne = ct_eq_slice(black_box(a_ref), black_box(b_ne_ref));
    let out1 = ct_select_array(black_box(k0_ref), black_box(k1_ref), eq);
    let out2 = ct_select_array(black_box(k0_ref), black_box(k1_ref), ne);
    let u8_sel = ct_select_u8(black_box(a_ref[0]), black_box(b_ne_ref[0]), eq);
    let u16_sel = ct_select_u16(
        black_box(0x1234),
        black_box(0x5678),
        Choice::from_u8_nonzero(a_ref[0]),
    );
    black_box((u8_sel, u16_sel));

    valgrind::declassify(&out1);
    valgrind::declassify(&out2);
    valgrind::declassify(a_ref);
    valgrind::declassify(b_eq_ref);
    valgrind::declassify(b_ne_ref);
    valgrind::declassify(k0_ref);
    valgrind::declassify(k1_ref);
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
        let m = [0x77u8; 32];
        let (expected_ct, expected_ss) = $mod_path::hazmat::encaps_internal(&ek, &m);
        let m_ref = black_box(&m);
        valgrind::taint(m_ref);
        let (ct_tainted, ss_enc) =
            $mod_path::hazmat::encaps_internal(black_box(&ek), black_box(m_ref));
        let ct_bytes = *ct_tainted.as_bytes();
        let ss_enc_bytes = *ss_enc.expose_secret();
        valgrind::declassify(&ct_bytes);
        valgrind::declassify(&ss_enc_bytes);
        valgrind::declassify(m_ref);
        assert_eq!(&ct_bytes, expected_ct.as_bytes());
        assert_eq!(&ss_enc_bytes, expected_ss.expose_secret());

        // 2. Decaps with tainted `s_hat` and `z` (keeping public `ek` and `H(ek)` defined).
        // Construct & validate `DecapsulationKey` while clean (its `Result::Ok/Err` validity
        // check is a public key-loading boundary), then mark only the secret `s_hat` and `z`
        // regions inside the pinned key memory as UNDEFINED before running `decaps_internal`.
        let dk_buf = *dk_clean.expose_bytes();
        let mut bad_ct_bytes = *expected_ct.as_bytes();
        bad_ct_bytes[0] ^= 0x01;
        let bad_ct = $mod_path::Ciphertext::from_bytes(&bad_ct_bytes).map_err(|e| e.to_string())?;
        let expected_rej = $mod_path::hazmat::decaps_internal(&dk_clean, &bad_ct);

        let dk_tainted =
            $mod_path::DecapsulationKey::from_bytes(&dk_buf).map_err(|e| e.to_string())?;
        let dk_ref = black_box(&dk_tainted);
        valgrind::taint(&dk_ref.expose_bytes()[..S_HAT_LEN]);
        valgrind::taint(&dk_ref.expose_bytes()[Z_OFFSET..]);

        let ss_valid =
            $mod_path::hazmat::decaps_internal(black_box(dk_ref), black_box(&expected_ct));
        let ss_valid_bytes = *ss_valid.expose_secret();
        valgrind::declassify(&ss_valid_bytes);
        assert_eq!(&ss_valid_bytes, expected_ss.expose_secret());

        let ss_rej = $mod_path::hazmat::decaps_internal(black_box(dk_ref), black_box(&bad_ct));
        let ss_rej_bytes = *ss_rej.expose_secret();
        valgrind::declassify(&ss_rej_bytes);
        assert_eq!(&ss_rej_bytes, expected_rej.expose_secret());

        valgrind::declassify(&dk_ref.expose_bytes()[..S_HAT_LEN]);
        valgrind::declassify(&dk_ref.expose_bytes()[Z_OFFSET..]);

        println!(
            "  [PASS] {} encaps_internal (tainted m) & decaps_internal (tainted s_hat + z, valid & implicit-rejection)",
            $label
        );
    }};
}

fn check_xwing() -> Result<(), String> {
    let sk = [0x7Fu8; 32];
    let (ek, _dk) = xwing::hazmat::keygen_derand(&sk);
    let eseed = [0x3Eu8; 64];
    let (expected_ct, expected_ss) =
        xwing::hazmat::encaps_derand(&ek, &eseed).map_err(|e| e.to_string())?;

    // Construct a second public key with an all-zero X25519 peer point to exercise the exact
    // `x25519-dalek` Montgomery ladder + X-Wing combiner zero-point path under Valgrind taint.
    let mut ek_zero_x_bytes = *ek.as_bytes();
    ek_zero_x_bytes[ml_kem_768::EK_LEN..].fill(0);
    let ek_zero_x =
        xwing::EncapsulationKey::from_bytes(&ek_zero_x_bytes).map_err(|e| e.to_string())?;
    let (expected_zero_ct, expected_zero_ss) =
        xwing::hazmat::encaps_derand(&ek_zero_x, &eseed).map_err(|e| e.to_string())?;

    // Taint all 64 bytes of `eseed` (32 B ML-KEM coins + 32 B X25519 ephemeral scalar).
    let eseed_ref = black_box(&eseed);
    valgrind::taint(eseed_ref);

    let (ct, ss) = xwing::hazmat::encaps_derand(black_box(&ek), black_box(eseed_ref))
        .map_err(|e| e.to_string())?;
    let ct_bytes = *ct.as_bytes();
    let ss_bytes = *ss.expose_secret();
    valgrind::declassify(&ct_bytes);
    valgrind::declassify(&ss_bytes);
    assert_eq!(&ct_bytes, expected_ct.as_bytes());
    assert_eq!(&ss_bytes, expected_ss.expose_secret());

    let (zero_ct, zero_ss) =
        xwing::hazmat::encaps_derand(black_box(&ek_zero_x), black_box(eseed_ref))
            .map_err(|e| e.to_string())?;
    let zero_ct_bytes = *zero_ct.as_bytes();
    let zero_ss_bytes = *zero_ss.expose_secret();
    valgrind::declassify(&zero_ct_bytes);
    valgrind::declassify(&zero_ss_bytes);
    valgrind::declassify(eseed_ref);
    assert_eq!(&zero_ct_bytes, expected_zero_ct.as_bytes());
    assert_eq!(&zero_ss_bytes, expected_zero_ss.expose_secret());
    println!(
        "  [PASS] X-Wing encaps_derand (tainted 64B eseed: valid & all-zero X25519 peer point + ML-KEM-768 + combiner)"
    );
    Ok(())
}

fn check_slh_dsa() {
    let sk_seed = [0x11u8; 16];
    let sk_prf = [0x22u8; 16];
    let pk_seed = [0x33u8; 16];
    let (expected_pub, expected_sec) =
        slh_dsa_shake_128f::hazmat::keygen_internal(&sk_seed, &sk_prf, &pk_seed);

    // Taint both `SK.seed` and `SK.prf` while keeping public `PK.seed` defined.
    // `keygen_internal` exercises full WOTS+ secret leaf generation (`PRF`, `hash_f`, `T_l`) and
    // XMSS Merkle treehash (`hash_h`) with zero public-digest declassification boundaries.
    // (In `sign_internal`, `R`, `pk_fors`, and intermediate XMSS roots are publicly reconstructed
    // by every verifier from the signature itself, so Valgrind conservatively propagates `SK.seed`
    // taint into public base-16 WOTS+ chain lengths; `sign_internal` is covered end-to-end by
    // `dudect` in `xtask ct-check`.)
    let sk_seed_ref = black_box(&sk_seed);
    let sk_prf_ref = black_box(&sk_prf);
    valgrind::taint(sk_seed_ref);
    valgrind::taint(sk_prf_ref);

    let (pub_key, sec_key) = slh_dsa_shake_128f::hazmat::keygen_internal(
        black_box(sk_seed_ref),
        black_box(sk_prf_ref),
        black_box(&pk_seed),
    );
    let pub_bytes = *pub_key.as_bytes();
    let sec_bytes = *sec_key.expose_bytes();
    valgrind::declassify(&pub_bytes);
    valgrind::declassify(&sec_bytes);
    valgrind::declassify(sk_seed_ref);
    valgrind::declassify(sk_prf_ref);

    assert_eq!(&pub_bytes, expected_pub.as_bytes());
    assert_eq!(&sec_bytes, expected_sec.expose_bytes());
    println!(
        "  [PASS] SLH-DSA-SHAKE-128f keygen_internal (tainted SK.seed + SK.prf across WOTS+/XMSS)"
    );
}

fn run_all_checks() -> Result<(), String> {
    check_core_primitives();
    check_ml_kem_variant!("ML-KEM-512", ml_kem_512, 2);
    check_ml_kem_variant!("ML-KEM-768", ml_kem_768, 3);
    check_ml_kem_variant!("ML-KEM-1024", ml_kem_1024, 4);
    check_xwing()?;
    check_slh_dsa();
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

    run_all_checks()?;

    println!(
        "  [PASS] All ctgrind taint checks completed with 0 secret-dependent branches or memory accesses"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctgrind_check_routines_pass_functional_assertions() {
        assert!(run_all_checks().is_ok());
    }
}
