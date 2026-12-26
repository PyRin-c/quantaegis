//! Integration tests and FIPS 203 (Final) Accumulated Test Vectors for
//! ML-KEM-512, ML-KEM-768, and ML-KEM-1024.
//!
//! The accumulated test methodology (originating from C2SP/CCTV and Go's FIPS 140 `crypto/mlkem`)
//! drives `N` consecutive deterministic `KeyGen`, `Encaps`, `Decaps`, and Implicit Rejection cycles from
//! `SHAKE128("")` and hashes `ek || ct || K || K1` into a rolling `SHAKE128` accumulator.
//!
//! Expected 256-bit digests cross-verified against:
//! - **ML-KEM-768** (`n = 100` & `n = 10,000`): Go 1.27.4 stdlib `crypto/mlkem/mlkem_test.go`
//! - **ML-KEM-1024** (`n = 100` & `n = 10,000`): Go 1.27.4 stdlib `crypto/mlkem` + `mlkemtest`
//! - **ML-KEM-512** (`n = 100`): Independent Python FIPS 203 reference using OpenSSL `hashlib`

use quantaegis_core::{CryptoRng, Error, Kem, Result};
use quantaegis_ml_kem::{MlKem512, MlKem768, MlKem1024, ml_kem_512, ml_kem_768, ml_kem_1024};
use quantaegis_sha3::{Shake128, Shake128Reader, Shake256};

/// Deterministic test-only RNG backed by SHAKE128 (never use in production!).
struct TestShakeRng(Shake128Reader);

impl TestShakeRng {
    fn from_seed(seed: &[u8]) -> Self {
        let mut xof = Shake128::new();
        xof.update(seed);
        Self(xof.finalize_xof())
    }
}

impl CryptoRng for TestShakeRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
        self.0.squeeze(dest);
        Ok(())
    }
}

fn hex_to_bytes_32(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64);
    let b = hex.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = match b[2 * i] {
            b'0'..=b'9' => b[2 * i] - b'0',
            b'a'..=b'f' => b[2 * i] - b'a' + 10,
            _ => 0,
        };
        let lo = match b[2 * i + 1] {
            b'0'..=b'9' => b[2 * i + 1] - b'0',
            b'a'..=b'f' => b[2 * i + 1] - b'a' + 10,
            _ => 0,
        };
        out[i] = (hi << 4) | lo;
    }
    out
}

fn run_accumulated_512(iterations: usize) -> [u8; 32] {
    let mut rng = Shake128::new().finalize_xof();
    let mut acc = Shake128::new();

    for _ in 0..iterations {
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        let mut m = [0u8; 32];
        let mut ct1_bytes = [0u8; ml_kem_512::CT_LEN];

        rng.squeeze(&mut d);
        rng.squeeze(&mut z);
        let (ek, dk) = ml_kem_512::hazmat::keygen_internal(&d, &z);
        acc.update(ek.as_bytes());

        rng.squeeze(&mut m);
        let (ct, k) = ml_kem_512::hazmat::encaps_internal(&ek, &m);
        acc.update(ct.as_bytes());
        acc.update(k.expose_secret());

        let k_dec = ml_kem_512::hazmat::decaps_internal(&dk, &ct);
        assert!(k_dec.ct_eq(&k).into_bool());

        rng.squeeze(&mut ct1_bytes);
        let Ok(ct1) = ml_kem_512::Ciphertext::from_bytes(&ct1_bytes) else {
            unreachable!();
        };
        let k1 = ml_kem_512::hazmat::decaps_internal(&dk, &ct1);
        acc.update(k1.expose_secret());
    }

    let mut out = [0u8; 32];
    acc.finalize_xof().squeeze(&mut out);
    out
}

fn run_accumulated_768(iterations: usize) -> [u8; 32] {
    let mut rng = Shake128::new().finalize_xof();
    let mut acc = Shake128::new();

    for _ in 0..iterations {
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        let mut m = [0u8; 32];
        let mut ct1_bytes = [0u8; ml_kem_768::CT_LEN];

        rng.squeeze(&mut d);
        rng.squeeze(&mut z);
        let (ek, dk) = ml_kem_768::hazmat::keygen_internal(&d, &z);
        acc.update(ek.as_bytes());

        rng.squeeze(&mut m);
        let (ct, k) = ml_kem_768::hazmat::encaps_internal(&ek, &m);
        acc.update(ct.as_bytes());
        acc.update(k.expose_secret());

        let k_dec = ml_kem_768::hazmat::decaps_internal(&dk, &ct);
        assert!(k_dec.ct_eq(&k).into_bool());

        rng.squeeze(&mut ct1_bytes);
        let Ok(ct1) = ml_kem_768::Ciphertext::from_bytes(&ct1_bytes) else {
            unreachable!();
        };
        let k1 = ml_kem_768::hazmat::decaps_internal(&dk, &ct1);
        acc.update(k1.expose_secret());
    }

    let mut out = [0u8; 32];
    acc.finalize_xof().squeeze(&mut out);
    out
}

fn run_accumulated_1024(iterations: usize) -> [u8; 32] {
    let mut rng = Shake128::new().finalize_xof();
    let mut acc = Shake128::new();

    for _ in 0..iterations {
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        let mut m = [0u8; 32];
        let mut ct1_bytes = [0u8; ml_kem_1024::CT_LEN];

        rng.squeeze(&mut d);
        rng.squeeze(&mut z);
        let (ek, dk) = ml_kem_1024::hazmat::keygen_internal(&d, &z);
        acc.update(ek.as_bytes());

        rng.squeeze(&mut m);
        let (ct, k) = ml_kem_1024::hazmat::encaps_internal(&ek, &m);
        acc.update(ct.as_bytes());
        acc.update(k.expose_secret());

        let k_dec = ml_kem_1024::hazmat::decaps_internal(&dk, &ct);
        assert!(k_dec.ct_eq(&k).into_bool());

        rng.squeeze(&mut ct1_bytes);
        let Ok(ct1) = ml_kem_1024::Ciphertext::from_bytes(&ct1_bytes) else {
            unreachable!();
        };
        let k1 = ml_kem_1024::hazmat::decaps_internal(&dk, &ct1);
        acc.update(k1.expose_secret());
    }

    let mut out = [0u8; 32];
    acc.finalize_xof().squeeze(&mut out);
    out
}

#[test]
fn kem_trait_roundtrip_all_parameter_sets() {
    let mut rng = TestShakeRng::from_seed(b"quantaegis-ml-kem-roundtrip-test");

    // ML-KEM-512
    let Ok((ek512, dk512)) = MlKem512::keygen(&mut rng) else {
        unreachable!();
    };
    let Ok((ct512, ss_enc_512)) = MlKem512::encaps(&ek512, &mut rng) else {
        unreachable!();
    };
    let Ok(ss_dec_512) = MlKem512::decaps(&dk512, &ct512) else {
        unreachable!();
    };
    assert!(ss_enc_512.ct_eq(&ss_dec_512).into_bool());

    // ML-KEM-768
    let Ok((ek768, dk768)) = MlKem768::keygen(&mut rng) else {
        unreachable!();
    };
    let Ok((ct768, ss_enc_768)) = MlKem768::encaps(&ek768, &mut rng) else {
        unreachable!();
    };
    let Ok(ss_dec_768) = MlKem768::decaps(&dk768, &ct768) else {
        unreachable!();
    };
    assert!(ss_enc_768.ct_eq(&ss_dec_768).into_bool());

    // ML-KEM-1024
    let Ok((ek1024, dk1024)) = MlKem1024::keygen(&mut rng) else {
        unreachable!();
    };
    let Ok((ct1024, ss_enc_1024)) = MlKem1024::encaps(&ek1024, &mut rng) else {
        unreachable!();
    };
    let Ok(ss_dec_1024) = MlKem1024::decaps(&dk1024, &ct1024) else {
        unreachable!();
    };
    assert!(ss_enc_1024.ct_eq(&ss_dec_1024).into_bool());
}

#[test]
fn borrowed_decapsulation_matches_typed_inputs_and_preserves_output_on_error() -> Result<()> {
    use quantaegis_core::SharedSecret;

    macro_rules! check {
        ($kem:ident, $params:ident) => {{
            use $params::{CT_LEN, Ciphertext, DK_LEN, DecapsulationKey, EK_LEN, EncapsulationKey};
            let mut rng = TestShakeRng::from_seed(b"borrowed ML-KEM input");
            let (ek, dk) = $kem::keygen(&mut rng)?;
            let mut encaps_rng = TestShakeRng::from_seed(b"borrowed encapsulation");
            let (ct, ss) = $kem::encaps(&ek, &mut encaps_rng)?;
            EncapsulationKey::validate_bytes(ek.as_bytes())?;
            DecapsulationKey::validate_bytes(dk.expose_bytes())?;
            let mut output = SharedSecret::new([0; 32]);
            let borrowed = $params::EncapsulationKeyRef::from_bytes(ek.as_bytes())?;
            let mut ct_out = Ciphertext::zeroed();
            borrowed.encaps_into(
                &mut TestShakeRng::from_seed(b"borrowed encapsulation"),
                &mut ct_out,
                &mut output,
            )?;
            assert_eq!(ct_out.as_bytes(), ct.as_bytes());
            assert!(output.ct_eq(&ss).into_bool());
            assert!(matches!(
                $params::EncapsulationKeyRef::from_bytes(&[0xff; EK_LEN]),
                Err(Error::InvalidEncapsulationKey)
            ));
            assert!(matches!(
                $params::EncapsulationKeyRef::from_bytes(&[]),
                Err(Error::InvalidLength {
                    expected: EK_LEN,
                    actual: 0
                })
            ));
            output = SharedSecret::new([0; 32]);
            $kem::decaps_bytes_into(dk.expose_bytes(), ct.as_bytes(), &mut output)?;
            assert!(output.ct_eq(&ss).into_bool());

            let mut altered = *ct.as_bytes();
            altered[CT_LEN - 1] ^= 1;
            let typed = $kem::decaps(&dk, &Ciphertext::from_bytes(&altered)?)?;
            $kem::decaps_ciphertext_into(&dk, &altered, &mut output)?;
            assert!(output.ct_eq(&typed).into_bool());
            assert_eq!(
                $kem::decaps_ciphertext_into(&DecapsulationKey::zeroed(), &altered, &mut output),
                Err(Error::InvalidDecapsulationKey)
            );
            assert!(output.ct_eq(&typed).into_bool());
            output = SharedSecret::new([0; 32]);
            $kem::decaps_bytes_into(dk.expose_bytes(), &altered, &mut output)?;
            assert!(output.ct_eq(&typed).into_bool());

            let mut invalid_key = *dk.expose_bytes();
            invalid_key[DK_LEN - 64] ^= 1;
            assert_eq!(
                $kem::decaps_bytes_into(&invalid_key, &[], &mut output),
                Err(Error::InvalidDecapsulationKey)
            );
            assert_eq!(
                $kem::decaps_bytes_into(&[], &[], &mut output),
                Err(Error::InvalidLength {
                    expected: DK_LEN,
                    actual: 0
                })
            );
            for actual in [0, CT_LEN - 1, CT_LEN + 1] {
                let bytes = [0u8; CT_LEN + 1];
                assert_eq!(
                    $kem::decaps_bytes_into(dk.expose_bytes(), &bytes[..actual], &mut output),
                    Err(Error::InvalidLength {
                        expected: CT_LEN,
                        actual
                    })
                );
                assert!(output.ct_eq(&typed).into_bool());
            }
            assert_eq!(
                EncapsulationKey::validate_bytes(&[0xff; EK_LEN]),
                Err(Error::InvalidEncapsulationKey)
            );
            assert_eq!(
                DecapsulationKey::validate_bytes(&invalid_key),
                Err(Error::InvalidDecapsulationKey)
            );
        }};
    }
    check!(MlKem512, ml_kem_512);
    check!(MlKem768, ml_kem_768);
    check!(MlKem1024, ml_kem_1024);
    Ok(())
}

#[test]
fn implicit_rejection_matches_shake256_z_concat_ct() {
    let d = [0x11u8; 32];
    let z = [0x22u8; 32];
    let m = [0x33u8; 32];

    let (ek, dk) = ml_kem_768::hazmat::keygen_internal(&d, &z);
    let (ct, ss_valid) = ml_kem_768::hazmat::encaps_internal(&ek, &m);

    // Flip 1 bit in the ciphertext
    let mut tampered = *ct.as_bytes();
    tampered[0] ^= 0x01;
    let Ok(tampered_ct) = ml_kem_768::Ciphertext::from_bytes(&tampered) else {
        unreachable!();
    };

    let ss_rejected = ml_kem_768::hazmat::decaps_internal(&dk, &tampered_ct);
    assert!(!ss_rejected.ct_eq(&ss_valid).into_bool());

    // Verify exact FIPS 203 Algorithm 18 line 7: K_bar = SHAKE256(z || c, 32)
    let mut j = Shake256::new();
    j.update(&z);
    j.update(&tampered);
    let mut expected_k_bar = [0u8; 32];
    j.finalize_xof().squeeze(&mut expected_k_bar);
    assert_eq!(ss_rejected.expose_secret(), &expected_k_bar);
}

#[test]
fn fips_203_section_7_key_validation_checks() {
    let d = [0xAAu8; 32];
    let z = [0xBBu8; 32];
    let (ek, dk) = ml_kem_768::hazmat::keygen_internal(&d, &z);

    // Valid roundtrip serialization
    assert!(ml_kem_768::EncapsulationKey::from_bytes(ek.as_bytes()).is_ok());
    assert!(ml_kem_768::DecapsulationKey::from_bytes(dk.expose_bytes()).is_ok());

    // Wrong length rejected
    assert_eq!(
        ml_kem_768::EncapsulationKey::from_bytes(&ek.as_bytes()[..100]),
        Err(Error::InvalidLength {
            expected: ml_kem_768::EK_LEN,
            actual: 100
        })
    );
    assert_eq!(
        ml_kem_768::DecapsulationKey::from_bytes(&dk.expose_bytes()[..100]).err(),
        Some(Error::InvalidLength {
            expected: ml_kem_768::DK_LEN,
            actual: 100
        })
    );

    // FIPS 203 Section 7.2 Modulus Check: set first 12-bit coefficient to 3329 (0x0D01)
    let mut bad_ek = *ek.as_bytes();
    bad_ek[0] = 0x01;
    bad_ek[1] = (bad_ek[1] & 0xF0) | 0x0D;
    assert_eq!(
        ml_kem_768::EncapsulationKey::from_bytes(&bad_ek),
        Err(Error::InvalidEncapsulationKey)
    );

    // FIPS 203 Section 7.3 Hash Check: corrupt one byte of stored H(ek) inside dk
    let mut corrupted_dk = *dk.expose_bytes();
    let h_offset = 384 * 3 + ml_kem_768::EK_LEN;
    corrupted_dk[h_offset] ^= 0x80;
    assert_eq!(
        ml_kem_768::DecapsulationKey::from_bytes(&corrupted_dk).err(),
        Some(Error::InvalidDecapsulationKey)
    );

    // Debug output MUST redact private key bytes
    let dbg_str = format!("{dk:?}");
    assert!(dbg_str.contains("REDACTED"));
}

#[test]
fn fips203_accumulated_100_ml_kem_512() {
    assert_eq!(
        run_accumulated_512(100),
        hex_to_bytes_32("86b1b4703b8ffef6f7f3290c6dbce4ad954498a0673ded401a94828e8c519a59")
    );
}

#[test]
fn fips203_accumulated_100_ml_kem_768() {
    // Matches Go 1.27.4 stdlib crypto/mlkem/mlkem_test.go (testing.Short(), n = 100)
    assert_eq!(
        run_accumulated_768(100),
        hex_to_bytes_32("1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415")
    );
}

#[test]
fn fips203_accumulated_100_ml_kem_1024() {
    // Cross-verified against Go 1.27.4 stdlib crypto/mlkem (n = 100)
    assert_eq!(
        run_accumulated_1024(100),
        hex_to_bytes_32("800018fec3e2723f73f1d657fe239b4d5d8782efaade297e8cd448e54cc2ac00")
    );
}

#[test]
#[ignore = "run in release mode: cargo test --release -- --ignored"]
fn fips203_accumulated_10000_ml_kem_512() {
    assert_eq!(
        run_accumulated_512(10_000),
        hex_to_bytes_32("e0112db334d4240ca6feed5b0beab1318925edd4ff7d840c2ebe6d61971fc14c")
    );
}

#[test]
#[ignore = "run in release mode: cargo test --release -- --ignored"]
fn fips203_accumulated_10000_ml_kem_768() {
    // Exact match with Go 1.27.4 stdlib crypto/mlkem/mlkem_test.go (n = 10,000)
    assert_eq!(
        run_accumulated_768(10_000),
        hex_to_bytes_32("8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc")
    );
}

#[test]
#[ignore = "run in release mode: cargo test --release -- --ignored"]
fn fips203_accumulated_10000_ml_kem_1024() {
    // Exact match with Go 1.27.4 stdlib crypto/mlkem (n = 10,000)
    assert_eq!(
        run_accumulated_1024(10_000),
        hex_to_bytes_32("f1a3925c9cf8538bb104c56efb2f5ecb74cc3df25087460b73f6c873e96bcb6a")
    );
}
