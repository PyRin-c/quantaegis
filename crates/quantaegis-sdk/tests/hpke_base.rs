//! Integration and cross-implementation interoperability tests for experimental IETF HPKE Base
//! (`RFC 9180` + `draft-ietf-hpke-pq-05` + `draft-connolly-cfrg-xwing-kem-11`).
#![cfg(feature = "hpke")]
#![allow(clippy::expect_used, clippy::similar_names, clippy::too_many_lines)]

use std::collections::BTreeMap;

use quantaegis_core::{CryptoRng, Error, Result};
use quantaegis_ml_kem::ml_kem_768;
use quantaegis_sdk::{
    AgileKeyPair, AgilePublicKey, AgileSecretKey, HpkeBase, HpkeSuite, KemAlgorithm, SecurityPolicy,
};
use quantaegis_sha3::{Shake128, Shake128Reader};

const GO_VECTORS: &str = include_str!("fixtures/hpke_go_vectors.txt");

struct DetRng(Shake128Reader);

impl DetRng {
    fn from_seed(seed: &[u8]) -> Self {
        let mut xof = Shake128::new();
        xof.update(seed);
        Self(xof.finalize_xof())
    }
}

impl CryptoRng for DetRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
        self.0.squeeze(dest);
        Ok(())
    }
}

fn decode_hex(s: &str) -> Vec<u8> {
    let s = s.trim();
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn parse_vectors() -> BTreeMap<&'static str, Vec<u8>> {
    let mut map = BTreeMap::new();
    for line in GO_VECTORS.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim(), decode_hex(v));
        }
    }
    map
}

#[test]
fn go_stdlib_crypto_hpke_vectors_open_for_mlkem768_and_mlkem768_x25519() {
    let vecs = parse_vectors();
    let info = b"quantaegis-hpke-interop-info";
    let aad = b"quantaegis-hpke-interop-aad";
    let expected_pt = b"bidirectional-go-quantaegis-hpke-base-payload";

    // 1. ML-KEM-768 (0x0041 / 0x0001 / 0x0002)
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    for i in 0..32 {
        d[i] = u8::try_from(i + 1).expect("byte");
        z[i] = u8::try_from(i + 33).expect("byte");
    }
    let (ek768, dk768) = ml_kem_768::hazmat::keygen_internal(&d, &z);
    assert_eq!(ek768.as_bytes().as_slice(), vecs["MLKEM768_PK"].as_slice());

    let sk768 = AgileSecretKey::from_raw(
        SecurityPolicy::CryptrecCategory3Plus,
        KemAlgorithm::MlKem768,
        dk768.expose_bytes(),
    )
    .expect("ml-kem-768 sk");

    let pt768 = HpkeBase::open(
        SecurityPolicy::CryptrecCategory3Plus,
        HpkeSuite::ML_KEM_768_HKDF_SHA256_AES_256_GCM,
        &sk768,
        &vecs["MLKEM768_ENC"],
        info,
        aad,
        &vecs["MLKEM768_CT"],
    )
    .expect("open Go ML-KEM-768 HPKE");
    assert_eq!(pt768, expected_pt);

    let mut combined768 = vecs["MLKEM768_ENC"].clone();
    combined768.extend_from_slice(&vecs["MLKEM768_CT"]);
    assert_eq!(
        HpkeBase::open_concat(
            SecurityPolicy::CryptrecCategory3Plus,
            HpkeSuite::ML_KEM_768_HKDF_SHA256_AES_256_GCM,
            &sk768,
            &combined768,
            info,
            aad,
        )
        .as_deref(),
        Ok(&expected_pt[..])
    );

    // 2. MLKEM768-X25519 / X-Wing (0x647A / 0x0001 / 0x0002)
    let mut seed_xw = [0u8; 32];
    for (i, b) in seed_xw.iter_mut().enumerate() {
        *b = u8::try_from(0x80 + i).expect("byte");
    }
    let sk_xw = AgileSecretKey::from_raw(
        SecurityPolicy::HybridRequired,
        KemAlgorithm::XWing,
        &seed_xw,
    )
    .expect("x-wing sk");
    let pk_xw = AgilePublicKey::from_raw(
        SecurityPolicy::HybridRequired,
        KemAlgorithm::XWing,
        &vecs["XWING_PK"],
    )
    .expect("x-wing pk from Go");
    assert_eq!(pk_xw.raw_bytes(), vecs["XWING_PK"].as_slice());

    let pt_xw = HpkeBase::open(
        SecurityPolicy::HybridRequired,
        HpkeSuite::MLKEM768_X25519_HKDF_SHA256_AES_256_GCM,
        &sk_xw,
        &vecs["XWING_ENC"],
        info,
        aad,
        &vecs["XWING_CT"],
    )
    .expect("open Go MLKEM768-X25519 HPKE");
    assert_eq!(pt_xw, expected_pt);

    let mut combined_xw = vecs["XWING_ENC"].clone();
    combined_xw.extend_from_slice(&vecs["XWING_CT"]);
    assert_eq!(
        HpkeBase::open_concat(
            SecurityPolicy::HybridRequired,
            HpkeSuite::MLKEM768_X25519_HKDF_SHA256_AES_256_GCM,
            &sk_xw,
            &combined_xw,
            info,
            aad,
        )
        .as_deref(),
        Ok(&expected_pt[..])
    );
}

#[test]
fn hpke_base_roundtrip_policy_and_error_checks() {
    struct CountingFailRng(usize);
    impl CryptoRng for CountingFailRng {
        fn try_fill_bytes(&mut self, _dest: &mut [u8]) -> Result<()> {
            self.0 += 1;
            Err(Error::RngFailure)
        }
    }

    let mut rng = DetRng::from_seed(b"hpke-base-roundtrip");
    let kp768 = AgileKeyPair::generate_with_rng(
        SecurityPolicy::CryptrecCategory3Plus,
        KemAlgorithm::MlKem768,
        &mut rng,
    )
    .expect("kp768");
    let kpxw = AgileKeyPair::generate_with_rng(
        SecurityPolicy::HybridRequired,
        KemAlgorithm::XWing,
        &mut rng,
    )
    .expect("kpxw");

    // HybridRequired rejects ML-KEM-768 suite BEFORE drawing randomness.
    let mut fail_rng = CountingFailRng(0);
    assert_eq!(
        HpkeBase::seal_with_rng(
            SecurityPolicy::HybridRequired,
            HpkeSuite::ML_KEM_768_HKDF_SHA256_AES_256_GCM,
            &kp768.public,
            b"info",
            b"aad",
            b"msg",
            &mut fail_rng,
        ),
        Err(Error::PolicyViolation)
    );
    assert_eq!(fail_rng.0, 0);

    // Suite / recipient key mismatch fails BEFORE drawing randomness.
    assert_eq!(
        HpkeBase::seal_with_rng(
            SecurityPolicy::CryptrecCategory3Plus,
            HpkeSuite::ML_KEM_768_HKDF_SHA256_AES_256_GCM,
            &kpxw.public,
            b"info",
            b"aad",
            b"msg",
            &mut fail_rng,
        ),
        Err(Error::InvalidEncapsulationKey)
    );
    assert_eq!(fail_rng.0, 0);

    for (suite, policy, kp) in [
        (
            HpkeSuite::ML_KEM_768_HKDF_SHA256_AES_256_GCM,
            SecurityPolicy::CryptrecCategory3Plus,
            &kp768,
        ),
        (
            HpkeSuite::MLKEM768_X25519_HKDF_SHA256_AES_256_GCM,
            SecurityPolicy::HybridRequired,
            &kpxw,
        ),
    ] {
        for (info, aad, pt) in [
            (&b""[..], &b""[..], &b""[..]),
            (&b"app-info"[..], &b"app-aad"[..], &b"hello-hpke-base"[..]),
        ] {
            let (enc, ct_tag) =
                HpkeBase::seal_with_rng(policy, suite, &kp.public, info, aad, pt, &mut rng)
                    .expect("seal");
            assert_eq!(enc.len(), suite.kem().enc_len());
            assert_eq!(ct_tag.len(), pt.len() + 16);

            assert_eq!(
                HpkeBase::open(policy, suite, &kp.secret, &enc, info, aad, &ct_tag).as_deref(),
                Ok(pt)
            );

            // Wrong info / wrong AAD / tampered enc / tampered tag all fail authentication.
            assert_eq!(
                HpkeBase::open(policy, suite, &kp.secret, &enc, b"other-info", aad, &ct_tag),
                Err(Error::AuthenticationFailed)
            );
            assert_eq!(
                HpkeBase::open(policy, suite, &kp.secret, &enc, info, b"other-aad", &ct_tag),
                Err(Error::AuthenticationFailed)
            );
            let mut bad_enc = enc.clone();
            bad_enc[0] ^= 0x01;
            assert_eq!(
                HpkeBase::open(policy, suite, &kp.secret, &bad_enc, info, aad, &ct_tag),
                Err(Error::AuthenticationFailed)
            );
            let mut bad_ct = ct_tag.clone();
            let last = bad_ct.len() - 1;
            bad_ct[last] ^= 0x01;
            assert_eq!(
                HpkeBase::open(policy, suite, &kp.secret, &enc, info, aad, &bad_ct),
                Err(Error::AuthenticationFailed)
            );

            // Concat roundtrip and short-input rejection.
            let combined =
                HpkeBase::seal_concat_with_rng(policy, suite, &kp.public, info, aad, pt, &mut rng)
                    .expect("seal_concat");
            assert_eq!(
                HpkeBase::open_concat(policy, suite, &kp.secret, &combined, info, aad).as_deref(),
                Ok(pt)
            );
            assert_eq!(
                HpkeBase::split_concat(suite, &combined[..suite.kem().enc_len() + 15]),
                Err(Error::InvalidCiphertext)
            );
        }

        // Wrong enc length -> InvalidLength; short ct_tag -> InvalidCiphertext.
        assert_eq!(
            HpkeBase::open(policy, suite, &kp.secret, &[0u8; 16], b"", b"", &[0u8; 16]),
            Err(Error::InvalidLength {
                expected: suite.kem().enc_len(),
                actual: 16,
            })
        );
        let zero_enc = vec![0u8; suite.kem().enc_len()];
        assert_eq!(
            HpkeBase::open(policy, suite, &kp.secret, &zero_enc, b"", b"", &[0u8; 15]),
            Err(Error::InvalidCiphertext)
        );
    }

    // Wrong secret key type for suite -> InvalidDecapsulationKey.
    assert_eq!(
        HpkeBase::open(
            SecurityPolicy::CryptrecCategory3Plus,
            HpkeSuite::ML_KEM_768_HKDF_SHA256_AES_256_GCM,
            &kpxw.secret,
            &[0u8; 1088],
            b"",
            b"",
            &[0u8; 16],
        ),
        Err(Error::InvalidDecapsulationKey)
    );
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use core::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[test]
fn quantaegis_seal_opens_in_go_stdlib_crypto_hpke_when_available() {
    let strict = std::env::var("QUANTAEGIS_HPKE_GO_INTEROP_STRICT")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let go_helper = manifest_dir.join("../../tests/interop/go_hpke_interop.go");
    if !go_helper.exists() {
        assert!(
            !strict,
            "QUANTAEGIS_HPKE_GO_INTEROP_STRICT is set, but {} is missing",
            go_helper.display()
        );
        return;
    }
    let ver = match std::process::Command::new("go").arg("version").output() {
        Ok(out) if out.status.success() => out,
        _ => {
            assert!(
                !strict,
                "QUANTAEGIS_HPKE_GO_INTEROP_STRICT is set, but `go` is unavailable"
            );
            return;
        }
    };
    let ver_str = String::from_utf8_lossy(&ver.stdout);
    // `crypto/hpke` was added in Go 1.26.
    let minor = ver_str
        .split("go1.")
        .nth(1)
        .and_then(|rest| rest.split('.').next())
        .and_then(|n| n.parse::<u32>().ok())
        .unwrap_or(0);
    if minor < 26 {
        assert!(
            !strict,
            "QUANTAEGIS_HPKE_GO_INTEROP_STRICT is set, but Go >= 1.26 is required (got `{}`)",
            ver_str.trim()
        );
        return;
    }

    let info = b"quantaegis-to-go-info";
    let aad = b"quantaegis-to-go-aad";
    let pt = b"quantaegis-sealed-hpke-opened-by-go-stdlib";
    let mut rng = DetRng::from_seed(b"qa-to-go-hpke");

    // 1. ML-KEM-768
    let mut seed768 = [0u8; 64];
    for (i, b) in seed768.iter_mut().enumerate() {
        *b = u8::try_from(0x20 + i).expect("byte");
    }
    let d: [u8; 32] = seed768[..32].try_into().expect("d");
    let z: [u8; 32] = seed768[32..].try_into().expect("z");
    let (ek768, _) = ml_kem_768::hazmat::keygen_internal(&d, &z);
    let pk768 = AgilePublicKey::from_raw(
        SecurityPolicy::CryptrecCategory3Plus,
        KemAlgorithm::MlKem768,
        ek768.as_bytes(),
    )
    .expect("pk768");
    let (enc768, ct768) = HpkeBase::seal_with_rng(
        SecurityPolicy::CryptrecCategory3Plus,
        HpkeSuite::ML_KEM_768_HKDF_SHA256_AES_256_GCM,
        &pk768,
        info,
        aad,
        pt,
        &mut rng,
    )
    .expect("seal 768");

    // 2. MLKEM768-X25519 (X-Wing)
    let mut seed_xw = [0u8; 32];
    for (i, b) in seed_xw.iter_mut().enumerate() {
        *b = u8::try_from(0x90 + i).expect("byte");
    }
    let sk_xw = quantaegis_hybrid::xwing::DecapsulationKey::from_bytes(&seed_xw).expect("xw sk");
    let pk_xw = AgilePublicKey::from_raw(
        SecurityPolicy::HybridRequired,
        KemAlgorithm::XWing,
        sk_xw.encapsulation_key().as_bytes(),
    )
    .expect("pk_xw");
    let (enc_xw, ct_xw) = HpkeBase::seal_with_rng(
        SecurityPolicy::HybridRequired,
        HpkeSuite::MLKEM768_X25519_HKDF_SHA256_AES_256_GCM,
        &pk_xw,
        info,
        aad,
        pt,
        &mut rng,
    )
    .expect("seal xwing");

    for (suite_name, seed, enc, ct) in [
        ("mlkem768", &seed768[..], &enc768[..], &ct768[..]),
        ("xwing", &seed_xw[..], &enc_xw[..], &ct_xw[..]),
    ] {
        let out = std::process::Command::new("go")
            .arg("run")
            .arg(&go_helper)
            .arg("open")
            .arg(suite_name)
            .arg(encode_hex(seed))
            .arg(encode_hex(info))
            .arg(encode_hex(aad))
            .arg(encode_hex(enc))
            .arg(encode_hex(ct))
            .output()
            .expect("invoke go");
        assert!(
            out.status.success(),
            "Go crypto/hpke failed for {suite_name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let decoded = decode_hex(&String::from_utf8_lossy(&out.stdout));
        assert_eq!(decoded, pt, "plaintext mismatch for {suite_name}");
    }
}
