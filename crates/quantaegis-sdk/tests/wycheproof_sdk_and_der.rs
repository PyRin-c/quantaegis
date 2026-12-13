//! Official C2SP Wycheproof v1 test vectors for `quantaegis-sdk`:
//! - **RFC 9881 SPKI (`publicKeyDer`) & PKCS#8 (`privateKeyPkcs8`) DER** encodings from Wycheproof
//!   ML-DSA-44 / 65 / 87 suites (133 encodings verified against `rfc9881::decode_spki_der` and
//!   `rfc9881::decode_pkcs8_der` under strict RFC 5958 rules).
//! - **AES-256-GCM (96-bit IV, 128-bit tag)** (66 vectors) and **ChaCha20-Poly1305** (316 vectors)
//!   exercising the exact AEAD crates used by `quantaegis-sdk::envelope`.
//!
//! Provenance: see `tests/vectors/PROVENANCE.md`.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::Path;

use aes_gcm::{
    Aes256Gcm, KeyInit as _,
    aead::{Aead as _, Payload},
};
use chacha20poly1305::ChaCha20Poly1305;
use quantaegis_core::Error;
use quantaegis_sdk::{
    AgileSignature, AgileVerifyingKey, SecurityPolicy, SignatureAlgorithm, SignatureKeyring,
    rfc9881,
};
use quantaegis_sha3::Sha3_256;

fn b64_decode(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    assert_eq!(bytes.len() % 4, 0, "invalid base64 length");
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let val = |c: u8| -> u8 {
        match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("invalid base64 char: {c}"),
        }
    };
    for chunk in bytes.as_chunks::<4>().0 {
        let a = val(chunk[0]);
        let b = val(chunk[1]);
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2]);
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3]);
                out.push((c << 6) | d);
            }
        }
    }
    out
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0x0F)] as char);
    }
    s
}

fn load_blocks(rel_path: &str) -> Vec<BTreeMap<String, String>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel_path);
    let content = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let mut blocks = Vec::new();
    let mut cur = BTreeMap::new();
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() {
            if !cur.is_empty() {
                blocks.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once('=').expect("expected key=value line");
        cur.insert(k.to_owned(), v.to_owned());
    }
    if !cur.is_empty() {
        blocks.push(cur);
    }
    blocks
}

#[test]
fn wycheproof_v1_rfc9881_spki_and_pkcs8_der_interop() {
    let blocks = load_blocks("tests/vectors/wycheproof_mldsa_der.txt");
    assert_eq!(
        blocks.len(),
        133,
        "expected all 133 Wycheproof RFC 9881 DER vectors"
    );

    let mut spki_valid = 0usize;
    let mut spki_invalid = 0usize;
    let mut pkcs8_valid = 0usize;
    let mut pkcs8_invalid = 0usize;
    let policy = SecurityPolicy::Permissive;

    for blk in &blocks {
        let kind = blk["kind"].as_str();
        let expected_valid = blk["valid"] == "1";
        let expected_alg = match blk["param"].as_str() {
            "ML-DSA-44" => SignatureAlgorithm::MlDsa44,
            "ML-DSA-65" => SignatureAlgorithm::MlDsa65,
            "ML-DSA-87" => SignatureAlgorithm::MlDsa87,
            other => panic!("unexpected ML-DSA param: {other}"),
        };
        let der = b64_decode(&blk["der"]);

        match kind {
            "spki" => {
                let res = rfc9881::decode_spki_der(policy, &der);
                if expected_valid {
                    let vk = res.unwrap_or_else(|e| {
                        panic!("WP valid SPKI decode failed for {expected_alg:?}: {e}")
                    });
                    assert_eq!(vk.algorithm(), expected_alg);
                    assert_eq!(to_hex(&Sha3_256::digest(vk.raw_bytes())), blk["raw_sha3"]);
                    assert_eq!(rfc9881::encode_spki_der(&vk).expect("re-encode spki"), der);
                    spki_valid += 1;
                } else {
                    assert!(
                        res.is_err(),
                        "WP invalid SPKI for {expected_alg:?} unexpectedly accepted"
                    );
                    spki_invalid += 1;
                }
            }
            "pkcs8_seed" => {
                let res = rfc9881::decode_pkcs8_der(policy, &der);
                if expected_valid {
                    let seed: [u8; 32] = b64_decode(&blk["seed"]).try_into().expect("seed len");
                    let sk = res.unwrap_or_else(|e| {
                        panic!("WP valid PKCS#8 decode failed for {expected_alg:?}: {e}")
                    });
                    assert_eq!(sk.algorithm(), expected_alg);
                    let our_der =
                        rfc9881::encode_pkcs8_seed_der(expected_alg, &seed).expect("encode seed");
                    let our_sk = rfc9881::decode_pkcs8_der(policy, &our_der).expect("decode seed");
                    assert_eq!(sk.expose_raw_bytes(), our_sk.expose_raw_bytes());
                    pkcs8_valid += 1;
                } else {
                    assert!(
                        res.is_err(),
                        "WP invalid PKCS#8 for {expected_alg:?} unexpectedly accepted"
                    );
                    pkcs8_invalid += 1;
                }
            }
            other => panic!("unexpected DER vector kind: {other}"),
        }
    }

    assert!(spki_valid > 0 && spki_invalid > 0 && pkcs8_valid > 0);
    assert_eq!(
        spki_valid + spki_invalid + pkcs8_valid + pkcs8_invalid,
        blocks.len()
    );
}

#[test]
fn wycheproof_v1_aead_aes256gcm_and_chacha20poly1305() {
    let blocks = load_blocks("tests/vectors/wycheproof_classical.txt");
    let mut aes_count = 0usize;
    let mut chacha_count = 0usize;

    for blk in &blocks {
        let alg = blk["alg"].as_str();
        if alg != "AES-256-GCM" && alg != "ChaCha20-Poly1305" {
            continue;
        }
        let tc = blk["tc"].as_str();
        let result = blk["result"].as_str();
        let key = b64_decode(&blk["key"]);
        let iv = b64_decode(&blk["iv"]);
        let aad = b64_decode(&blk["aad"]);
        let msg = b64_decode(&blk["msg"]);
        let ct = b64_decode(&blk["ct"]);
        let tag = b64_decode(&blk["tag"]);

        let mut ct_with_tag = Vec::with_capacity(ct.len() + tag.len());
        ct_with_tag.extend_from_slice(&ct);
        ct_with_tag.extend_from_slice(&tag);

        let dec_res = match alg {
            "AES-256-GCM" => {
                aes_count += 1;
                let cipher = Aes256Gcm::new_from_slice(&key).expect("aes key");
                let nonce_arr: [u8; 12] = iv.as_slice().try_into().expect("aes 96-bit iv");
                let nonce = aes_gcm::Nonce::from(nonce_arr);
                if result == "valid" {
                    let enc = cipher
                        .encrypt(
                            &nonce,
                            Payload {
                                msg: &msg,
                                aad: &aad,
                            },
                        )
                        .expect("aes encrypt");
                    assert_eq!(enc, ct_with_tag, "WP AES-256-GCM encrypt tc={tc}");
                }
                cipher.decrypt(
                    &nonce,
                    Payload {
                        msg: &ct_with_tag,
                        aad: &aad,
                    },
                )
            }
            "ChaCha20-Poly1305" => {
                chacha_count += 1;
                let cipher = ChaCha20Poly1305::new_from_slice(&key).expect("chacha key");
                let nonce_arr: [u8; 12] = iv.as_slice().try_into().expect("chacha 96-bit iv");
                let nonce = chacha20poly1305::Nonce::from(nonce_arr);
                if result == "valid" {
                    let enc = cipher
                        .encrypt(
                            &nonce,
                            Payload {
                                msg: &msg,
                                aad: &aad,
                            },
                        )
                        .expect("chacha encrypt");
                    assert_eq!(enc, ct_with_tag, "WP ChaCha20-Poly1305 encrypt tc={tc}");
                }
                cipher.decrypt(
                    &nonce,
                    Payload {
                        msg: &ct_with_tag,
                        aad: &aad,
                    },
                )
            }
            _ => unreachable!(),
        };

        if result == "valid" {
            assert_eq!(
                dec_res.expect("valid decrypt"),
                msg,
                "WP {alg} decrypt tc={tc}"
            );
        } else {
            assert!(
                dec_res.is_err(),
                "WP {alg} invalid tc={tc} unexpectedly decrypted"
            );
        }
    }

    assert_eq!(
        aes_count, 66,
        "expected all 66 Wycheproof AES-256-GCM-96 vectors"
    );
    assert_eq!(
        chacha_count, 316,
        "expected all 316 Wycheproof ChaCha20-Poly1305-96 vectors"
    );
}

fn slh_dsa_alg_from_param(param: &str) -> Option<SignatureAlgorithm> {
    match param {
        "SLH-DSA-SHAKE-128s" => Some(SignatureAlgorithm::SlhDsaShake128s),
        "SLH-DSA-SHAKE-128f" => Some(SignatureAlgorithm::SlhDsaShake128f),
        "SLH-DSA-SHAKE-192s" => Some(SignatureAlgorithm::SlhDsaShake192s),
        "SLH-DSA-SHAKE-192f" => Some(SignatureAlgorithm::SlhDsaShake192f),
        "SLH-DSA-SHAKE-256s" => Some(SignatureAlgorithm::SlhDsaShake256s),
        "SLH-DSA-SHAKE-256f" => Some(SignatureAlgorithm::SlhDsaShake256f),
        _ => None,
    }
}

fn verify_acvp_slh_dsa_block(
    policy: SecurityPolicy,
    alg: SignatureAlgorithm,
    blk: &BTreeMap<String, String>,
    passed: bool,
) -> bool {
    let pk_bytes = b64_decode(&blk["pk"]);
    let msg = b64_decode(&blk["msg"]);
    let sig_bytes = b64_decode(&blk["sig"]);
    let ctx = blk.get("ctx").map(|s| b64_decode(s)).unwrap_or_default();

    let sig = match AgileSignature::from_raw(alg, &sig_bytes) {
        Ok(sig) => sig,
        Err(Error::InvalidLength { .. }) if !passed => return false,
        Err(err) => panic!(
            "unexpected AgileSignature::from_raw error for {}: {err:?}",
            alg.name()
        ),
    };

    let vk = AgileVerifyingKey::from_raw(policy, alg, &pk_bytes).expect("slh vk");
    let vk_wire = vk.to_wire_bytes();
    assert_eq!(AgileVerifyingKey::wire_algorithm(&vk_wire), Ok(alg));
    let vk_rt = AgileVerifyingKey::from_wire_bytes(policy, &vk_wire).expect("slh vk wire");
    assert_eq!(vk_rt, vk);

    let sig_wire = sig.to_wire_bytes();
    assert_eq!(AgileSignature::wire_algorithm(&sig_wire), Ok(alg));
    let sig_rt = AgileSignature::from_wire_bytes(&sig_wire).expect("slh sig wire");
    assert_eq!(sig_rt, sig);

    let mut ring = SignatureKeyring::new();
    ring.add_key(vk_rt.clone());

    if passed {
        assert_eq!(
            vk_rt.verify(policy, &msg, &ctx, &sig_rt),
            Ok(()),
            "ACVP passing vector {} tc={} must verify",
            alg.name(),
            blk["tc"]
        );
        assert_eq!(ring.verify(policy, &msg, &ctx, &sig_rt), Ok(alg));

        for pos in [0usize, sig_bytes.len() / 2, sig_bytes.len() - 1] {
            let mut tampered = sig_bytes.clone();
            tampered[pos] ^= 0x01;
            let bad_sig = AgileSignature::from_raw(alg, &tampered).expect("tampered sig");
            assert_eq!(
                vk_rt.verify(policy, &msg, &ctx, &bad_sig),
                Err(Error::InvalidSignature),
                "1-bit tampered {} at byte {pos} must fail",
                alg.name()
            );
        }
    } else {
        assert_eq!(
            vk_rt.verify(policy, &msg, &ctx, &sig_rt),
            Err(Error::InvalidSignature),
            "ACVP failing vector {} tc={} must fail",
            alg.name(),
            blk["tc"]
        );
    }
    true
}

#[test]
fn acvp_fips205_slh_dsa_all_six_variants_agile_verify_and_tamper() {
    let policy = SecurityPolicy::Permissive;
    let files = [
        "tests/vectors/acvp_fips205_slhdsa_sigver_small.txt",
        "tests/vectors/acvp_fips205_slhdsa_sigver_fast.txt",
    ];

    let mut verified_pass = BTreeMap::<&str, usize>::new();
    let mut verified_fail = BTreeMap::<&str, usize>::new();

    for file in files {
        for blk in &load_blocks(file) {
            if blk.get("iface").map(String::as_str) != Some("external") {
                continue;
            }
            let Some(alg) = slh_dsa_alg_from_param(blk["param"].as_str()) else {
                continue;
            };
            let passed = blk["passed"].as_str() == "1";
            let counter = if passed {
                verified_pass.entry(alg.name()).or_insert(0)
            } else {
                verified_fail.entry(alg.name()).or_insert(0)
            };
            if *counter >= 1 {
                continue;
            }
            if verify_acvp_slh_dsa_block(policy, alg, blk, passed) {
                *counter += 1;
            }
        }
    }

    for alg in [
        SignatureAlgorithm::SlhDsaShake128s,
        SignatureAlgorithm::SlhDsaShake128f,
        SignatureAlgorithm::SlhDsaShake192s,
        SignatureAlgorithm::SlhDsaShake192f,
        SignatureAlgorithm::SlhDsaShake256s,
        SignatureAlgorithm::SlhDsaShake256f,
    ] {
        assert_eq!(
            verified_pass.get(alg.name()).copied(),
            Some(1),
            "missing passing ACVP external vector for {}",
            alg.name()
        );
        assert_eq!(
            verified_fail.get(alg.name()).copied(),
            Some(1),
            "missing failing ACVP external vector for {}",
            alg.name()
        );
    }
}
