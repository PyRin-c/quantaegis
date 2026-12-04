//! Official NIST ACVP FIPS 203 (240 vectors) and C2SP Wycheproof v1 ML-KEM (1,725 vectors)
//! compliance test suite covering ML-KEM-512, ML-KEM-768, and ML-KEM-1024.
//!
//! The Python binding exercises the 60 malformed seed lengths that the fixed-size Rust API excludes.
//! Provenance: see `tests/vectors/PROVENANCE.md`.

#![allow(clippy::expect_used, clippy::panic, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::path::Path;

use quantaegis_ml_kem::{ml_kem_512, ml_kem_768, ml_kem_1024};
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

fn sha3_hex(bytes: &[u8]) -> String {
    to_hex(&Sha3_256::digest(bytes))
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

macro_rules! dispatch_mlkem {
    ($param:expr, $mod_ident:ident => $body:block) => {
        match $param {
            "ML-KEM-512" => {
                use ml_kem_512 as $mod_ident;
                $body
            }
            "ML-KEM-768" => {
                use ml_kem_768 as $mod_ident;
                $body
            }
            "ML-KEM-1024" => {
                use ml_kem_1024 as $mod_ident;
                $body
            }
            other => panic!("unexpected ML-KEM parameter set: {other}"),
        }
    };
}

#[test]
fn nist_acvp_fips203_all_240_vectors() {
    let blocks = load_blocks("tests/vectors/acvp_fips203_mlkem.txt");
    assert_eq!(blocks.len(), 240);

    for blk in &blocks {
        let func = blk["fn"].as_str();
        let param = blk["param"].as_str();
        let tc = blk["tc"].as_str();

        dispatch_mlkem!(param, kem => {
            match func {
                "keyGen" => {
                    let d: [u8; 32] = b64_decode(&blk["d"]).try_into().expect("d len");
                    let z: [u8; 32] = b64_decode(&blk["z"]).try_into().expect("z len");
                    let (ek, dk) = kem::hazmat::keygen_internal(&d, &z);
                    assert_eq!(sha3_hex(ek.as_bytes()), blk["ek_sha3"], "ACVP {param} keyGen ek tc={tc}");
                    assert_eq!(sha3_hex(dk.expose_bytes()), blk["dk_sha3"], "ACVP {param} keyGen dk tc={tc}");
                }
                "encapsulation" => {
                    let ek_bytes = b64_decode(&blk["ek"]);
                    let m: [u8; 32] = b64_decode(&blk["m"]).try_into().expect("m len");
                    let ek = kem::EncapsulationKey::from_bytes(&ek_bytes)
                        .unwrap_or_else(|e| panic!("ACVP {param} encaps valid ek failed tc={tc}: {e}"));
                    let (ct, k) = kem::hazmat::encaps_internal(&ek, &m);
                    assert_eq!(sha3_hex(ct.as_bytes()), blk["c_sha3"], "ACVP {param} encaps ct tc={tc}");
                    assert_eq!(to_hex(k.expose_secret()), blk["k"], "ACVP {param} encaps k tc={tc}");
                }
                "decapsulation" => {
                    let dk_bytes = b64_decode(&blk["dk"]);
                    let ct_bytes = b64_decode(&blk["c"]);
                    let dk = kem::DecapsulationKey::from_bytes(&dk_bytes)
                        .unwrap_or_else(|e| panic!("ACVP {param} decaps valid dk failed tc={tc}: {e}"));
                    let ct = kem::Ciphertext::from_bytes(&ct_bytes)
                        .unwrap_or_else(|e| panic!("ACVP {param} decaps valid ct failed tc={tc}: {e}"));
                    let k = kem::hazmat::decaps_internal(&dk, &ct);
                    assert_eq!(to_hex(k.expose_secret()), blk["k"], "ACVP {param} decaps k tc={tc}");
                }
                "encapsulationKeyCheck" => {
                    let ek_bytes = b64_decode(&blk["ek"]);
                    let expected_ok = blk["passed"] == "1";
                    let res = kem::EncapsulationKey::from_bytes(&ek_bytes);
                    assert_eq!(
                        res.is_ok(),
                        expected_ok,
                        "ACVP {param} encapsulationKeyCheck tc={tc} expected={expected_ok}"
                    );
                }
                "decapsulationKeyCheck" => {
                    let dk_bytes = b64_decode(&blk["dk"]);
                    let expected_ok = blk["passed"] == "1";
                    let res = kem::DecapsulationKey::from_bytes(&dk_bytes);
                    assert_eq!(
                        res.is_ok(),
                        expected_ok,
                        "ACVP {param} decapsulationKeyCheck tc={tc} expected={expected_ok}"
                    );
                }
                other => panic!("unexpected ACVP ML-KEM fn: {other}"),
            }
        });
    }
}

#[test]
fn wycheproof_v1_mlkem_fixed_size_seed_api() {
    let blocks = load_blocks("tests/vectors/wycheproof_mlkem.txt");
    assert_eq!(blocks.len(), 1725);
    let mut binding_cases = 0;

    for blk in &blocks {
        let suite = blk["suite"].as_str();
        let param = blk["param"].as_str();
        let tc = blk["tc"].as_str();
        let result = blk["result"].as_str();

        dispatch_mlkem!(param, kem => {
            match suite {
                "keygen_seed" => {
                    let seed = b64_decode(&blk["seed"]);
                    assert_eq!(result, "valid");
                    assert_eq!(seed.len(), 64);
                    let d: [u8; 32] = seed[..32].try_into().expect("d");
                    let z: [u8; 32] = seed[32..64].try_into().expect("z");
                    let (ek, dk) = kem::hazmat::keygen_internal(&d, &z);
                    assert_eq!(sha3_hex(ek.as_bytes()), blk["ek_sha3"], "WP {param} keygen_seed ek tc={tc}");
                    assert_eq!(sha3_hex(dk.expose_bytes()), blk["dk_sha3"], "WP {param} keygen_seed dk tc={tc}");
                }
                "encaps" => {
                    let ek_bytes = b64_decode(&blk["ek"]);
                    let m_bytes = b64_decode(&blk["m"]);
                    let ek_res = kem::EncapsulationKey::from_bytes(&ek_bytes);
                    if result == "valid" {
                        let ek = ek_res.unwrap_or_else(|e| panic!("WP {param} encaps valid ek failed tc={tc}: {e}"));
                        let m: [u8; 32] = m_bytes.try_into().expect("m len");
                        let (ct, k) = kem::hazmat::encaps_internal(&ek, &m);
                        assert_eq!(sha3_hex(ct.as_bytes()), blk["c_sha3"], "WP {param} encaps ct tc={tc}");
                        assert_eq!(to_hex(k.expose_secret()), blk["k"], "WP {param} encaps k tc={tc}");
                    } else {
                        assert!(
                            ek_res.is_err() || m_bytes.len() != 32,
                            "WP {param} encaps invalid tc={tc} (flags={}) unexpectedly accepted",
                            blk["flags"]
                        );
                    }
                }
                "semi_decaps" => {
                    let dk_bytes = b64_decode(&blk["dk"]);
                    let ct_bytes = b64_decode(&blk["c"]);
                    let parsed = kem::DecapsulationKey::from_bytes(&dk_bytes)
                        .and_then(|dk| kem::Ciphertext::from_bytes(&ct_bytes).map(|ct| (dk, ct)));
                    if result == "valid" {
                        let (dk, ct) = parsed
                            .unwrap_or_else(|e| panic!("WP {param} semi_decaps valid failed tc={tc}: {e}"));
                        let k = kem::hazmat::decaps_internal(&dk, &ct);
                        assert_eq!(to_hex(k.expose_secret()), blk["k"], "WP {param} semi_decaps k tc={tc}");
                    } else {
                        assert!(
                            parsed.is_err(),
                            "WP {param} semi_decaps invalid tc={tc} (flags={}) unexpectedly accepted",
                            blk["flags"]
                        );
                    }
                }
                "seed_decaps" => {
                    let seed = b64_decode(&blk["seed"]);
                    if seed.len() != 64 {
                        assert_eq!(result, "invalid");
                        binding_cases += 1;
                        continue; // Exercised in python/tests/test_wycheproof_seeds.py.
                    }
                    let ct_bytes = b64_decode(&blk["c"]);
                    if result == "valid" {
                        assert_eq!(seed.len(), 64, "WP {param} seed_decaps tc={tc}");
                        let d: [u8; 32] = seed[..32].try_into().expect("d");
                        let z: [u8; 32] = seed[32..64].try_into().expect("z");
                        let (ek, dk) = kem::hazmat::keygen_internal(&d, &z);
                        if let Some(exp_ek) = blk.get("ek_sha3") {
                            assert_eq!(sha3_hex(ek.as_bytes()), *exp_ek, "WP {param} seed_decaps ek tc={tc}");
                        }
                        let ct = kem::Ciphertext::from_bytes(&ct_bytes)
                            .unwrap_or_else(|e| panic!("WP {param} seed_decaps valid ct failed tc={tc}: {e}"));
                        let k = kem::hazmat::decaps_internal(&dk, &ct);
                        assert_eq!(to_hex(k.expose_secret()), blk["k"], "WP {param} seed_decaps k tc={tc}");
                    } else {
                        assert!(
                            kem::Ciphertext::from_bytes(&ct_bytes).is_err(),
                            "WP {param} seed_decaps invalid tc={tc} (flags={}) unexpectedly accepted",
                            blk["flags"]
                        );
                    }
                }
                other => panic!("unexpected Wycheproof ML-KEM suite: {other}"),
            }
        });
    }
    assert_eq!(binding_cases, 60);
}
