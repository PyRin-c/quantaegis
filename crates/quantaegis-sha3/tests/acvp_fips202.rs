//! Official NIST ACVP FIPS 202 (SHA3-256, SHA3-512, SHAKE-128, SHAKE-256) test suite.
//!
//! Runs 100% of byte-aligned AFT vectors plus 100x1000-round Monte Carlo Tests (MCT)
//! verbatim from `tests/vectors/acvp_fips202_sha3_shake.txt`.

#![allow(clippy::expect_used, clippy::panic, clippy::cast_possible_truncation)]

use std::collections::BTreeMap;
use std::path::Path;

use quantaegis_sha3::{Sha3_256, Sha3_512, Shake128, Shake256};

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
fn nist_acvp_fips202_sha3_and_shake_aft_vectors() {
    let blocks = load_blocks("tests/vectors/acvp_fips202_sha3_shake.txt");
    let mut aft_count = 0usize;

    for blk in &blocks {
        if blk["type"] != "AFT" {
            continue;
        }
        let alg = blk["alg"].as_str();
        let tc = blk["tc"].as_str();
        let msg = b64_decode(&blk["msg"]);
        let out_len: usize = blk["out_len"].parse().expect("out_len");
        let expected = blk["md"].as_str();

        let got = match alg {
            "SHA3-256" => {
                assert_eq!(out_len, 32);
                let oneshot = Sha3_256::digest(&msg);
                // Also cross-check chunked streaming equivalence.
                let mut h = Sha3_256::new();
                for part in msg.chunks(17) {
                    h.update(part);
                }
                assert_eq!(h.finalize(), oneshot, "SHA3-256 streaming mismatch tc={tc}");
                oneshot.to_vec()
            }
            "SHA3-512" => {
                assert_eq!(out_len, 64);
                let oneshot = Sha3_512::digest(&msg);
                let mut h = Sha3_512::new();
                for part in msg.chunks(19) {
                    h.update(part);
                }
                assert_eq!(h.finalize(), oneshot, "SHA3-512 streaming mismatch tc={tc}");
                oneshot.to_vec()
            }
            "SHAKE-128" => {
                let mut h = Shake128::new();
                h.update(&msg);
                let mut out = vec![0u8; out_len];
                h.finalize_xof().squeeze(&mut out);
                // Verify multi-call squeeze matches single squeeze.
                let mut h2 = Shake128::new();
                for part in msg.chunks(23) {
                    h2.update(part);
                }
                let mut r2 = h2.finalize_xof();
                let mut out2 = vec![0u8; out_len];
                for chunk in out2.chunks_mut(13) {
                    r2.squeeze(chunk);
                }
                assert_eq!(out2, out, "SHAKE-128 multi-squeeze mismatch tc={tc}");
                out
            }
            "SHAKE-256" => {
                let mut h = Shake256::new();
                h.update(&msg);
                let mut out = vec![0u8; out_len];
                h.finalize_xof().squeeze(&mut out);
                let mut h2 = Shake256::new();
                for part in msg.chunks(29) {
                    h2.update(part);
                }
                let mut r2 = h2.finalize_xof();
                let mut out2 = vec![0u8; out_len];
                for chunk in out2.chunks_mut(11) {
                    r2.squeeze(chunk);
                }
                assert_eq!(out2, out, "SHAKE-256 multi-squeeze mismatch tc={tc}");
                out
            }
            other => panic!("unexpected alg: {other}"),
        };

        assert_eq!(to_hex(&got), expected, "ACVP {alg} AFT mismatch tc={tc}");
        aft_count += 1;
    }

    assert_eq!(
        aft_count, 547,
        "expected all 547 byte-aligned FIPS 202 AFT vectors"
    );
}

#[test]
fn nist_acvp_fips202_sha3_monte_carlo_tests() {
    let blocks = load_blocks("tests/vectors/acvp_fips202_sha3_shake.txt");
    let mut mct_count = 0usize;

    for blk in &blocks {
        if blk["type"] != "MCT" {
            continue;
        }
        let alg = blk["alg"].as_str();
        let count: usize = blk["mct_count"].parse().expect("mct_count");
        assert_eq!(count, 100);

        let mut md = b64_decode(&blk["msg"]);
        let mut all = Sha3_256::new();
        let mut first = String::new();
        let mut last = String::new();

        for j in 0..count {
            for _ in 0..1000 {
                md = match alg {
                    "SHA3-256" => Sha3_256::digest(&md).to_vec(),
                    "SHA3-512" => Sha3_512::digest(&md).to_vec(),
                    other => panic!("unexpected MCT alg: {other}"),
                };
            }
            if j == 0 {
                first = to_hex(&md);
            }
            if j + 1 == count {
                last = to_hex(&md);
            }
            all.update(&md);
        }

        assert_eq!(first, blk["md_first"], "{alg} MCT first mismatch");
        assert_eq!(last, blk["md_last"], "{alg} MCT last mismatch");
        assert_eq!(
            to_hex(&all.finalize()),
            blk["md_all_sha3"],
            "{alg} MCT full 100-iteration digest mismatch"
        );
        mct_count += 1;
    }

    assert_eq!(mct_count, 2, "expected SHA3-256 and SHA3-512 MCT vectors");
}
