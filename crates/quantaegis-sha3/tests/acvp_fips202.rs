//! Official NIST ACVP FIPS 202 (SHA3-256, SHA3-512, SHAKE-128, SHAKE-256) test suite.
//!
//! Runs 100% of byte-aligned AFT vectors plus 100x1000-round Monte Carlo Tests (MCT)
//! verbatim from `tests/vectors/acvp_fips202_sha3_shake.txt`.

#![allow(clippy::expect_used, clippy::panic, clippy::cast_possible_truncation)]

#[path = "../../../tests/vector_blocks.rs"]
mod vector_blocks;
use vector_blocks::{b64_decode, load_blocks, to_hex};

use quantaegis_sha3::{Sha3_256, Sha3_512, Shake128, Shake256};

#[test]
fn nist_acvp_fips202_sha3_and_shake_aft_vectors() {
    let blocks = load_blocks("tests/vectors/acvp_fips202_sha3_shake.txt");
    let mut aft_count = 0usize;

    for blk in blocks {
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
                to_hex(&oneshot)
            }
            "SHA3-512" => {
                assert_eq!(out_len, 64);
                let oneshot = Sha3_512::digest(&msg);
                let mut h = Sha3_512::new();
                for part in msg.chunks(19) {
                    h.update(part);
                }
                assert_eq!(h.finalize(), oneshot, "SHA3-512 streaming mismatch tc={tc}");
                to_hex(&oneshot)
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
                let mut chunk = [0u8; 13];
                for expected_part in out.chunks(chunk.len()) {
                    let actual = &mut chunk[..expected_part.len()];
                    r2.squeeze(actual);
                    assert_eq!(
                        actual, expected_part,
                        "SHAKE-128 multi-squeeze mismatch tc={tc}"
                    );
                }
                to_hex(&out)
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
                let mut chunk = [0u8; 11];
                for expected_part in out.chunks(chunk.len()) {
                    let actual = &mut chunk[..expected_part.len()];
                    r2.squeeze(actual);
                    assert_eq!(
                        actual, expected_part,
                        "SHAKE-256 multi-squeeze mismatch tc={tc}"
                    );
                }
                to_hex(&out)
            }
            other => panic!("unexpected alg: {other}"),
        };

        assert_eq!(got, expected, "ACVP {alg} AFT mismatch tc={tc}");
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

    for blk in blocks {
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
                match alg {
                    "SHA3-256" => {
                        let digest = Sha3_256::digest(&md);
                        md.copy_from_slice(&digest);
                    }
                    "SHA3-512" => {
                        let digest = Sha3_512::digest(&md);
                        md.copy_from_slice(&digest);
                    }
                    other => panic!("unexpected MCT alg: {other}"),
                }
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

#[test]
fn vector_reader_handles_boundaries_and_final_record() {
    let text = b"\r\n # head\r\nid=first\r\n# note\r\nx=a==\r\n\r\n\r\nid=last\nempty=";
    let source = std::io::BufReader::with_capacity(3, text.as_slice());
    let mut blocks = vector_blocks::read_blocks(source);
    let first = blocks.next().expect("first block");
    assert_eq!(first["id"], "first");
    assert_eq!(first["x"], "a==");
    let last = blocks.next().expect("final block");
    assert_eq!(last["id"], "last");
    assert_eq!(last["empty"], "");
    assert!(blocks.next().is_none());
    assert_eq!(
        vector_blocks::read_blocks(b"# comment\n\n".as_slice()).count(),
        0
    );
}

#[test]
#[should_panic(expected = "expected key=value line")]
fn vector_reader_rejects_malformed_trailing_record() {
    let mut blocks = vector_blocks::read_blocks(b"id=ok\n\nbroken".as_slice());
    assert_eq!(blocks.next().expect("first block")["id"], "ok");
    let _ = blocks.next();
}
