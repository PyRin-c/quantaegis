//! Official NIST ACVP test suite for FIPS 180-4 (`SHA2-256-1.0`), FIPS 198-1
//! (`HMAC-SHA2-256-2.0`), and SP 800-90A Rev. 1 (`hmacDRBG-SP800-90Ar1`, `SHA2-256`), plus
//! SP 800-90C reseed-budget and self-test verification.

#![allow(clippy::expect_used, clippy::panic)]

#[path = "../../../tests/vector_blocks.rs"]
mod vector_blocks;
use vector_blocks::{b64_decode, load_blocks, to_hex};

use quantaegis_core::Error;
use quantaegis_drbg::{HmacDrbgSha256, HmacSha256, Sha256};

fn hex_decode(input: &str) -> Vec<u8> {
    assert_eq!(input.len() % 2, 0, "invalid hex length");
    let mut out = Vec::with_capacity(input.len() / 2);
    let nib = |c: u8| -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("invalid hex char: {c}"),
        }
    };
    for pair in input.as_bytes().as_chunks::<2>().0 {
        out.push((nib(pair[0]) << 4) | nib(pair[1]));
    }
    out
}

#[test]
fn nist_acvp_sha2_256_and_hmac_sha2_256_all_663_vectors() {
    let blocks = load_blocks("tests/vectors/acvp_sha2_256_hmac.txt");
    let mut sha_aft = 0usize;
    let mut sha_mct = 0usize;
    let mut hmac_aft = 0usize;

    for b in blocks {
        let alg = b["alg"].as_str();
        let ttype = b["type"].as_str();
        let tc = b["tc"].as_str();
        match (alg, ttype) {
            ("SHA2-256", "AFT") => {
                let msg = b64_decode(&b["msg"]);
                let expected = &b["md"];
                let got = Sha256::digest(&msg);
                assert_eq!(to_hex(&got), *expected, "SHA2-256 AFT tc={tc} mismatch");

                // Also verify chunked streaming matches one-shot on every AFT vector.
                let split = msg.len() / 3;
                let mut streamed = Sha256::new();
                streamed.update(&msg[..split]);
                streamed.update(&msg[split..]);
                assert_eq!(streamed.finalize(), got, "SHA2-256 streaming tc={tc}");
                sha_aft += 1;
            }
            ("SHA2-256", "MCT") => {
                // NIST ACVP SHA-2 Alternate Monte Carlo Test (`mctVersion = "alternate"`,
                // 100 outer x 1000 inner rounds, fixed message length = INITIAL_SEED_LENGTH).
                let initial_seed = hex_decode(&b["seed"]);
                let initial_len = initial_seed.len();
                let expected_mds: Vec<&str> = b["mds"].split(',').collect();
                assert_eq!(
                    expected_mds.len(),
                    100,
                    "SHA2-256 MCT expects 100 checkpoints"
                );

                let mut c = initial_seed;
                let mut a = Vec::with_capacity(initial_len.max(32));
                let mut b_buf = Vec::with_capacity(initial_len.max(32));
                let mut msg = vec![0u8; initial_len];
                for (j, exp_md) in expected_mds.iter().enumerate() {
                    // Reset the three-message window to this checkpoint's seed.
                    a.clone_from(&c);
                    b_buf.clone_from(&c);
                    for _ in 0..1000 {
                        msg.fill(0);
                        let mut off = 0usize;
                        for part in [&a, &b_buf, &c] {
                            let take = (initial_len - off).min(part.len());
                            msg[off..off + take].copy_from_slice(&part[..take]);
                            off += take;
                            if off == initial_len {
                                break;
                            }
                        }
                        let md = Sha256::digest(&msg);
                        std::mem::swap(&mut a, &mut b_buf);
                        std::mem::swap(&mut b_buf, &mut c);
                        c.clear();
                        c.extend_from_slice(&md);
                    }
                    assert_eq!(
                        to_hex(&c),
                        *exp_md,
                        "SHA2-256 MCT tc={tc} checkpoint j={j} mismatch"
                    );
                }
                sha_mct += 1;
            }
            ("HMAC-SHA2-256", "AFT") => {
                let key = b64_decode(&b["key"]);
                let msg = b64_decode(&b["msg"]);
                let mac_len: usize = b["mac_len"].parse().expect("valid mac_len");
                let expected = &b["mac"];
                let full_tag = HmacSha256::mac(&key, &msg);
                assert_eq!(
                    to_hex(&full_tag[..mac_len]),
                    *expected,
                    "HMAC-SHA2-256 AFT tc={tc} mismatch"
                );
                if mac_len == HmacSha256::TAG_LEN {
                    assert!(HmacSha256::verify(&key, &msg, &full_tag).into_bool());
                }
                hmac_aft += 1;
            }
            other => panic!("unexpected vector type: {other:?}"),
        }
    }

    assert_eq!(sha_aft, 512);
    assert_eq!(sha_mct, 1);
    assert_eq!(hmac_aft, 150);
}

#[test]
fn nist_acvp_sp800_90a_hmac_drbg_sha2_256_all_60_vectors() {
    let blocks = load_blocks("tests/vectors/acvp_sp800_90a_hmac_drbg.txt");
    let mut block_count = 0;

    for b in blocks {
        block_count += 1;
        let tc = b["tc"].as_str();
        let pred_res = b["pred_resistance"] == "true";
        let out_len: usize = b["out_len"].parse().expect("valid out_len");
        let entropy = b64_decode(&b["entropy"]);
        let nonce = b64_decode(&b["nonce"]);
        let perso = b64_decode(&b["perso"]);
        let expected = &b["expected"];

        let mut drbg = HmacDrbgSha256::instantiate(&entropy, &nonce, &perso, pred_res)
            .unwrap_or_else(|e| panic!("tc={tc} instantiate failed: {e}"));

        let mut out = vec![0u8; out_len];
        let mut idx = 0usize;
        while let Some(op_use) = b.get(&format!("op{idx}_use")) {
            let add = b64_decode(&b[&format!("op{idx}_add")]);
            let op_ent = b64_decode(&b[&format!("op{idx}_ent")]);
            match op_use.as_str() {
                "reSeed" => {
                    drbg.reseed(&op_ent, &add)
                        .unwrap_or_else(|e| panic!("tc={tc} op{idx} reSeed failed: {e}"));
                }
                "generate" => {
                    if pred_res {
                        drbg.generate_with_prediction_resistance(&mut out, &op_ent, &add)
                            .unwrap_or_else(|e| panic!("tc={tc} op{idx} PR generate failed: {e}"));
                    } else {
                        drbg.generate(&mut out, &add)
                            .unwrap_or_else(|e| panic!("tc={tc} op{idx} generate failed: {e}"));
                    }
                }
                other => panic!("tc={tc} unexpected otherInput intendedUse: {other}"),
            }
            idx += 1;
        }
        assert!(
            idx >= 2,
            "tc={tc} should execute at least two DRBG operations"
        );
        assert_eq!(
            to_hex(&out),
            *expected,
            "HMAC_DRBG-SHA2-256 tc={tc} mismatch"
        );
    }
    assert_eq!(block_count, 60);
}

#[test]
fn sp800_90c_rbg2_entropy_and_2_to_17_bit_reseed_budget() {
    // RBG2 initialization rejects < 48 bytes (384 bits) of min-entropy.
    assert!(matches!(
        HmacDrbgSha256::instantiate_rbg2(&[0x11u8; 47], b"perso", false),
        Err(Error::DrbgInvalidRequest)
    ));

    // Emit 16,383 bytes (just below 2^17 bits): still within budget, so a crossing request completes.
    let mut drbg = HmacDrbgSha256::uninitialized();
    drbg.instantiate_rbg2_in_place(&[0x22u8; 48], b"rbg2-test", false)
        .expect("48-byte RBG2 init succeeds");
    assert_eq!(drbg.reseed_counter(), 1);
    assert_eq!(drbg.bytes_since_reseed(), 0);
    assert!(!drbg.needs_reseed());

    let mut almost = vec![0u8; 16_383];
    drbg.generate(&mut almost, &[])
        .expect("16,383 bytes within 2^17-bit budget");
    assert_eq!(drbg.bytes_since_reseed(), 16_383);
    assert!(!drbg.needs_reseed());

    // A request starting below 16,384 bytes that crosses the 2^17-bit threshold completes.
    let mut crossing = [0u8; 32];
    drbg.generate(&mut crossing, &[])
        .expect("crossing request completes");
    assert_eq!(drbg.bytes_since_reseed(), 16_415);

    // Budget reached (>= 16,384 bytes): next generate MUST fail without modifying `small`.
    assert!(drbg.needs_reseed());
    let mut small = [0xEEu8; 32];
    assert_eq!(
        drbg.generate(&mut small, &[]),
        Err(Error::DrbgReseedRequired)
    );
    assert_eq!(small, [0xEEu8; 32]);

    // Reseed rejects < 32 bytes (256 bits) of fresh entropy.
    assert_eq!(
        drbg.reseed(&[0x33u8; 31], &[]),
        Err(Error::DrbgInvalidRequest)
    );

    // Valid 32-byte reseed resets counters and restores generation up to exact MAX_BYTES_PER_REQUEST.
    drbg.reseed(&[0x44u8; 32], b"reseed-add")
        .expect("32-byte reseed succeeds");
    assert_eq!(drbg.reseed_counter(), 1);
    assert_eq!(drbg.bytes_since_reseed(), 0);
    assert!(!drbg.needs_reseed());

    // Exact maximum single request (65,536 bytes == 2^19 bits) succeeds and trips 2^17-bit reseed flag.
    let mut max_req = vec![0u8; HmacDrbgSha256::MAX_BYTES_PER_REQUEST];
    drbg.generate(&mut max_req, &[])
        .expect("exact 65,536-byte request succeeds");
    assert!(drbg.needs_reseed());

    // Reseed again, then confirm oversized request (65,537 bytes) fails without mutating counters.
    drbg.reseed(&[0x45u8; 32], &[])
        .expect("second reseed succeeds");
    let before_counter = drbg.reseed_counter();
    let before_bytes = drbg.bytes_since_reseed();
    let mut huge = vec![0xDDu8; HmacDrbgSha256::MAX_BYTES_PER_REQUEST + 1];
    assert_eq!(
        drbg.generate(&mut huge, &[]),
        Err(Error::DrbgInvalidRequest)
    );
    assert_eq!(drbg.reseed_counter(), before_counter);
    assert_eq!(drbg.bytes_since_reseed(), before_bytes);
    assert!(huge.iter().all(|&b| b == 0xDD));
}

#[test]
fn largest_request_just_before_reseed_boundary() {
    let entropy = [0x43; 48];
    let mut rng = HmacDrbgSha256::instantiate_rbg2(&entropy, &[], false).expect("instantiate");
    let mut output = vec![0; HmacDrbgSha256::MAX_BYTES_PER_REQUEST];
    rng.generate(&mut output[..16_383], &[])
        .expect("under budget");
    assert!(!rng.needs_reseed());
    rng.generate(&mut output, &[])
        .expect("last allowed request");
    assert_eq!(rng.bytes_since_reseed(), 81_919);
    assert!(rng.needs_reseed());
    assert_eq!(rng.generate(&mut [], &[]), Err(Error::DrbgReseedRequired));
    assert_eq!(rng.bytes_since_reseed(), 81_919);
    rng.reseed(&entropy, &[]).expect("reseed");
    assert_eq!(rng.bytes_since_reseed(), 0);
    assert!(!rng.needs_reseed());
}

#[test]
fn prediction_resistance_rejections_do_not_advance_state() {
    let entropy = [0x43; 48];
    let mut rng = HmacDrbgSha256::instantiate_rbg2(&entropy, &[], true).expect("instantiate");
    let mut control = HmacDrbgSha256::instantiate_rbg2(&entropy, &[], true).expect("instantiate");
    let mut output = vec![0xa5; HmacDrbgSha256::MAX_BYTES_PER_REQUEST + 1];
    for (len, n) in [(output.len(), 48), (32, 31)] {
        assert_eq!(
            rng.generate_with_prediction_resistance(&mut output[..len], &entropy[..n], b"extra"),
            Err(Error::DrbgInvalidRequest)
        );
        assert!(output.iter().all(|&b| b == 0xa5));
        assert_eq!(rng.reseed_counter(), control.reseed_counter());
        assert_eq!(rng.bytes_since_reseed(), control.bytes_since_reseed());
    }
    let mut expected = [0; 33];
    control
        .generate_with_prediction_resistance(&mut expected, &entropy, &[])
        .expect("control");
    rng.generate_with_prediction_resistance(&mut output[..33], &entropy, &[])
        .expect("valid request");
    assert_eq!(output[..33], expected);
}

#[test]
fn pre_operational_self_tests_pass_in_ig_10_2_a_order() {
    assert_eq!(Sha256::self_test(), Ok(()));
    assert_eq!(HmacSha256::self_test(), Ok(()));
    assert_eq!(HmacDrbgSha256::self_test(), Ok(()));
}
