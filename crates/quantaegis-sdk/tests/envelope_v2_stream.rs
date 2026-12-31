//! Comprehensive tests for QAEN v2 streaming authenticated encryption (P4).

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::too_many_lines)]

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use quantaegis_core::{CryptoRng, Error, Result};
use quantaegis_sdk::{
    AeadAlgorithm, AgileKeyPair, DEFAULT_MAX_STREAM_PLAINTEXT_LEN, Envelope, EnvelopeOptions,
    EnvelopeStreamOpener, EnvelopeStreamSealer, HARD_MAX_STREAM_PLAINTEXT_LEN, KemAlgorithm,
    KemKeyring, KidMode, STREAM_CHUNK_LEN, STREAM_RECORD_HEADER_LEN, STREAM_TAG_LEN,
    SecurityPolicy, StreamOptions,
};
use quantaegis_sha3::{Sha3_256, Shake256};

struct DetRng {
    reader: quantaegis_sha3::Shake256Reader,
}

impl DetRng {
    fn from_seed(seed: &[u8]) -> Self {
        let mut xof = Shake256::new();
        xof.update(b"qaen-v2-stream-test-rng:");
        xof.update(seed);
        Self {
            reader: xof.finalize_xof(),
        }
    }
}

impl CryptoRng for DetRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
        self.reader.squeeze(dest);
        Ok(())
    }
}

fn indep_derive<const N: usize>(label: &[u8], ss: &[u8; 32], transcript: &[u8; 32]) -> [u8; N] {
    let mut xof = Shake256::new();
    xof.update(b"QAEN2/");
    xof.update(label);
    xof.update(ss);
    xof.update(transcript);
    let mut out = core::array::from_fn(|i| ss[i % 32] ^ transcript[i % 32]);
    xof.finalize_xof().squeeze(&mut out);
    out
}

#[allow(clippy::too_many_arguments, clippy::similar_names)]
fn seal_all(
    policy: SecurityPolicy,
    pk: &quantaegis_sdk::AgilePublicKey,
    aead: AeadAlgorithm,
    kid_mode: KidMode,
    options: StreamOptions,
    plaintext: &[u8],
    aad: &[u8],
    chunk_step: usize,
    rng: &mut DetRng,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let (mut sealer, prefix) =
        EnvelopeStreamSealer::new_with_rng(policy, pk, aead, kid_mode, options, aad, rng)?;
    let mut body = Vec::new();
    if chunk_step == 0 || plaintext.is_empty() {
        body.extend_from_slice(&sealer.push(plaintext)?);
    } else {
        for chunk in plaintext.chunks(chunk_step) {
            body.extend_from_slice(&sealer.push(chunk)?);
        }
    }
    body.extend_from_slice(&sealer.finish()?);
    Ok((prefix, body))
}

#[test]
fn qaen_v2_stream_roundtrip_and_independent_crypto_all_kems_aeads_kid_modes() {
    let policy = SecurityPolicy::Permissive;
    let mut rng = DetRng::from_seed(b"matrix-v2-stream");
    let kems = [
        KemAlgorithm::MlKem512,
        KemAlgorithm::MlKem768,
        KemAlgorithm::MlKem1024,
        KemAlgorithm::XWing,
    ];
    let aeads = [AeadAlgorithm::Aes256Gcm, AeadAlgorithm::ChaCha20Poly1305];
    let explicit_kid = *b"STREAM-KID-00001";
    let aad = b"stream-aad-binding";

    // Build a > 1 MiB message so every combination exercises BOTH non-final and final records.
    let mut msg = vec![0u8; STREAM_CHUNK_LEN + 37];
    for (i, b) in msg.iter_mut().enumerate() {
        *b = u8::try_from((i * 31 + 7) & 0xFF).expect("byte");
    }

    for kem in kems {
        let kp = AgileKeyPair::generate_with_rng(policy, kem, &mut rng).expect("kp");
        let expected_derived_kid = Envelope::derive_kid(&kp.public);
        for aead in aeads {
            for kid_mode in [
                KidMode::Omit,
                KidMode::Derived,
                KidMode::Explicit(explicit_kid),
            ] {
                let (prefix, body) = seal_all(
                    policy,
                    &kp.public,
                    aead,
                    kid_mode,
                    StreamOptions::default(),
                    &msg,
                    aad,
                    300_000,
                    &mut rng,
                )
                .expect("seal stream");

                // Prefix inspection and length detection.
                assert_eq!(Envelope::stream_prefix_len(&prefix[..4]), Ok(None));
                assert_eq!(Envelope::stream_prefix_len(&prefix[..10]), Ok(None));
                assert_eq!(
                    Envelope::stream_prefix_len(&prefix[..11]),
                    Ok(Some(prefix.len()))
                );
                let hdr = Envelope::inspect_stream_header(&prefix).expect("inspect stream");
                assert_eq!(hdr.version(), 2);
                assert!(hdr.is_stream());
                assert_eq!(hdr.kem(), kem);
                assert_eq!(hdr.aead(), aead);
                match kid_mode {
                    KidMode::Omit => {
                        assert!(!hdr.has_kid());
                        assert_eq!(hdr.flags(), 0x02);
                    }
                    KidMode::Derived => {
                        assert_eq!(hdr.kid(), Some(&expected_derived_kid));
                        assert_eq!(hdr.flags(), 0x03);
                    }
                    KidMode::Explicit(id) => {
                        assert_eq!(hdr.kid(), Some(&id));
                        assert_eq!(hdr.flags(), 0x03);
                    }
                    _ => unreachable!(),
                }

                // One-shot inspect/open MUST reject streaming prefix.
                assert_eq!(Envelope::inspect(&prefix), Err(Error::UnsupportedVersion));

                // Independent cryptographic verification of H, C, and both records.
                let enc_start = 11 + if hdr.has_kid() { 16 } else { 0 };
                let header_end = enc_start + kem.ciphertext_len();
                assert_eq!(prefix.len(), header_end + 32);
                let header_bytes = &prefix[..header_end];
                let wire_commit = &prefix[header_end..];
                let ss = kp
                    .secret
                    .decaps(policy, &prefix[enc_start..header_end])
                    .expect("decaps");
                let pk_hash = Sha3_256::digest_chunks(&[
                    b"QAEN2/pk",
                    &kem.wire_id().to_be_bytes(),
                    kp.public.raw_bytes(),
                ]);
                let transcript = Sha3_256::digest_chunks(&[
                    b"QAEN2/ctx",
                    header_bytes,
                    &pk_hash,
                    &(aad.len() as u64).to_be_bytes(),
                    aad,
                ]);
                let key = indep_derive::<32>(b"key", ss.expose_secret(), &transcript);
                let base_nonce = indep_derive::<12>(b"nonce", ss.expose_secret(), &transcript);
                let commit = indep_derive::<32>(b"commit", ss.expose_secret(), &transcript);
                assert_eq!(wire_commit, &commit[..]);

                // Independently decrypt Record 0 (1 MiB, final=0) and Record 1 (37 B, final=1).
                let rec0_wire_len = STREAM_RECORD_HEADER_LEN + STREAM_CHUNK_LEN + STREAM_TAG_LEN;
                let rec1_wire_len = STREAM_RECORD_HEADER_LEN + 37 + STREAM_TAG_LEN;
                assert_eq!(body.len(), rec0_wire_len + rec1_wire_len);

                let mut indep_pt = Vec::new();
                for (i, rec) in [
                    &body[..rec0_wire_len],
                    &body[rec0_wire_len..rec0_wire_len + rec1_wire_len],
                ]
                .into_iter()
                .enumerate()
                {
                    let idx_u32 = u32::try_from(i).expect("idx");
                    let rec_hdr = &rec[..STREAM_RECORD_HEADER_LEN];
                    let mut nonce = base_nonce;
                    let idx_be = idx_u32.to_be_bytes();
                    for j in 0..4 {
                        nonce[8 + j] ^= idx_be[j];
                    }
                    let mut rec_aad = Vec::new();
                    rec_aad.extend_from_slice(header_bytes);
                    rec_aad.extend_from_slice(wire_commit);
                    rec_aad.extend_from_slice(&transcript);
                    rec_aad.extend_from_slice(rec_hdr);
                    let payload = Payload {
                        msg: &rec[STREAM_RECORD_HEADER_LEN..],
                        aad: &rec_aad,
                    };
                    let pt = match aead {
                        AeadAlgorithm::Aes256Gcm => {
                            Aes256Gcm::new(&key.into()).decrypt(&nonce.into(), payload)
                        }
                        AeadAlgorithm::ChaCha20Poly1305 => {
                            ChaCha20Poly1305::new(&key.into()).decrypt(&nonce.into(), payload)
                        }
                        _ => unreachable!(),
                    }
                    .expect("independent stream record decrypt");
                    indep_pt.extend_from_slice(&pt);
                }
                assert_eq!(indep_pt, msg);

                // Standard streaming opener with arbitrary chunking (77_777 B chunks).
                let mut opener = EnvelopeStreamOpener::new(
                    policy,
                    &kp.secret,
                    StreamOptions::default(),
                    &prefix,
                    aad,
                )
                .expect("opener");
                let mut dec_out = Vec::new();
                for chunk in body.chunks(77_777) {
                    dec_out.extend_from_slice(&opener.push(chunk).expect("push"));
                }
                assert!(opener.is_finished());
                let outcome = opener.finish().expect("finish");
                assert_eq!(dec_out, msg);
                assert_eq!(outcome.header(), hdr);
                assert_eq!(outcome.total_plaintext_len(), msg.len() as u64);
                assert_eq!(outcome.record_count(), 2);
                assert_eq!(outcome.key_index(), 0);
                assert_eq!(outcome.attempts(), 1);
            }
        }
    }
}

#[test]
fn qaen_v2_stream_boundary_lengths_and_bytewise_feeding() {
    let policy = SecurityPolicy::CryptrecCategory3Plus;
    let mut rng = DetRng::from_seed(b"boundaries");
    let kp = AgileKeyPair::generate_with_rng(policy, KemAlgorithm::XWing, &mut rng).expect("kp");

    // Empty (0 B), 1 B, 1 MiB - 1, exact 1 MiB (must emit 2 records!), 2 MiB + 5 B.
    let cases: &[(usize, u64)] = &[
        (0, 1),
        (1, 1),
        (STREAM_CHUNK_LEN - 1, 1),
        (STREAM_CHUNK_LEN, 2),
        (2 * STREAM_CHUNK_LEN + 5, 3),
    ];

    for &(len, expected_records) in cases {
        let mut msg = vec![0u8; len];
        for (i, b) in msg.iter_mut().enumerate() {
            *b = u8::try_from((i * 13 + 3) & 0xFF).expect("byte");
        }
        let (prefix, body) = seal_all(
            policy,
            &kp.public,
            AeadAlgorithm::ChaCha20Poly1305,
            KidMode::Derived,
            StreamOptions::default(),
            &msg,
            b"boundary-aad",
            65_537,
            &mut rng,
        )
        .expect("seal");

        // Feed whole body at once.
        let mut opener_whole = EnvelopeStreamOpener::new(
            policy,
            &kp.secret,
            StreamOptions::default(),
            &prefix,
            b"boundary-aad",
        )
        .expect("opener");
        let pt_whole = opener_whole.push(&body).expect("push whole");
        let out_whole = opener_whole.finish().expect("finish whole");
        assert_eq!(pt_whole, msg);
        assert_eq!(out_whole.record_count(), expected_records);
        assert_eq!(out_whole.total_plaintext_len(), len as u64);

        // For small inputs (0 B and 1 B), also test 1-byte-at-a-time streaming.
        if len <= 1 {
            let mut opener_byte = EnvelopeStreamOpener::new(
                policy,
                &kp.secret,
                StreamOptions::default(),
                &prefix,
                b"boundary-aad",
            )
            .expect("opener byte");
            let mut pt_byte = Vec::new();
            for b in &body {
                pt_byte.extend_from_slice(&opener_byte.push(core::slice::from_ref(b)).expect("1b"));
            }
            let out_byte = opener_byte.finish().expect("finish byte");
            assert_eq!(pt_byte, msg);
            assert_eq!(out_byte.record_count(), expected_records);
        }
    }
}

#[test]
fn qaen_v2_stream_keyring_o1_and_omitted_kid() {
    let policy = SecurityPolicy::CryptrecCategory3Plus;
    let mut rng = DetRng::from_seed(b"stream-keyring");
    let k0 = AgileKeyPair::generate_with_rng(policy, KemAlgorithm::XWing, &mut rng).expect("k0");
    let k1 = AgileKeyPair::generate_with_rng(policy, KemAlgorithm::XWing, &mut rng).expect("k1");
    let k2 = AgileKeyPair::generate_with_rng(policy, KemAlgorithm::XWing, &mut rng).expect("k2");
    let unk = AgileKeyPair::generate_with_rng(policy, KemAlgorithm::XWing, &mut rng).expect("unk");

    let mut keyring = KemKeyring::new();
    let (slot0, _kid0) = keyring.try_add_with_derived_kid(k0.secret).expect("add k0");
    let slot1 = keyring
        .try_add_with_kid(k1.secret, *b"KEYRING-EXPLICIT")
        .expect("add k1");
    let slot2 = keyring.add_key(k2.secret);
    assert_eq!((slot0, slot1, slot2), (0, 1, 2));

    // 1. Explicit kid -> O(1) lookup, 1 attempt, slot 1.
    let (prefix_exp, body_exp) = seal_all(
        policy,
        &k1.public,
        AeadAlgorithm::Aes256Gcm,
        KidMode::Explicit(*b"KEYRING-EXPLICIT"),
        StreamOptions::default().with_require_kid(true),
        b"explicit-stream",
        b"aad",
        1024,
        &mut rng,
    )
    .expect("seal exp");
    let mut opener = keyring
        .open_stream(
            policy,
            StreamOptions::default().with_require_kid(true),
            &prefix_exp,
            b"aad",
        )
        .expect("open exp");
    let pt = opener.push(&body_exp).expect("push");
    let meta = opener.finish().expect("finish");
    assert_eq!(pt, b"explicit-stream");
    assert_eq!(meta.key_index(), 1);
    assert_eq!(meta.attempts(), 1);

    // 2. Omitted kid -> linear scan finds slot 2 on attempt 3.
    let (prefix_omit, body_omit) = seal_all(
        policy,
        &k2.public,
        AeadAlgorithm::Aes256Gcm,
        KidMode::Omit,
        StreamOptions::default(),
        b"omitted-stream",
        b"aad",
        1024,
        &mut rng,
    )
    .expect("seal omit");
    let mut opener2 = Envelope::stream_opener_with_keyring(
        policy,
        &keyring,
        StreamOptions::default(),
        &prefix_omit,
        b"aad",
    )
    .expect("open omit");
    let pt2 = opener2.push(&body_omit).expect("push");
    let meta2 = opener2.finish().expect("finish");
    assert_eq!(pt2, b"omitted-stream");
    assert_eq!(meta2.key_index(), 2);
    assert_eq!(meta2.attempts(), 3);

    // 3. Unknown kid -> MUST NOT fall back to linear scan, even if the key is in slot 2 unindexed!
    let (prefix_unk_kid, _) = seal_all(
        policy,
        &k2.public,
        AeadAlgorithm::Aes256Gcm,
        KidMode::Explicit(*b"UNKNOWN-KID-9999"),
        StreamOptions::default(),
        b"no-fallback",
        b"aad",
        1024,
        &mut rng,
    )
    .expect("seal unk kid");
    assert_eq!(
        keyring
            .open_stream(policy, StreamOptions::default(), &prefix_unk_kid, b"aad")
            .err(),
        Some(Error::AuthenticationFailed)
    );

    // 4. Budget 0 -> immediate AuthenticationFailed.
    let mut zero_ring = KemKeyring::new().with_max_attempts_per_algorithm(0);
    let _ = zero_ring.try_add_with_derived_kid(unk.secret).expect("add");
    let (prefix_zero, _) = seal_all(
        policy,
        &unk.public,
        AeadAlgorithm::Aes256Gcm,
        KidMode::Derived,
        StreamOptions::default(),
        b"budget-zero",
        b"",
        1024,
        &mut rng,
    )
    .expect("seal zero");
    assert_eq!(
        zero_ring
            .open_stream(policy, StreamOptions::default(), &prefix_zero, b"")
            .err(),
        Some(Error::AuthenticationFailed)
    );
}

#[test]
fn qaen_v2_stream_rejects_truncation_trailing_reorder_duplicate_and_tampering() {
    let policy = SecurityPolicy::CryptrecCategory3Plus;
    let mut rng = DetRng::from_seed(b"adversarial-stream");
    let kp = AgileKeyPair::generate_with_rng(policy, KemAlgorithm::XWing, &mut rng).expect("kp");

    // 2 MiB + 16 B => 3 records (rec0: 1 MiB, rec1: 1 MiB, rec2: 16 B final).
    let msg = vec![0x5Au8; 2 * STREAM_CHUNK_LEN + 16];
    let (prefix, body) = seal_all(
        policy,
        &kp.public,
        AeadAlgorithm::Aes256Gcm,
        KidMode::Derived,
        StreamOptions::default(),
        &msg,
        b"adv-aad",
        512 * 1024,
        &mut rng,
    )
    .expect("seal");

    let rec_full_len = STREAM_RECORD_HEADER_LEN + STREAM_CHUNK_LEN + STREAM_TAG_LEN;
    let rec0 = &body[..rec_full_len];
    let rec1 = &body[rec_full_len..2 * rec_full_len];
    let rec2 = &body[2 * rec_full_len..];

    // 1. Truncated stream (missing final record): push(rec0) authenticates chunk 0,
    //    but finish() MUST reject!
    let mut op_trunc = EnvelopeStreamOpener::new(
        policy,
        &kp.secret,
        StreamOptions::default(),
        &prefix,
        b"adv-aad",
    )
    .expect("op");
    assert_eq!(
        op_trunc.push(rec0).expect("rec0 ok").len(),
        STREAM_CHUNK_LEN
    );
    assert!(!op_trunc.is_finished());
    assert_eq!(op_trunc.finish(), Err(Error::InvalidCiphertext));

    // 2. Trailing 1 byte in same push() after final record -> rejected!
    let mut body_trailing = body.clone();
    body_trailing.push(0x00);
    let mut op_trail1 = EnvelopeStreamOpener::new(
        policy,
        &kp.secret,
        StreamOptions::default(),
        &prefix,
        b"adv-aad",
    )
    .expect("op");
    assert_eq!(
        op_trail1.push(&body_trailing),
        Err(Error::InvalidCiphertext)
    );
    assert_eq!(op_trail1.finish(), Err(Error::InvalidCiphertext));

    // 3. Trailing 1 byte in a subsequent push() after final record -> rejected & poisoned!
    let mut op_trail2 = EnvelopeStreamOpener::new(
        policy,
        &kp.secret,
        StreamOptions::default(),
        &prefix,
        b"adv-aad",
    )
    .expect("op");
    assert_eq!(op_trail2.push(&body).expect("valid body").len(), msg.len());
    assert!(op_trail2.is_finished());
    assert_eq!(op_trail2.push(&[0xFF]), Err(Error::InvalidCiphertext));
    assert_eq!(op_trail2.finish(), Err(Error::InvalidCiphertext));

    // 4. Reordered records (rec1 before rec0) -> rejected!
    let mut op_reorder = EnvelopeStreamOpener::new(
        policy,
        &kp.secret,
        StreamOptions::default(),
        &prefix,
        b"adv-aad",
    )
    .expect("op");
    assert_eq!(op_reorder.push(rec1), Err(Error::InvalidCiphertext));

    // 5. Duplicated record (rec0, rec0) -> rejected!
    let mut op_dup = EnvelopeStreamOpener::new(
        policy,
        &kp.secret,
        StreamOptions::default(),
        &prefix,
        b"adv-aad",
    )
    .expect("op");
    assert_eq!(op_dup.push(rec0).expect("rec0").len(), STREAM_CHUNK_LEN);
    assert_eq!(op_dup.push(rec0), Err(Error::InvalidCiphertext));

    // 6. Skipped record (rec0, rec2) -> rejected!
    let mut op_skip = EnvelopeStreamOpener::new(
        policy,
        &kp.secret,
        StreamOptions::default(),
        &prefix,
        b"adv-aad",
    )
    .expect("op");
    assert_eq!(op_skip.push(rec0).expect("rec0").len(), STREAM_CHUNK_LEN);
    assert_eq!(op_skip.push(rec2), Err(Error::InvalidCiphertext));

    // 7. Tampered ciphertext byte in rec2 -> AuthenticationFailed & poisoned!
    let mut bad_rec2 = rec2.to_vec();
    bad_rec2[STREAM_RECORD_HEADER_LEN] ^= 0x01;
    let mut op_tamper = EnvelopeStreamOpener::new(
        policy,
        &kp.secret,
        StreamOptions::default(),
        &prefix,
        b"adv-aad",
    )
    .expect("op");
    assert_eq!(op_tamper.push(rec0).expect("rec0").len(), STREAM_CHUNK_LEN);
    assert_eq!(op_tamper.push(rec1).expect("rec1").len(), STREAM_CHUNK_LEN);
    assert_eq!(op_tamper.push(&bad_rec2), Err(Error::AuthenticationFailed));
    // Poisoned opener MUST reject even valid rec2 afterward!
    assert_eq!(op_tamper.push(rec2), Err(Error::InvalidCiphertext));
    assert_eq!(op_tamper.finish(), Err(Error::InvalidCiphertext));

    // 8. Invalid non-final length (final=0, n=16) rejected on 9th byte before body arrives!
    let mut bad_hdr = [0u8; STREAM_RECORD_HEADER_LEN];
    bad_hdr[4] = 0x00;
    bad_hdr[5..9].copy_from_slice(&16u32.to_be_bytes());
    let mut op_bad_len = EnvelopeStreamOpener::new(
        policy,
        &kp.secret,
        StreamOptions::default(),
        &prefix,
        b"adv-aad",
    )
    .expect("op");
    assert_eq!(op_bad_len.push(&bad_hdr), Err(Error::InvalidCiphertext));

    // 9. Invalid final length (final=1, n=1 MiB) rejected on 9th byte!
    let mut bad_final_len = [0u8; STREAM_RECORD_HEADER_LEN];
    bad_final_len[4] = 0x01;
    bad_final_len[5..9]
        .copy_from_slice(&(u32::try_from(STREAM_CHUNK_LEN).expect("u32")).to_be_bytes());
    let mut op_bad_final = EnvelopeStreamOpener::new(
        policy,
        &kp.secret,
        StreamOptions::default(),
        &prefix,
        b"adv-aad",
    )
    .expect("op");
    assert_eq!(
        op_bad_final.push(&bad_final_len),
        Err(Error::InvalidCiphertext)
    );

    // 10. Invalid final flag (0x02) rejected!
    let mut bad_flag = [0u8; STREAM_RECORD_HEADER_LEN];
    bad_flag[4] = 0x02;
    let mut op_bad_flag = EnvelopeStreamOpener::new(
        policy,
        &kp.secret,
        StreamOptions::default(),
        &prefix,
        b"adv-aad",
    )
    .expect("op");
    assert_eq!(op_bad_flag.push(&bad_flag), Err(Error::InvalidCiphertext));

    // 11. Wrong AAD or flipped commitment rejected at opener construction!
    assert_eq!(
        EnvelopeStreamOpener::new(
            policy,
            &kp.secret,
            StreamOptions::default(),
            &prefix,
            b"wrong-aad",
        )
        .err(),
        Some(Error::AuthenticationFailed)
    );
    let mut bad_prefix = prefix.clone();
    let last = bad_prefix.len() - 1;
    bad_prefix[last] ^= 0x01;
    assert_eq!(
        EnvelopeStreamOpener::new(
            policy,
            &kp.secret,
            StreamOptions::default(),
            &bad_prefix,
            b"adv-aad",
        )
        .err(),
        Some(Error::AuthenticationFailed)
    );

    // 12. One-shot QAEN v2 prefix rejected by inspect_stream_header and opener.
    let one_shot = Envelope::seal_v2_with_rng(
        policy,
        &kp.public,
        AeadAlgorithm::Aes256Gcm,
        KidMode::Derived,
        EnvelopeOptions::default(),
        b"hello",
        b"aad",
        &mut rng,
    )
    .expect("one shot");
    assert_eq!(
        Envelope::inspect_stream_header(&one_shot),
        Err(Error::UnsupportedVersion)
    );
    assert_eq!(
        Envelope::stream_prefix_len(&one_shot),
        Err(Error::UnsupportedVersion)
    );
}

#[test]
fn qaen_v2_stream_options_and_limits_enforced_early() {
    struct FailRng;
    impl CryptoRng for FailRng {
        fn try_fill_bytes(&mut self, _dest: &mut [u8]) -> Result<()> {
            Err(Error::RngFailure)
        }
    }

    let policy = SecurityPolicy::CryptrecCategory3Plus;
    let mut rng = DetRng::from_seed(b"stream-limits");
    let kp = AgileKeyPair::generate_with_rng(policy, KemAlgorithm::XWing, &mut rng).expect("kp");

    // Hard ceiling (> 64 GiB) rejected before RNG.
    assert_eq!(DEFAULT_MAX_STREAM_PLAINTEXT_LEN, 4 * 1024 * 1024 * 1024);
    assert_eq!(
        EnvelopeStreamSealer::new_with_rng(
            policy,
            &kp.public,
            AeadAlgorithm::Aes256Gcm,
            KidMode::Omit,
            StreamOptions::new().with_max_total_plaintext_len(HARD_MAX_STREAM_PLAINTEXT_LEN + 1),
            b"",
            &mut FailRng,
        )
        .err(),
        Some(Error::PolicyViolation)
    );

    // Disallowed AEAD, require_kid, max_aad_len rejected before RNG.
    assert_eq!(
        EnvelopeStreamSealer::new_with_rng(
            policy,
            &kp.public,
            AeadAlgorithm::ChaCha20Poly1305,
            KidMode::Omit,
            StreamOptions::new().with_allowed_aead(Some(AeadAlgorithm::Aes256Gcm)),
            b"",
            &mut FailRng,
        )
        .err(),
        Some(Error::PolicyViolation)
    );
    assert_eq!(
        EnvelopeStreamSealer::new_with_rng(
            policy,
            &kp.public,
            AeadAlgorithm::Aes256Gcm,
            KidMode::Omit,
            StreamOptions::new().with_require_kid(true),
            b"",
            &mut FailRng,
        )
        .err(),
        Some(Error::PolicyViolation)
    );
    assert_eq!(
        EnvelopeStreamSealer::new_with_rng(
            policy,
            &kp.public,
            AeadAlgorithm::Aes256Gcm,
            KidMode::Omit,
            StreamOptions::new().with_max_aad_len(4),
            b"12345",
            &mut FailRng,
        )
        .err(),
        Some(Error::ContextTooLong { max: 4, actual: 5 })
    );

    // Sealer enforces max_total_plaintext_len and poisons on violation.
    let (mut sealer, prefix) = EnvelopeStreamSealer::new_with_rng(
        policy,
        &kp.public,
        AeadAlgorithm::Aes256Gcm,
        KidMode::Omit,
        StreamOptions::new().with_max_total_plaintext_len(10),
        b"",
        &mut rng,
    )
    .expect("sealer");
    assert_eq!(sealer.push(b"123456").expect("6b").len(), 0);
    assert_eq!(
        sealer.push(b"78901"),
        Err(Error::InvalidLength {
            expected: 10,
            actual: 11,
        })
    );
    // Poisoned sealer rejects further push & finish.
    assert_eq!(sealer.push(b""), Err(Error::EncryptionFailed));
    assert_eq!(sealer.finish(), Err(Error::EncryptionFailed));
    assert_ne!(prefix.len(), 0);

    // Opener enforces max_total_plaintext_len on record header before decrypting.
    let (prefix2, body2) = seal_all(
        policy,
        &kp.public,
        AeadAlgorithm::Aes256Gcm,
        KidMode::Omit,
        StreamOptions::default(),
        b"0123456789ABCDEF",
        b"",
        16,
        &mut rng,
    )
    .expect("seal 16b");
    let mut opener = EnvelopeStreamOpener::new(
        policy,
        &kp.secret,
        StreamOptions::new().with_max_total_plaintext_len(8),
        &prefix2,
        b"",
    )
    .expect("opener");
    assert_eq!(
        opener.push(&body2),
        Err(Error::InvalidLength {
            expected: 8,
            actual: 16,
        })
    );
}
