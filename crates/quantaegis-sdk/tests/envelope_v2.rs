//! QAEN v2 envelope encryption, key-commitment verification, `EnvelopeOptions`, and O(1) `KemKeyring` tests.
#![allow(clippy::expect_used, clippy::too_many_lines, clippy::similar_names)]

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use quantaegis_core::{CryptoRng, Error, Result};
use quantaegis_sdk::{
    AeadAlgorithm, AgileKeyPair, AgileSecretKey, DEFAULT_MAX_KEYRING_ATTEMPTS, Envelope,
    EnvelopeOptions, KEY_ID_LEN, KemAlgorithm, KemKeyring, KeyId, KidMode, SecurityPolicy,
};
use quantaegis_sha3::{Sha3_256, Shake128, Shake128Reader, Shake256};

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

#[test]
fn qaen_v2_roundtrip_and_independent_crypto_all_kems_aeads_kid_modes() {
    let policy = SecurityPolicy::Permissive;
    let plaintext = b"quantaegis-qaen-v2-payload";
    let aad = b"tenant=prod;record=42";
    let explicit_kid: KeyId = [0xA1; KEY_ID_LEN];

    for kem in [
        KemAlgorithm::MlKem512,
        KemAlgorithm::MlKem768,
        KemAlgorithm::MlKem1024,
        KemAlgorithm::XWing,
    ] {
        let mut rng = DetRng::from_seed(format!("v2-all-{}", kem.name()).as_bytes());
        let kp = AgileKeyPair::generate_with_rng(policy, kem, &mut rng).expect("keygen");
        let derived_pub = Envelope::derive_kid(&kp.public);
        let derived_sec = Envelope::derive_kid_from_secret(&kp.secret).expect("derive_kid secret");
        assert_eq!(derived_pub, derived_sec);

        for aead in [AeadAlgorithm::Aes256Gcm, AeadAlgorithm::ChaCha20Poly1305] {
            for kid_mode in [
                KidMode::Omit,
                KidMode::Derived,
                KidMode::Explicit(explicit_kid),
            ] {
                let wire = Envelope::seal_v2_with_rng(
                    policy,
                    &kp.public,
                    aead,
                    kid_mode,
                    EnvelopeOptions::default(),
                    plaintext,
                    aad,
                    &mut rng,
                )
                .expect("seal v2");

                let hdr = Envelope::inspect_detailed(&wire).expect("inspect v2");
                assert_eq!(hdr.version(), 2);
                assert_eq!(hdr.kem(), kem);
                assert_eq!(hdr.aead(), aead);
                assert_eq!(hdr.kem_ct_len(), kem.ciphertext_len());
                assert!(!hdr.is_stream());
                match kid_mode {
                    KidMode::Omit => {
                        assert_eq!(hdr.flags(), 0x00);
                        assert!(!hdr.has_kid());
                        assert_eq!(hdr.kid(), None);
                    }
                    KidMode::Derived => {
                        assert_eq!(hdr.flags(), 0x01);
                        assert!(hdr.has_kid());
                        assert_eq!(hdr.kid(), Some(&derived_pub));
                    }
                    KidMode::Explicit(id) => {
                        assert_eq!(hdr.flags(), 0x01);
                        assert!(hdr.has_kid());
                        assert_eq!(hdr.kid(), Some(&id));
                    }
                    _ => unreachable!(),
                }

                // Independent verification of wire layout, P, T, D(key/nonce/commit), and AEAD AAD.
                let kid_len = if hdr.has_kid() { KEY_ID_LEN } else { 0 };
                let enc_start = 11 + kid_len;
                let header_end = enc_start + kem.ciphertext_len();
                assert_eq!(&wire[0..4], b"QAEN");
                assert_eq!(wire[4], 0x02);
                assert_eq!(wire[5], hdr.flags());
                assert_eq!(u16::from_be_bytes([wire[6], wire[7]]), kem.wire_id());
                assert_eq!(wire[8], aead.wire_id());
                assert_eq!(
                    usize::from(u16::from_be_bytes([wire[9], wire[10]])),
                    kem.ciphertext_len()
                );

                let ss = kp
                    .secret
                    .decaps(policy, &wire[enc_start..header_end])
                    .expect("decaps");
                let pk_hash = Sha3_256::digest_chunks(&[
                    b"QAEN2/pk",
                    &kem.wire_id().to_be_bytes(),
                    kp.public.raw_bytes(),
                ]);
                let aad_len_be = (aad.len() as u64).to_be_bytes();
                let transcript = Sha3_256::digest_chunks(&[
                    b"QAEN2/ctx",
                    &wire[..header_end],
                    &pk_hash,
                    &aad_len_be,
                    aad,
                ]);
                let key: [u8; 32] = indep_derive(b"key", ss.expose_secret(), &transcript);
                let nonce: [u8; 12] = indep_derive(b"nonce", ss.expose_secret(), &transcript);
                let commit: [u8; 32] = indep_derive(b"commit", ss.expose_secret(), &transcript);
                assert_eq!(&wire[header_end..header_end + 32], &commit);

                let mut aead_aad = Vec::with_capacity(header_end + 64);
                aead_aad.extend_from_slice(&wire[..header_end]);
                aead_aad.extend_from_slice(&commit);
                aead_aad.extend_from_slice(&transcript);
                let payload = Payload {
                    msg: &wire[header_end + 32..],
                    aad: &aead_aad,
                };
                let indep_pt = match aead {
                    AeadAlgorithm::Aes256Gcm => {
                        Aes256Gcm::new(&key.into()).decrypt(&nonce.into(), payload)
                    }
                    AeadAlgorithm::ChaCha20Poly1305 => {
                        ChaCha20Poly1305::new(&key.into()).decrypt(&nonce.into(), payload)
                    }
                    _ => unreachable!(),
                }
                .expect("independent v2 AEAD decrypt");
                assert_eq!(indep_pt, plaintext);

                // Standard open and open_auto succeed.
                assert_eq!(
                    Envelope::open(policy, &kp.secret, &wire, aad).as_deref(),
                    Ok(&plaintext[..])
                );
                assert_eq!(
                    Envelope::open_auto(policy, &kp.secret, EnvelopeOptions::v2_only(), &wire, aad)
                        .as_deref(),
                    Ok(&plaintext[..])
                );
            }
        }
    }
}

#[test]
fn qaen_v2_tampering_and_framing_rejection() {
    let policy = SecurityPolicy::Permissive;
    let mut rng = DetRng::from_seed(b"v2-tamper");
    let kp = AgileKeyPair::generate_with_rng(policy, KemAlgorithm::XWing, &mut rng).expect("kp");
    let wire = Envelope::seal_v2_with_rng(
        policy,
        &kp.public,
        AeadAlgorithm::Aes256Gcm,
        KidMode::Derived,
        EnvelopeOptions::default(),
        b"secret-body",
        b"aad",
        &mut rng,
    )
    .expect("seal v2");

    // Flip kid, enc, commitment C, ciphertext body, and tag -> all must fail authentication.
    let enc_start = 11 + KEY_ID_LEN;
    let header_end = enc_start + KemAlgorithm::XWing.ciphertext_len();
    for pos in [11, enc_start, header_end, header_end + 32, wire.len() - 1] {
        let mut bad = wire.clone();
        bad[pos] ^= 0x01;
        assert_eq!(
            Envelope::open(policy, &kp.secret, &bad, b"aad"),
            Err(Error::AuthenticationFailed),
            "tamper at offset {pos} must fail"
        );
    }

    // Wrong AAD fails.
    assert_eq!(
        Envelope::open(policy, &kp.secret, &wire, b"wrong-aad"),
        Err(Error::AuthenticationFailed)
    );

    // Streaming flag bit (0x02) -> UnsupportedVersion.
    let mut stream_flagged = wire.clone();
    stream_flagged[5] |= 0x02;
    assert_eq!(
        Envelope::inspect(&stream_flagged),
        Err(Error::UnsupportedVersion)
    );
    assert_eq!(
        Envelope::open(policy, &kp.secret, &stream_flagged, b"aad"),
        Err(Error::UnsupportedVersion)
    );

    // Unknown reserved flag bits (0x04, 0x80) -> InvalidCiphertext.
    for bit in [0x04u8, 0x80] {
        let mut bad_flag = wire.clone();
        bad_flag[5] |= bit;
        assert_eq!(Envelope::inspect(&bad_flag), Err(Error::InvalidCiphertext));
    }

    // Non-canonical encLen rejected immediately even by inspect().
    let mut bad_len = wire.clone();
    let wrong_len = u16::try_from(KemAlgorithm::XWing.ciphertext_len()).expect("fits u16") - 1;
    bad_len[9..11].copy_from_slice(&wrong_len.to_be_bytes());
    assert_eq!(
        Envelope::inspect(&bad_len),
        Err(Error::InvalidLength {
            expected: KemAlgorithm::XWing.ciphertext_len(),
            actual: usize::from(wrong_len),
        })
    );

    // Truncated below minimum length -> InvalidCiphertext.
    assert_eq!(
        Envelope::inspect(&wire[..header_end + 32 + 15]),
        Err(Error::InvalidCiphertext)
    );
}

#[test]
fn envelope_options_enforced_before_randomness_and_decapsulation() {
    struct CountingFailRng(usize);
    impl CryptoRng for CountingFailRng {
        fn try_fill_bytes(&mut self, _dest: &mut [u8]) -> Result<()> {
            self.0 += 1;
            Err(Error::RngFailure)
        }
    }

    let policy = SecurityPolicy::CryptrecCategory3Plus;
    let mut rng = DetRng::from_seed(b"v2-options");
    let kp = AgileKeyPair::generate_with_rng(policy, KemAlgorithm::XWing, &mut rng).expect("kp");

    let env_v1 = Envelope::seal_with_rng(
        policy,
        &kp.public,
        AeadAlgorithm::Aes256Gcm,
        b"0123456789",
        b"aad-bytes",
        &mut rng,
    )
    .expect("v1");
    let env_v2_no_kid = Envelope::seal_v2_with_rng(
        policy,
        &kp.public,
        AeadAlgorithm::ChaCha20Poly1305,
        KidMode::Omit,
        EnvelopeOptions::default(),
        b"0123456789",
        b"aad-bytes",
        &mut rng,
    )
    .expect("v2 no kid");

    // Seal rejects disallowed options BEFORE touching RNG.
    let mut fail_rng = CountingFailRng(0);
    assert_eq!(
        Envelope::seal_v2_with_rng(
            policy,
            &kp.public,
            AeadAlgorithm::ChaCha20Poly1305,
            KidMode::Omit,
            EnvelopeOptions::new().with_allowed_aead(Some(AeadAlgorithm::Aes256Gcm)),
            b"hi",
            b"",
            &mut fail_rng,
        ),
        Err(Error::PolicyViolation)
    );
    assert_eq!(
        Envelope::seal_v2_with_rng(
            policy,
            &kp.public,
            AeadAlgorithm::Aes256Gcm,
            KidMode::Omit,
            EnvelopeOptions::new().with_require_kid(true),
            b"hi",
            b"",
            &mut fail_rng,
        ),
        Err(Error::PolicyViolation)
    );
    assert_eq!(
        Envelope::seal_v2_with_rng(
            policy,
            &kp.public,
            AeadAlgorithm::Aes256Gcm,
            KidMode::Omit,
            EnvelopeOptions::new().with_max_plaintext_len(4),
            b"12345",
            b"",
            &mut fail_rng,
        ),
        Err(Error::InvalidLength {
            expected: 4,
            actual: 5,
        })
    );
    assert_eq!(
        Envelope::seal_v2_with_rng(
            policy,
            &kp.public,
            AeadAlgorithm::Aes256Gcm,
            KidMode::Omit,
            EnvelopeOptions::new().with_max_aad_len(2),
            b"ok",
            b"abc",
            &mut fail_rng,
        ),
        Err(Error::ContextTooLong { max: 2, actual: 3 })
    );
    assert_eq!(fail_rng.0, 0, "RNG must not be called when options reject");

    // Open enforces version, AEAD, require_kid, max_plaintext_len, max_aad_len.
    assert_eq!(
        Envelope::open_auto(
            policy,
            &kp.secret,
            EnvelopeOptions::v2_only(),
            &env_v1,
            b"aad-bytes"
        ),
        Err(Error::PolicyViolation)
    );
    assert_eq!(
        Envelope::open_auto(
            policy,
            &kp.secret,
            EnvelopeOptions::new().with_allow_v2(false),
            &env_v2_no_kid,
            b"aad-bytes"
        ),
        Err(Error::PolicyViolation)
    );
    assert_eq!(
        Envelope::open_auto(
            policy,
            &kp.secret,
            EnvelopeOptions::new().with_allowed_aead(Some(AeadAlgorithm::Aes256Gcm)),
            &env_v2_no_kid,
            b"aad-bytes"
        ),
        Err(Error::PolicyViolation)
    );
    assert_eq!(
        Envelope::open_auto(
            policy,
            &kp.secret,
            EnvelopeOptions::new().with_require_kid(true),
            &env_v2_no_kid,
            b"aad-bytes"
        ),
        Err(Error::PolicyViolation)
    );
    assert_eq!(
        Envelope::open_auto(
            policy,
            &kp.secret,
            EnvelopeOptions::new().with_max_plaintext_len(9),
            &env_v2_no_kid,
            b"aad-bytes"
        ),
        Err(Error::InvalidLength {
            expected: 9,
            actual: 10,
        })
    );
    assert_eq!(
        Envelope::open_auto(
            policy,
            &kp.secret,
            EnvelopeOptions::new().with_max_aad_len(4),
            &env_v2_no_kid,
            b"aad-bytes"
        ),
        Err(Error::ContextTooLong { max: 4, actual: 9 })
    );
}

#[test]
fn kem_keyring_o1_kid_index_rejects_duplicates_and_never_falls_back() {
    let policy = SecurityPolicy::Permissive;
    let mut rng = DetRng::from_seed(b"v2-keyring-o1");

    // Insert 70 decoys (> DEFAULT_MAX_KEYRING_ATTEMPTS = 64), then target key at slot 70.
    let mut ring = KemKeyring::new();
    for _ in 0..70 {
        let decoy =
            AgileKeyPair::generate_with_rng(policy, KemAlgorithm::MlKem512, &mut rng).expect("dec");
        ring.try_add_with_derived_kid(decoy.secret).expect("add");
    }

    let target_kp =
        AgileKeyPair::generate_with_rng(policy, KemAlgorithm::MlKem512, &mut rng).expect("target");
    let target_raw = target_kp.secret.expose_raw_bytes().to_vec();
    let (slot, derived_kid) = ring
        .try_add_with_derived_kid(target_kp.secret)
        .expect("add target");
    assert_eq!(slot, 70);
    assert_eq!(ring.indexed_kid_count(), 71);

    // Duplicate (kem, kid) registration MUST be rejected BEFORE mutating the keyring.
    let dup_key =
        AgileSecretKey::from_raw(policy, KemAlgorithm::MlKem512, &target_raw).expect("clone");
    assert_eq!(
        ring.try_add_with_kid(dup_key, derived_kid),
        Err(Error::InvalidDecapsulationKey)
    );
    assert_eq!(ring.len(), 71);
    assert_eq!(ring.indexed_kid_count(), 71);

    // Same kid under a DIFFERENT KEM algorithm IS permitted.
    let xw_kp =
        AgileKeyPair::generate_with_rng(policy, KemAlgorithm::XWing, &mut rng).expect("xwing");
    ring.try_add_with_kid(xw_kp.secret, derived_kid)
        .expect("same kid different kem");

    // Seal with derived kid -> opens in 1 attempt despite being at slot 70 (> 64 linear cap)!
    let env_with_kid = Envelope::seal_v2_with_rng(
        policy,
        &target_kp.public,
        AeadAlgorithm::Aes256Gcm,
        KidMode::Derived,
        EnvelopeOptions::default(),
        b"indexed-lookup",
        b"aad",
        &mut rng,
    )
    .expect("seal");

    let (pt, meta) = ring
        .open_with_options(
            policy,
            EnvelopeOptions::v2_only().with_require_kid(true),
            &env_with_kid,
            b"aad",
        )
        .expect("o1 open");
    assert_eq!(pt, b"indexed-lookup");
    assert_eq!(meta.version(), 2);
    assert_eq!(meta.key_index(), 70);
    assert_eq!(meta.attempts(), 1);
    assert!(meta.has_kid());

    // OpenOutcome Debug must NOT leak raw kid hex/bytes.
    let debug_str = format!("{meta:?}");
    assert!(debug_str.contains("has_kid: true"));
    assert!(!debug_str.contains(&format!("{derived_kid:?}")));

    // Unknown kid MUST NOT fall back to linear scan even though the right key is in the ring.
    let unknown_kid: KeyId = [0xEE; KEY_ID_LEN];
    let env_unknown_kid = Envelope::seal_v2_with_rng(
        policy,
        &target_kp.public,
        AeadAlgorithm::Aes256Gcm,
        KidMode::Explicit(unknown_kid),
        EnvelopeOptions::default(),
        b"no-fallback",
        b"aad",
        &mut rng,
    )
    .expect("seal unknown kid");
    assert_eq!(
        ring.open_with_metadata(policy, &env_unknown_kid, b"aad"),
        Err(Error::AuthenticationFailed)
    );

    // Mismatched kid pointing to a DIFFERENT registered key MUST NOT fall back either.
    let decoy_kid = Envelope::derive_kid(
        &AgileKeyPair::generate_with_rng(policy, KemAlgorithm::MlKem512, &mut rng)
            .expect("tmp")
            .public,
    );
    let decoy_kp2 =
        AgileKeyPair::generate_with_rng(policy, KemAlgorithm::MlKem512, &mut rng).expect("d2");
    ring.try_add_with_kid(decoy_kp2.secret, decoy_kid)
        .expect("add decoy explicit");
    let env_wrong_kid = Envelope::seal_v2_with_rng(
        policy,
        &target_kp.public,
        AeadAlgorithm::Aes256Gcm,
        KidMode::Explicit(decoy_kid),
        EnvelopeOptions::default(),
        b"wrong-kid",
        b"aad",
        &mut rng,
    )
    .expect("seal wrong kid");
    assert_eq!(
        ring.open_with_metadata(policy, &env_wrong_kid, b"aad"),
        Err(Error::AuthenticationFailed)
    );

    // Without kid (KidMode::Omit), slot 70 is beyond DEFAULT_MAX_KEYRING_ATTEMPTS (64) -> fails.
    let env_no_kid = Envelope::seal_v2_with_rng(
        policy,
        &target_kp.public,
        AeadAlgorithm::Aes256Gcm,
        KidMode::Omit,
        EnvelopeOptions::default(),
        b"omit-kid",
        b"aad",
        &mut rng,
    )
    .expect("seal omit");
    assert_eq!(
        ring.open_with_metadata(policy, &env_no_kid, b"aad"),
        Err(Error::AuthenticationFailed)
    );

    // Budget = 0 refuses even indexed kid lookup.
    let mut zero_ring = KemKeyring::new().with_max_attempts_per_algorithm(0);
    let clone_for_zero =
        AgileSecretKey::from_raw(policy, KemAlgorithm::MlKem512, &target_raw).expect("clone");
    zero_ring
        .try_add_with_derived_kid(clone_for_zero)
        .expect("add zero ring");
    assert_eq!(
        zero_ring.open_with_metadata(policy, &env_with_kid, b"aad"),
        Err(Error::AuthenticationFailed)
    );

    // Boundary check: 64th key succeeds for Omit, 65th fails.
    let mut ring64 = KemKeyring::new();
    for _ in 0..(DEFAULT_MAX_KEYRING_ATTEMPTS - 1) {
        let d =
            AgileKeyPair::generate_with_rng(policy, KemAlgorithm::MlKem512, &mut rng).expect("d64");
        ring64.add_key(d.secret);
    }
    let key64 = AgileSecretKey::from_raw(policy, KemAlgorithm::MlKem512, &target_raw).expect("k64");
    ring64.add_key(key64);
    let (pt64, meta64) = ring64
        .open_with_metadata(policy, &env_no_kid, b"aad")
        .expect("64th key opens");
    assert_eq!(pt64, b"omit-kid");
    assert_eq!(meta64.attempts(), DEFAULT_MAX_KEYRING_ATTEMPTS);
    assert!(!meta64.has_kid());
}
