//! Frozen QAEN v1 wire specification, 4-KEM x 2-AEAD deterministic vectors, and error precedence.
//!
//! This test suite locks down QAEN v1 compatibility so that QAEN v2 additions cannot silently
//! alter v1 wire framing, KDF inputs, bound AAD construction, or validation error ordering.
#![allow(clippy::expect_used)]

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use quantaegis_core::{CryptoRng, Error, Result};
use quantaegis_sdk::{
    AeadAlgorithm, AgileKeyPair, AgileSecretKey, Envelope, KemAlgorithm, KemKeyring, SecurityPolicy,
};
use quantaegis_sha3::{Sha3_256, Shake128, Shake128Reader, Shake256};

/// Deterministic RNG backed by SHAKE128 for reproducible cross-version v1 KAT vectors.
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

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use core::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Pinned SHA3-256 digests of deterministic QAEN v1 envelopes for all 4 KEMs x 2 AEADs.
/// Any drift in v1 header bytes, KDF domain/layout, bound AAD framing, or AEAD output breaks this.
const V1_PINNED_DIGESTS: &[(KemAlgorithm, AeadAlgorithm, &str)] = &[
    (
        KemAlgorithm::MlKem512,
        AeadAlgorithm::Aes256Gcm,
        "3a918f565568249f931b4c09720cb6d4c480a8319884c05fe43551531e61b3c1",
    ),
    (
        KemAlgorithm::MlKem512,
        AeadAlgorithm::ChaCha20Poly1305,
        "36fbc70274e08e00fb1c95762b51402410fc0c1d680d0d45c320ef43b5becb73",
    ),
    (
        KemAlgorithm::MlKem768,
        AeadAlgorithm::Aes256Gcm,
        "5bab6419f64500d2fb2eaf64b0ddd799b350d391fae9ca79203a004008f87f39",
    ),
    (
        KemAlgorithm::MlKem768,
        AeadAlgorithm::ChaCha20Poly1305,
        "75643ead84345ceabebbef9899dc122b7f3b4bf2a12aeac692c92f80ab24c25d",
    ),
    (
        KemAlgorithm::MlKem1024,
        AeadAlgorithm::Aes256Gcm,
        "db32c82406486d60d7fb6ed754a1f20b39ff0d5dce61e311bbc9ce0e92c41751",
    ),
    (
        KemAlgorithm::MlKem1024,
        AeadAlgorithm::ChaCha20Poly1305,
        "4ba24d13ac3784c818367ca2c5237623a03fe7ae669f2af8501512a7001a6bca",
    ),
    (
        KemAlgorithm::XWing,
        AeadAlgorithm::Aes256Gcm,
        "a57f93f5f09a1f0c142710202ee29f4db3fd3b44674dfc114115e5edc82cfb3f",
    ),
    (
        KemAlgorithm::XWing,
        AeadAlgorithm::ChaCha20Poly1305,
        "06087fe3f2912d1a1461fe3b35852795e1a65fc29572d3406b1000201f2d7028",
    ),
];

#[test]
fn qaen_v1_all_4_kems_x_2_aeads_vectors_and_framing_are_frozen() {
    let policy = SecurityPolicy::Permissive;
    let plaintext = b"quantaegis-qaen-v1-frozen-payload";
    let aad = b"quantaegis-qaen-v1-frozen-aad";

    let mut mismatches = Vec::new();
    for &(kem, aead, expected_digest) in V1_PINNED_DIGESTS {
        let mut key_rng = DetRng::from_seed(format!("qaen-v1-key-{}", kem.name()).as_bytes());
        let mut seal_rng =
            DetRng::from_seed(format!("qaen-v1-seal-{}-{}", kem.name(), aead.name()).as_bytes());

        let kp = AgileKeyPair::generate_with_rng(policy, kem, &mut key_rng).expect("keygen");
        let wire = Envelope::seal_with_rng(policy, &kp.public, aead, plaintext, aad, &mut seal_rng)
            .expect("seal v1");

        // Exact v1 wire framing: "QAEN"(4) | 0x01(1) | kem(2 BE) | aead(1) | ctlen(2 BE) | ct | body | tag(16)
        let kem_ct_len = kem.ciphertext_len();
        let header_end = 10 + kem_ct_len;
        assert_eq!(&wire[0..4], b"QAEN");
        assert_eq!(wire[4], 0x01);
        assert_eq!(u16::from_be_bytes([wire[5], wire[6]]), kem.wire_id());
        assert_eq!(wire[7], aead.wire_id());
        assert_eq!(
            usize::from(u16::from_be_bytes([wire[8], wire[9]])),
            kem_ct_len
        );
        assert_eq!(wire.len(), header_end + plaintext.len() + 16);

        // Verify independent SHAKE256 KDF domain ("quantaegis-sdk-envelope-v1" || header || ss)
        // and independent AEAD decryption with bound AAD = header || u64be(len(aad)) || aad.
        let ss = kp
            .secret
            .decaps(policy, &wire[10..header_end])
            .expect("decaps");
        let mut xof = Shake256::new();
        xof.update(b"quantaegis-sdk-envelope-v1");
        xof.update(&wire[..header_end]);
        xof.update(ss.expose_secret());
        let mut reader = xof.finalize_xof();
        let mut key: [u8; 32] =
            core::array::from_fn(|i| ss.expose_secret()[i] ^ wire[i % header_end]);
        let mut nonce: [u8; 12] =
            core::array::from_fn(|i| ss.expose_secret()[i] ^ wire[i % header_end]);
        reader.squeeze(&mut key);
        reader.squeeze(&mut nonce);
        let mut bound_aad = Vec::with_capacity(header_end + 8 + aad.len());
        bound_aad.extend_from_slice(&wire[..header_end]);
        bound_aad.extend_from_slice(&(aad.len() as u64).to_be_bytes());
        bound_aad.extend_from_slice(aad);
        let payload = Payload {
            msg: &wire[header_end..],
            aad: &bound_aad,
        };
        let indep_pt = match aead {
            AeadAlgorithm::Aes256Gcm => Aes256Gcm::new(&key.into()).decrypt(&nonce.into(), payload),
            AeadAlgorithm::ChaCha20Poly1305 => {
                ChaCha20Poly1305::new(&key.into()).decrypt(&nonce.into(), payload)
            }
            _ => unreachable!("unsupported AEAD in frozen v1 table"),
        }
        .expect("independent v1 AEAD decrypt");
        assert_eq!(indep_pt, plaintext);

        // Verify inspect, open, open_with_keyring, and KemKeyring all succeed.
        let hdr = Envelope::inspect(&wire).expect("inspect v1");
        assert_eq!(hdr.version(), 1);
        assert_eq!(hdr.kem(), kem);
        assert_eq!(hdr.aead(), aead);
        assert_eq!(hdr.kem_ct_len(), kem_ct_len);

        assert_eq!(
            Envelope::open(policy, &kp.secret, &wire, aad).as_deref(),
            Ok(&plaintext[..])
        );
        assert_eq!(
            Envelope::open_with_keyring(policy, &[&kp.secret], &wire, aad).as_deref(),
            Ok(&plaintext[..])
        );

        let mut ring = KemKeyring::new();
        let slot = ring.add_key(kp.secret);
        let (opened, meta) = ring
            .open_with_metadata(policy, &wire, aad)
            .expect("keyring open v1");
        assert_eq!(opened, plaintext);
        assert_eq!(meta.kem(), kem);
        assert_eq!(meta.aead(), aead);
        assert_eq!(meta.key_index(), slot);
        assert_eq!(meta.attempts(), 1);

        let digest = hex(&Sha3_256::digest(&wire));
        if digest != expected_digest {
            mismatches.push(format!("({}, {}) => {digest}", kem.name(), aead.name()));
        }
    }
    assert!(mismatches.is_empty(), "digests:\n{}", mismatches.join("\n"));
}

#[test]
fn qaen_v1_header_and_policy_error_precedence() {
    let perm = SecurityPolicy::Permissive;
    let hybrid_only = SecurityPolicy::HybridRequired;
    let mut rng = DetRng::from_seed(b"qaen-v1-error-precedence");

    let kp512 = AgileKeyPair::generate_with_rng(perm, KemAlgorithm::MlKem512, &mut rng)
        .expect("ml-kem-512");
    let kp768 = AgileKeyPair::generate_with_rng(perm, KemAlgorithm::MlKem768, &mut rng)
        .expect("ml-kem-768");
    let kpxw =
        AgileKeyPair::generate_with_rng(perm, KemAlgorithm::XWing, &mut rng).expect("x-wing");

    let env512 = Envelope::seal_with_rng(
        perm,
        &kp512.public,
        AeadAlgorithm::Aes256Gcm,
        b"msg",
        b"aad",
        &mut rng,
    )
    .expect("seal 512");
    let env_xw = Envelope::seal_with_rng(
        perm,
        &kpxw.public,
        AeadAlgorithm::ChaCha20Poly1305,
        b"msg",
        b"aad",
        &mut rng,
    )
    .expect("seal xwing");

    // 1. Structural header errors precede policy and key checks.
    assert_eq!(
        Envelope::open(hybrid_only, &kp512.secret, b"short", b""),
        Err(Error::InvalidCiphertext)
    );
    // 5..25-byte frames with "QAEN" + unknown version still report InvalidCiphertext (v1 min 26B).
    assert_eq!(
        Envelope::inspect(b"QAEN\x99"),
        Err(Error::InvalidCiphertext)
    );
    let mut short_unknown_ver = [0u8; 25];
    short_unknown_ver[..5].copy_from_slice(b"QAEN\x99");
    assert_eq!(
        Envelope::inspect(&short_unknown_ver),
        Err(Error::InvalidCiphertext)
    );
    let mut min_unknown_ver = [0u8; 26];
    min_unknown_ver[..5].copy_from_slice(b"QAEN\x99");
    assert_eq!(
        Envelope::inspect(&min_unknown_ver),
        Err(Error::UnsupportedVersion)
    );
    let mut bad_magic = env512.clone();
    bad_magic[0] = b'X';
    assert_eq!(
        Envelope::open(hybrid_only, &kp512.secret, &bad_magic, b""),
        Err(Error::InvalidCiphertext)
    );
    for ver in [0x00u8, 0x03, 0xFF] {
        let mut bad_ver = env512.clone();
        bad_ver[4] = ver;
        assert_eq!(Envelope::inspect(&bad_ver), Err(Error::UnsupportedVersion));
        assert_eq!(
            Envelope::open(hybrid_only, &kp512.secret, &bad_ver, b""),
            Err(Error::UnsupportedVersion)
        );
    }
    let mut bad_kem = env512.clone();
    bad_kem[5] = 0xFE;
    assert_eq!(
        Envelope::open(hybrid_only, &kp512.secret, &bad_kem, b""),
        Err(Error::UnsupportedAlgorithm)
    );
    let mut bad_aead = env512;
    bad_aead[7] = 0xFE;
    assert_eq!(
        Envelope::open(hybrid_only, &kp512.secret, &bad_aead, b""),
        Err(Error::UnsupportedAlgorithm)
    );

    // 2. Policy violation on recipient secret precedes key algorithm mismatch.
    assert_eq!(
        Envelope::open(hybrid_only, &kp768.secret, &env_xw, b"aad"),
        Err(Error::PolicyViolation)
    );

    // 3. Authentication failure on wrong AAD.
    assert_eq!(
        Envelope::open(perm, &kpxw.secret, &env_xw, b"wrong"),
        Err(Error::AuthenticationFailed)
    );
}

#[test]
fn qaen_v1_key_length_and_budget_error_precedence() {
    let perm = SecurityPolicy::Permissive;
    let hybrid_only = SecurityPolicy::HybridRequired;
    let mut rng = DetRng::from_seed(b"qaen-v1-error-precedence-2");

    let kp512 = AgileKeyPair::generate_with_rng(perm, KemAlgorithm::MlKem512, &mut rng)
        .expect("ml-kem-512");
    let kp768 = AgileKeyPair::generate_with_rng(perm, KemAlgorithm::MlKem768, &mut rng)
        .expect("ml-kem-768");
    let kpxw =
        AgileKeyPair::generate_with_rng(perm, KemAlgorithm::XWing, &mut rng).expect("x-wing");

    let env_xw = Envelope::seal_with_rng(
        perm,
        &kpxw.public,
        AeadAlgorithm::ChaCha20Poly1305,
        b"msg",
        b"aad",
        &mut rng,
    )
    .expect("seal xwing");

    let mut bad_len_512 = Vec::new();
    bad_len_512.extend_from_slice(b"QAEN");
    bad_len_512.push(0x01);
    bad_len_512.extend_from_slice(&KemAlgorithm::MlKem512.wire_id().to_be_bytes());
    bad_len_512.push(AeadAlgorithm::Aes256Gcm.wire_id());
    bad_len_512.extend_from_slice(&16u16.to_be_bytes());
    bad_len_512.resize(10 + 16 + 16, 0xAA);

    // Policy violation on envelope KEM precedes key mismatch and kem_ct_len check.
    assert_eq!(
        Envelope::open(hybrid_only, &kpxw.secret, &bad_len_512, b""),
        Err(Error::PolicyViolation)
    );
    assert_eq!(
        Envelope::open_with_keyring(hybrid_only, &[&kpxw.secret], &bad_len_512, b""),
        Err(Error::PolicyViolation)
    );

    // Algorithm mismatch precedes InvalidLength in single-key Envelope::open.
    assert_eq!(
        Envelope::open(perm, &kp768.secret, &bad_len_512, b""),
        Err(Error::InvalidDecapsulationKey)
    );

    // Non-canonical kem_ct_len returns InvalidLength across open / open_with_keyring / KemKeyring.
    let expected_err = Error::InvalidLength {
        expected: KemAlgorithm::MlKem512.ciphertext_len(),
        actual: 16,
    };
    assert_eq!(
        Envelope::open(perm, &kp512.secret, &bad_len_512, b""),
        Err(expected_err)
    );
    assert_eq!(
        Envelope::open_with_keyring(perm, &[], &bad_len_512, b""),
        Err(expected_err)
    );
    let empty_ring = KemKeyring::new();
    assert_eq!(
        empty_ring.open_with_metadata(perm, &bad_len_512, b""),
        Err(expected_err)
    );

    // Zero attempt budget in KemKeyring refuses decryption without trying any key.
    let mut zero_budget_ring = KemKeyring::new().with_max_attempts_per_algorithm(0);
    let raw_xw = kpxw.secret.expose_raw_bytes().to_vec();
    zero_budget_ring
        .add_key(AgileSecretKey::from_raw(perm, KemAlgorithm::XWing, &raw_xw).expect("clone xw"));
    assert_eq!(
        zero_budget_ring.open_with_metadata(perm, &env_xw, b"aad"),
        Err(Error::AuthenticationFailed)
    );
}
