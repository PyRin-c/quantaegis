#![no_main]

//! Envelope header parsing (`Envelope::inspect`) and decryption (`Envelope::open`,
//! `Envelope::open_with_keyring`) of untrusted envelopes with fixed recipient keys.

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use quantaegis_ml_kem::{ml_kem_512, ml_kem_768, ml_kem_1024};
use quantaegis_sdk::{
    AgileSecretKey, Envelope, EnvelopeOptions, EnvelopeStreamOpener, KemAlgorithm, KemKeyring,
    SecurityPolicy, StreamOptions,
};

#[path = "../../crates/quantaegis-sdk/tests/fixtures/envelope_v1/mod.rs"]
mod v1;

/// `Permissive` admits every KEM, so the policy never rejects a header before parsing.
const POLICY: SecurityPolicy = SecurityPolicy::Permissive;

/// One fixed, deterministic recipient key per supported KEM, so `open` reaches decapsulation,
/// key derivation, v2 commitment verification, and AEAD verification for every header the fuzzer produces.
static KEYS: LazyLock<Vec<AgileSecretKey>> = LazyLock::new(|| {
    let (d, z) = ([0x11u8; 32], [0x22u8; 32]);
    let (_, dk512) = ml_kem_512::hazmat::keygen_internal(&d, &z);
    let (_, dk768) = ml_kem_768::hazmat::keygen_internal(&d, &z);
    let (_, dk1024) = ml_kem_1024::hazmat::keygen_internal(&d, &z);
    vec![
        AgileSecretKey::from_raw(POLICY, KemAlgorithm::MlKem512, dk512.expose_bytes())
            .expect("fixed ML-KEM-512 key"),
        AgileSecretKey::from_raw(POLICY, KemAlgorithm::MlKem768, dk768.expose_bytes())
            .expect("fixed ML-KEM-768 key"),
        AgileSecretKey::from_raw(POLICY, KemAlgorithm::MlKem1024, dk1024.expose_bytes())
            .expect("fixed ML-KEM-1024 key"),
        AgileSecretKey::from_raw(POLICY, KemAlgorithm::XWing, v1::RECIPIENT)
            .expect("fixed X-Wing key"),
    ]
});

static INDEXED_RING: LazyLock<KemKeyring> = LazyLock::new(|| {
    let mut ring = KemKeyring::new();
    for key in KEYS.iter() {
        let cloned = AgileSecretKey::from_raw(POLICY, key.algorithm(), key.expose_raw_bytes())
            .expect("clone fixed key");
        ring.try_add_with_derived_kid(cloned)
            .expect("index fixed key");
    }
    ring
});

fuzz_target!(|data: &[u8]| {
    let header = Envelope::inspect_detailed(data);
    let mut plaintext = None;

    // Every key, including those whose algorithm does not match the header (rejection path).
    for key in KEYS.iter() {
        if let Ok(pt) = Envelope::open(POLICY, key, data, v1::AAD) {
            // Anything `open` accepts must also have a well-formed header for that key.
            let header = header.as_ref().expect("open succeeded but inspect failed");
            assert_eq!(header.kem(), key.algorithm());
            let mut tampered = data.to_vec();
            *tampered.last_mut().expect("authenticated tag") ^= 1;
            assert!(Envelope::open(POLICY, key, &tampered, v1::AAD).is_err());
            assert!(
                plaintext.replace(pt).is_none(),
                "multiple recipient keys accepted"
            );
        }
    }

    let keyring: Vec<&AgileSecretKey> = KEYS.iter().collect();
    if data == v1::AES || data == v1::CHACHA {
        assert_eq!(plaintext.as_deref(), Some(v1::PLAINTEXT));
    }
    assert_eq!(
        Envelope::open_with_keyring(POLICY, &keyring, data, v1::AAD).ok(),
        plaintext
    );

    // Exercise indexed KemKeyring + EnvelopeOptions (including v2_only and require_kid).
    let ring_res = INDEXED_RING.open_with_options(POLICY, EnvelopeOptions::default(), data, v1::AAD);
    if let Ok((ref pt, meta)) = ring_res {
        let hdr = header.as_ref().expect("ring open succeeded without header");
        assert_eq!(meta.version(), hdr.version());
        assert_eq!(meta.has_kid(), hdr.has_kid());
        assert_eq!(Some(pt.as_slice()), plaintext.as_deref());
    }
    let _ = INDEXED_RING.open_with_options(
        POLICY,
        EnvelopeOptions::v2_only().with_require_kid(true),
        data,
        v1::AAD,
    );

    // Exercise QAEN v2 streaming prefix inspection and incremental opener on untrusted input.
    let _ = Envelope::inspect_stream_header(data);
    if let Ok(Some(prefix_len)) = Envelope::stream_prefix_len(data)
        && data.len() >= prefix_len
    {
        let (prefix, body) = data.split_at(prefix_len);
        if let Ok(mut opener) = EnvelopeStreamOpener::new_with_keyring(
            POLICY,
            &INDEXED_RING,
            StreamOptions::new().with_max_total_plaintext_len(4 * 1024 * 1024),
            prefix,
            v1::AAD,
        ) {
            let _ = opener.push(body);
            let _ = opener.finish();
        }
    }
});
