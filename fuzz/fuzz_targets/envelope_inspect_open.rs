#![no_main]

//! Envelope header parsing (`Envelope::inspect`) and decryption (`Envelope::open`,
//! `Envelope::open_with_keyring`) of untrusted envelopes with fixed recipient keys.

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use quantaegis_ml_kem::{ml_kem_512, ml_kem_768, ml_kem_1024};
use quantaegis_sdk::{AgileSecretKey, Envelope, KemAlgorithm, SecurityPolicy};

/// `Permissive` admits every KEM, so the policy never rejects a header before parsing.
const POLICY: SecurityPolicy = SecurityPolicy::Permissive;

const AAD: &[u8] = b"quantaegis-fuzz-aad";

/// One fixed, deterministic recipient key per supported KEM, so `open` reaches decapsulation,
/// key derivation and AEAD verification for every header the fuzzer produces.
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
        AgileSecretKey::from_raw(POLICY, KemAlgorithm::XWing, &[0x33u8; 32])
            .expect("fixed X-Wing key"),
    ]
});

fuzz_target!(|data: &[u8]| {
    let header = Envelope::inspect(data);

    // Every key, including those whose algorithm does not match the header (rejection path).
    for key in KEYS.iter() {
        let opened = Envelope::open(POLICY, key, data, AAD);
        if opened.is_ok() {
            // Anything `open` accepts must also have a well-formed header for that key.
            let header = header.as_ref().expect("open succeeded but inspect failed");
            assert_eq!(header.kem, key.algorithm());
        }
    }

    let keyring: Vec<&AgileSecretKey> = KEYS.iter().collect();
    let _ = Envelope::open_with_keyring(POLICY, &keyring, data, AAD);
});
