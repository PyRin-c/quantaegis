//! Compatibility with archived v1 envelopes and rotation within one algorithm.
#![allow(clippy::expect_used)]

#[path = "fixtures/envelope_v1/mod.rs"]
mod v1;

use quantaegis_core::Error;
use quantaegis_sdk::{
    AeadAlgorithm, AgileSecretKey, AgileSigningKeyPair, AgileVerifyingKey, Envelope, KemAlgorithm,
    SecurityPolicy, SignatureAlgorithm,
};

const POLICY: SecurityPolicy = SecurityPolicy::HybridRequired;

#[test]
fn archived_envelopes_open_with_v1_recipient() {
    let key = AgileSecretKey::from_raw(POLICY, KemAlgorithm::XWing, v1::RECIPIENT).expect("key");
    for (bytes, aead) in [
        (v1::AES, AeadAlgorithm::Aes256Gcm),
        (v1::CHACHA, AeadAlgorithm::ChaCha20Poly1305),
    ] {
        let header = Envelope::inspect(bytes).expect("v1 header");
        assert_eq!(
            (
                header.version(),
                header.kem(),
                header.aead(),
                header.kem_ct_len()
            ),
            (1, KemAlgorithm::XWing, aead, 1120)
        );
        assert_eq!(
            Envelope::open(POLICY, &key, bytes, v1::AAD).as_deref(),
            Ok(v1::PLAINTEXT)
        );
    }
}

#[test]
fn open_tries_next_key_of_same_algorithm() {
    let old =
        AgileSecretKey::from_raw(POLICY, KemAlgorithm::XWing, v1::RECIPIENT).expect("old key");
    let new = AgileSecretKey::from_raw(POLICY, KemAlgorithm::XWing, &[0x33; 32]).expect("new key");
    for keys in [[&new, &old], [&old, &new]] {
        assert_eq!(
            Envelope::open_with_keyring(POLICY, &keys, v1::AES, v1::AAD).as_deref(),
            Ok(v1::PLAINTEXT)
        );
    }
    for keys in [&[&new][..], &[]] {
        assert_eq!(
            Envelope::open_with_keyring(POLICY, keys, v1::AES, v1::AAD),
            Err(Error::AuthenticationFailed)
        );
    }
}

#[test]
fn verify_tries_next_key_of_same_algorithm() {
    let alg = SignatureAlgorithm::MlDsa65;
    let policy = SecurityPolicy::CryptrecCategory3Plus;
    let old = AgileSigningKeyPair::generate(policy, alg).expect("old key");
    let new = AgileSigningKeyPair::generate(policy, alg).expect("new key");
    let sig = old
        .signing
        .sign(policy, b"release", b"rotation")
        .expect("sign");
    let verify = |keys: &[&AgileVerifyingKey]| {
        AgileVerifyingKey::verify_with_keyring(policy, keys, b"release", b"rotation", &sig)
    };
    assert_eq!(verify(&[&new.verifying, &old.verifying]), Ok(alg));
    assert_eq!(verify(&[&old.verifying, &new.verifying]), Ok(alg));
    assert_eq!(verify(&[&new.verifying]), Err(Error::InvalidSignature));
    assert_eq!(verify(&[]), Err(Error::InvalidSignature));
}
