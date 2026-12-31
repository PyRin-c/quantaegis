//! Commercial Migration & Crypto-Agility SDK (`quantaegis-sdk`).
//!
//! - **KEM agility** ([`algorithm`], [`agility`]): Raw and self-describing key formats for
//!   ML-KEM and X-Wing. Encapsulation returns an algorithm-specific raw ciphertext.
//! - **Compliance Policy Enforcement** ([`policy`]): Built-in guards for **NIST IR 8547 (Post-2030)**,
//!   **Japan CRYPTREC Category 3+**, and **Hybrid-Required** migration windows.
//! - **Envelope Encryption** ([`envelope`]): One-shot `seal` / `open` combining PQC/Hybrid KEM +
//!   domain-separated `SHAKE256` KDF + 256-bit AEAD (`AES-256-GCM` or `ChaCha20-Poly1305`), plus
//!   multi-key rotation (`open_with_keyring`).
//! - **RFC 9935, RFC 9881 & RFC 9909 Standard Key Formats** ([`rfc9935`], [`rfc9881`],
//!   [`rfc9909`]): DER & PEM encoding/decoding for ML-KEM, ML-DSA, and SLH-DSA
//!   `SubjectPublicKeyInfo` (SPKI) and `PKCS#8`.
//! - **Digital Signature Agility** ([`signature_agility`]): Self-describing `ML-DSA`, `SLH-DSA`,
//!   and hybrid `MLDSA65-Ed25519-SHA512` keys and signatures, raw format conversion, and
//!   zero-downtime verification with keyrings.

#![forbid(unsafe_code)]

pub mod agility;
pub mod algorithm;
#[cfg(feature = "cms")]
pub mod cms;
mod codec;
pub mod envelope;
#[cfg(feature = "hpke")]
pub mod hpke;
pub mod keyring;
pub mod policy;
pub mod rfc9881;
pub mod rfc9909;
pub mod rfc9935;
pub mod signature_agility;

pub use agility::{AgileKeyPair, AgilePublicKey, AgileSecretKey};
pub use algorithm::{AeadAlgorithm, KemAlgorithm, SignatureAlgorithm};
#[cfg(feature = "cms")]
pub use cms::{
    CmsAuthEnvelopedData, CmsContentAead, CmsDecryptOutcome, CmsInspection, CmsKeyWrap, CmsOptions,
    CmsRecipient, CmsRecipientId, CmsRecipientInspection, DEFAULT_MAX_CMS_PLAINTEXT_LEN,
    DEFAULT_MAX_CMS_RECIPIENTS, MAX_CMS_DER_LEN,
};
pub use envelope::{
    DEFAULT_MAX_STREAM_PLAINTEXT_LEN, Envelope, EnvelopeHeader, EnvelopeOptions,
    EnvelopeStreamOpener, EnvelopeStreamSealer, HARD_MAX_STREAM_PLAINTEXT_LEN, KEY_ID_LEN, KeyId,
    KidMode, OpenStreamOutcome, STREAM_CHUNK_LEN, STREAM_MAX_RECORD_WIRE_LEN,
    STREAM_RECORD_HEADER_LEN, STREAM_TAG_LEN, StreamOptions,
};
#[cfg(feature = "hpke")]
pub use hpke::{HpkeAead, HpkeBase, HpkeKdf, HpkeKem, HpkeSuite};
pub use keyring::{
    DEFAULT_MAX_KEYRING_ATTEMPTS, KemKeyring, KeyringInsertOutcome, OpenOutcome, SignatureKeyring,
    VerifyOutcome,
};
pub use policy::SecurityPolicy;
pub use signature_agility::{
    AgileSignature, AgileSignatureRef, AgileSigningKey, AgileSigningKeyPair, AgileVerifyingKey,
};

#[cfg(feature = "os-rng")]
use quantaegis_core::{CryptoRng, Error, Result};

/// Operating system CSPRNG adapter implementing [`quantaegis_core::CryptoRng`].
#[cfg(feature = "os-rng")]
pub(crate) struct OsRng;

#[cfg(feature = "os-rng")]
impl CryptoRng for OsRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
        getrandom::fill(dest).map_err(|_| Error::RngFailure)
    }
}

#[cfg(test)]
mod test_rng {
    use quantaegis_core::{CryptoRng, Result};
    use quantaegis_sha3::{Shake128, Shake128Reader};

    // Reproducible key fixtures for codec tests, including builds without os-rng.
    pub(crate) struct TestRng(Shake128Reader);

    impl TestRng {
        pub(crate) fn new() -> Self {
            Self(Shake128::new().finalize_xof())
        }
    }

    impl CryptoRng for TestRng {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
            self.0.squeeze(dest);
            Ok(())
        }
    }

    #[test]
    fn boxed_key_generation_propagates_partial_rng_failure() {
        use super::{
            AgileKeyPair, AgileSigningKeyPair, KemAlgorithm, SecurityPolicy, SignatureAlgorithm,
        };
        use quantaegis_core::Error;
        struct FailOn(usize);
        impl CryptoRng for FailOn {
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
                self.0 -= 1;
                let len = if self.0 == 0 {
                    dest.len() / 2
                } else {
                    dest.len()
                };
                dest[..len].fill(0x19);
                if self.0 == 0 {
                    Err(Error::RngFailure)
                } else {
                    Ok(())
                }
            }
        }
        let p = SecurityPolicy::Permissive;
        for alg in [
            KemAlgorithm::MlKem512,
            KemAlgorithm::MlKem768,
            KemAlgorithm::MlKem1024,
        ] {
            for fail_at in [1, 2] {
                assert_eq!(
                    AgileKeyPair::generate_with_rng(p, alg, &mut FailOn(fail_at)).err(),
                    Some(Error::RngFailure)
                );
            }
        }
        for alg in [
            SignatureAlgorithm::MlDsa44,
            SignatureAlgorithm::MlDsa65,
            SignatureAlgorithm::MlDsa87,
        ] {
            assert_eq!(
                AgileSigningKeyPair::generate_with_rng(p, alg, &mut FailOn(1)).err(),
                Some(Error::RngFailure)
            );
        }
    }
}
