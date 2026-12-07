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
mod codec;
pub mod envelope;
pub mod keyring;
pub mod policy;
pub mod rfc9881;
pub mod rfc9909;
pub mod rfc9935;
pub mod signature_agility;

pub use agility::{AgileKeyPair, AgilePublicKey, AgileSecretKey};
pub use algorithm::{AeadAlgorithm, KemAlgorithm, SignatureAlgorithm};
pub use envelope::{Envelope, EnvelopeHeader};
pub use keyring::{
    DEFAULT_MAX_KEYRING_ATTEMPTS, KemKeyring, KeyringInsertOutcome, OpenOutcome, SignatureKeyring,
    VerifyOutcome,
};
pub use policy::SecurityPolicy;
pub use signature_agility::{
    AgileSignature, AgileSigningKey, AgileSigningKeyPair, AgileVerifyingKey,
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
