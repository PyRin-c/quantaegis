//! Key Encapsulation Mechanism (KEM) trait abstraction.
//!
//! Designed to support both pure post-quantum KEMs (e.g., FIPS 203 ML-KEM) and hybrid KEMs
//! (e.g., `X25519MLKEM768`) behind a uniform, crypto-agile interface.

use crate::error::Result;
use crate::rng::CryptoRng;

/// Uniform interface for Key Encapsulation Mechanisms (KEMs).
pub trait Kem {
    /// Public encapsulation key type.
    type EncapsulationKey;
    /// Private decapsulation key type (must zeroize on drop).
    type DecapsulationKey;
    /// Encapsulated ciphertext type.
    type Ciphertext;
    /// Established shared secret type (must zeroize on drop).
    type SharedSecret;

    /// Generates a fresh `(EncapsulationKey, DecapsulationKey)` key pair using `rng`.
    fn keygen<R: CryptoRng + ?Sized>(
        rng: &mut R,
    ) -> Result<(Self::EncapsulationKey, Self::DecapsulationKey)>;

    /// Encapsulates a fresh shared secret to `ek` using randomness from `rng`.
    fn encaps<R: CryptoRng + ?Sized>(
        ek: &Self::EncapsulationKey,
        rng: &mut R,
    ) -> Result<(Self::Ciphertext, Self::SharedSecret)>;

    /// Decapsulates `ct` using `dk`.
    ///
    /// For IND-CCA2 KEMs such as ML-KEM, decapsulation of a valid-length but tampered ciphertext
    /// succeeds via constant-time implicit rejection rather than returning an error.
    fn decaps(dk: &Self::DecapsulationKey, ct: &Self::Ciphertext) -> Result<Self::SharedSecret>;
}
