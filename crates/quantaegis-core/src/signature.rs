//! Digital Signature trait abstraction.
//!
//! Designed to support pure post-quantum signatures (e.g., FIPS 204 ML-DSA, FIPS 205 SLH-DSA)
//! and composite/hybrid signatures behind a uniform, context-aware interface.

use crate::error::Result;
use crate::rng::CryptoRng;

/// Uniform interface for post-quantum Digital Signature Schemes.
///
/// # Secret-Output Staging Note
/// Returning secret signing keys by value (`-> Result<...>`) in safe Rust can leave an unzeroized
/// copy in a callee's return staging slot when moved into the caller's return place.
/// Zeroization-critical callers (including `quantaegis-fips`) should prefer concrete in-place
/// `keygen_into` (and `sign_into` for direct buffer output) methods where provided by the
/// parameter set.
pub trait Signature {
    /// Public verifying key type.
    type VerifyingKey;
    /// Private signing key type (must zeroize on drop).
    type SigningKey;
    /// Signature type.
    type Sig;

    /// Generates a fresh `(VerifyingKey, SigningKey)` key pair using `rng`.
    ///
    /// For zeroization-critical callers avoiding safe-Rust return-slot staging copies of the
    /// signing key, prefer the concrete parameter set's `keygen_into` method.
    fn keygen<R: CryptoRng + ?Sized>(rng: &mut R)
    -> Result<(Self::VerifyingKey, Self::SigningKey)>;

    /// Signs `msg` with optional domain-separation context string `ctx` (at most 255 bytes in
    /// FIPS 204/205) using fresh randomness from `rng` (hedged mode).
    ///
    /// Callers writing directly into a caller-owned byte buffer can prefer the concrete signing
    /// key's `sign_into` method where available.
    fn sign<R: CryptoRng + ?Sized>(
        sk: &Self::SigningKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut R,
    ) -> Result<Self::Sig>;

    /// Verifies `sig` over `msg` and `ctx` using `vk`.
    fn verify(vk: &Self::VerifyingKey, msg: &[u8], ctx: &[u8], sig: &Self::Sig) -> Result<()>;
}
