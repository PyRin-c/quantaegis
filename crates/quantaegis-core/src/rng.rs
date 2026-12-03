//! Cryptographically secure random number generator abstraction.

use crate::error::Result;

/// Marker and interface for cryptographically secure pseudorandom number generators (CSPRNGs).
///
/// Implementors MUST guarantee cryptographic unpredictability (e.g., backed by OS CSPRNG such as
/// `getrandom`). Non-cryptographic PRNGs MUST NOT implement this trait in production code.
pub trait CryptoRng {
    /// Fills `dest` with cryptographically secure random bytes.
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()>;
}
