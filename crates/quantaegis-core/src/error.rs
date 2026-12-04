//! Structured error types shared across the `quantaegis-*` workspace.

use core::fmt;

/// Result alias using [`Error`].
pub type Result<T> = core::result::Result<T, Error>;

/// Cryptographic and validation error conditions.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// Input byte slice had an unexpected length for the target key, ciphertext, or signature.
    InvalidLength {
        /// Expected exact byte length.
        expected: usize,
        /// Actual provided byte length.
        actual: usize,
    },
    /// Encapsulation (public) key failed specification validation (e.g., modulus check in FIPS 203).
    InvalidEncapsulationKey,
    /// Decapsulation (private) key failed integrity checks (e.g., hash check in FIPS 203).
    InvalidDecapsulationKey,
    /// Ciphertext was malformed or failed structural checks.
    InvalidCiphertext,
    /// Verification (public) key failed specification validation.
    InvalidVerifyingKey,
    /// Signing (private) key failed specification validation or integrity checks.
    InvalidSigningKey,
    /// Digital signature was malformed or failed verification.
    InvalidSignature,
    /// Cryptographic random number generator failed.
    RngFailure,
    /// Requested algorithm or parameter set violates the active security policy.
    PolicyViolation,
    /// Domain-separation context string exceeded the maximum permitted length
    /// (255 bytes for ML-DSA, SLH-DSA and the composite signature schemes).
    ContextTooLong {
        /// Maximum permitted context length in bytes.
        max: usize,
        /// Actual provided context length in bytes.
        actual: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(f, "invalid byte length: expected {expected}, got {actual}")
            }
            Self::InvalidEncapsulationKey => write!(f, "invalid encapsulation key"),
            Self::InvalidDecapsulationKey => write!(f, "invalid decapsulation key"),
            Self::InvalidCiphertext => write!(f, "invalid ciphertext"),
            Self::InvalidVerifyingKey => write!(f, "invalid verifying key"),
            Self::InvalidSigningKey => write!(f, "invalid signing key"),
            Self::InvalidSignature => write!(f, "invalid signature"),
            Self::RngFailure => write!(f, "cryptographic RNG failure"),
            Self::PolicyViolation => write!(f, "algorithm violates active security policy"),
            Self::ContextTooLong { max, actual } => {
                write!(
                    f,
                    "context string too long: at most {max} bytes allowed, got {actual}"
                )
            }
        }
    }
}

impl core::error::Error for Error {}
