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
    /// Requested, declared, or encoded algorithm (or wire ID / OID) is not supported.
    UnsupportedAlgorithm,
    /// Wire format, envelope, or key container version is not supported.
    UnsupportedVersion,
    /// Authenticated decryption failed (invalid tag, wrong key, or tampered ciphertext/AAD).
    AuthenticationFailed,
    /// Authenticated encryption failed while sealing an envelope.
    EncryptionFailed,
    /// Domain-separation context string exceeded the maximum permitted length
    /// (255 bytes for ML-DSA, SLH-DSA and the composite signature schemes).
    ContextTooLong {
        /// Maximum permitted context length in bytes.
        max: usize,
        /// Actual provided context length in bytes.
        actual: usize,
    },
    /// A FIPS 140-3 pre-operational, conditional (CAST), or software integrity self-test failed.
    SelfTestFailed,
    /// A FIPS 140-3 pairwise consistency test (PCT) failed during key generation.
    PairwiseConsistencyFailed,
    /// An entropy source health check (e.g., SP 800-90B RCT/APT) failed.
    EntropyHealthCheckFailed,
    /// The cryptographic module is locked in its error state and refuses all cryptographic services.
    ModuleInErrorState,
    /// A DRBG instance reached its reseed interval or SP 800-90C output budget and must be reseeded.
    DrbgReseedRequired,
    /// A DRBG request violated SP 800-90A/90C bounds (e.g., insufficient entropy/nonce or excessive length).
    DrbgInvalidRequest,
    /// The requested operation is not an approved service in the active FIPS 140-3 mode.
    NonApprovedService,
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
            Self::UnsupportedAlgorithm => write!(f, "unsupported algorithm"),
            Self::UnsupportedVersion => write!(f, "unsupported format version"),
            Self::AuthenticationFailed => write!(f, "authentication failed"),
            Self::EncryptionFailed => write!(f, "encryption failed"),
            Self::ContextTooLong { max, actual } => {
                write!(
                    f,
                    "context string too long: at most {max} bytes allowed, got {actual}"
                )
            }
            Self::SelfTestFailed => write!(f, "cryptographic self-test failed"),
            Self::PairwiseConsistencyFailed => write!(f, "pairwise consistency test failed"),
            Self::EntropyHealthCheckFailed => write!(f, "entropy source health check failed"),
            Self::ModuleInErrorState => write!(f, "cryptographic module is in error state"),
            Self::DrbgReseedRequired => write!(f, "DRBG reseed required before further output"),
            Self::DrbgInvalidRequest => write!(f, "invalid DRBG request parameters"),
            Self::NonApprovedService => {
                write!(f, "service is not permitted in FIPS 140-3 approved mode")
            }
        }
    }
}

impl core::error::Error for Error {}
