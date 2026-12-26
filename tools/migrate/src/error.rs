//! Structured error type for `quantaegis-migrate`.
//!
//! Errors carry descriptive, non-sensitive diagnostic messages and never echo raw key material.

use std::fmt;

/// Result alias for `quantaegis-migrate`.
pub type Result<T> = std::result::Result<T, MigrateError>;

/// Top-level error categories mapped cleanly to deterministic CLI exit codes.
#[derive(Debug)]
pub enum MigrateError {
    /// Invalid CLI arguments or usage error (exit code 3).
    InvalidArgs(String),
    /// Input size limit exceeded, malformed PEM/DER, or invalid syntax (exit code 3).
    InvalidInput(String),
    /// A secret/private key block was passed to a public-only audit command (exit code 3).
    PrivateKeyRejected,
    /// File system I/O error or no-clobber destination collision (exit code 3).
    Io(String),
    /// Network / TLS transport failure (maps to target-level `UNKNOWN` in batch mode, exit code 2).
    Network(String),
    /// Cryptographic / SDK operation failure.
    Crypto(String),
}

impl MigrateError {
    /// Deterministic exit code for top-level CLI errors.
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Network(_) => 2,
            Self::InvalidArgs(_)
            | Self::InvalidInput(_)
            | Self::PrivateKeyRejected
            | Self::Io(_)
            | Self::Crypto(_) => 3,
        }
    }
}

impl fmt::Display for MigrateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgs(msg) => write!(f, "invalid arguments: {msg}"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::PrivateKeyRejected => write!(
                f,
                "private key material rejected: audit commands inspect public certificates and keys only"
            ),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
            Self::Network(msg) => write!(f, "network/TLS error: {msg}"),
            Self::Crypto(msg) => write!(f, "cryptographic error: {msg}"),
        }
    }
}

impl std::error::Error for MigrateError {}

impl From<std::io::Error> for MigrateError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

impl From<quantaegis_core::Error> for MigrateError {
    fn from(err: quantaegis_core::Error) -> Self {
        Self::Crypto(err.to_string())
    }
}
