//! Core abstractions and security primitives for the `quantaegis-*` Post-Quantum Cryptography workspace.
//!
//! # Security Guarantees & Design
//! - `#![no_std]` with zero external dependencies and no `alloc` requirement.
//! - `#![forbid(unsafe_code)]` across the entire crate.
//! - Constant-time comparison and selection utilities ([`ct`]).
//! - Automatic secret zeroization wrappers ([`zeroize`], [`secret`]) that redact secrets in `Debug`.
//! - Misuse-resistant [`kem::Kem`] and [`rng::CryptoRng`] trait abstractions.
//!
//! > **Warning**: Pre-release software that has not been independently audited; do not use it to
//! > protect production data. The project-wide maturity stage is tracked in one place:
//! > [SECURITY.md](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#maturity--production-readiness-status).

#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "std")]
extern crate std;

pub mod ct;
pub mod error;
pub mod kem;
pub mod rng;
pub mod secret;
pub mod signature;
pub mod zeroize;

pub use ct::Choice;
pub use error::{Error, Result};
pub use kem::Kem;
pub use rng::CryptoRng;
pub use secret::{SecretBytes, SharedSecret};
pub use signature::Signature;
pub use zeroize::Zeroize;
