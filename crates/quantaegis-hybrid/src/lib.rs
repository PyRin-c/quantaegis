//! Hybrid Post-Quantum / Classical KEMs and Composite Digital Signatures (`quantaegis-hybrid`).
//!
//! Provides two IETF-aligned defense-in-depth hybrid constructions:
//! - **[`XWing`]** (`draft-connolly-cfrg-xwing-kem-11`): Hybrid KEM combining **FIPS 203 ML-KEM-768**
//!   with **RFC 7748 X25519** via a domain-separated **SHA3-256** combiner.
//! - **[`MlDsa65Ed25519`]** (**RFC 10073** / `draft-ietf-lamps-pq-composite-sigs-19`,
//!   `id-MLDSA65-Ed25519-SHA512`, label `COMPSIG-MLDSA65-Ed25519-SHA512`):
//!   Hybrid signature combining **FIPS 204 ML-DSA-65** with **RFC 8032 Ed25519** via **SHA-512**
//!   pre-hashing and strict AND-gate verification.
//!
//! # Security Properties
//! - Both schemes remain secure as long as **either** the post-quantum **or** classical primitive holds.
//! - `#![no_std]` (no `alloc` required) and `#![forbid(unsafe_code)]`.
//! - Automatic secret zeroization on drop and redacted `Debug` formatting.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "std")]
extern crate std;

pub mod mldsa65_ed25519;
pub mod xwing;

pub use mldsa65_ed25519::MlDsa65Ed25519;
pub use xwing::XWing;
