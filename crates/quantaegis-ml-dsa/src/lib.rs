//! Pure-Rust, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-external-dependency implementation of
//! **NIST FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA)**.
//!
//! Supports all three FIPS 204 parameter sets:
//! - [`MlDsa44`] (NIST Security Category 2 — `pk = 1,312 B`, `sk = 2,560 B`, `sig = 2,420 B`)
//! - [`MlDsa65`] (NIST Security Category 3 — `pk = 1,952 B`, `sk = 4,032 B`, `sig = 3,309 B`)
//! - [`MlDsa87`] (NIST Security Category 5 — `pk = 2,592 B`, `sk = 4,896 B`, `sig = 4,627 B`)
//!
//! # Features & Standards Alignment
//! - **Pure ML-DSA** (FIPS 204 Algorithms 1–3) with optional domain-separation context strings
//!   `ctx` (`|ctx| <= 255` bytes).
//! - **Hedged signing** (recommended default via [`quantaegis_core::Signature::sign`]) and
//!   **deterministic signing** (`rnd = [0; 32]` via `sign_deterministic`).
//! - **External-mu signing & verification** (RFC 9881 / FIPS 204 / `hazmat`) for
//!   streaming or HSM pre-hashed workflows.
//! - **Constant-time, division-free** `Z_8380417` arithmetic and decomposition; secret
//!   keys zeroize automatically on drop and redact in `Debug`.
//!
//! > **Warning**: Early-stage implementation (`Stage 2: hardened`, not yet independently audited
//! > for production use).

#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "std")]
extern crate std;

mod field;
mod mldsa;
mod ntt;
mod packing;
pub mod params;
mod poly;
mod rounding;
mod sampling;

pub use params::{MAX_CTX_LEN, MU_LEN, RND_LEN, SEED_LEN};

use core::fmt;
use quantaegis_core::{
    CryptoRng, Error, Result, SecretBytes, Signature as SignatureTrait, Zeroize,
};

/// Defines a concrete FIPS 204 ML-DSA parameter set module and marker struct.
macro_rules! define_ml_dsa_variant {
    (
        mod_name: $mod_name:ident,
        struct_name: $struct_name:ident,
        params_mod: $params_mod:ident,
        doc_name: $doc_name:literal,
        sec_cat: $sec_cat:literal
    ) => {
        /// Typed keys, signatures, and constants for
        #[doc = concat!("**", $doc_name, "** (NIST Security Category ", $sec_cat, ").")]
        pub mod $mod_name {
            use super::*;
            use crate::params::$params_mod as P;

            /// Public verifying key size in bytes.
            pub const PK_LEN: usize = P::PK_LEN;
            /// Expanded private signing key size in bytes.
            pub const SK_LEN: usize = P::SK_LEN;
            /// Signature size in bytes.
            pub const SIG_LEN: usize = P::SIG_LEN;
            /// Key generation seed `xi` size in bytes (`32`).
            pub const SEED_LEN: usize = crate::params::SEED_LEN;

            /// Public verifying key for
            #[doc = concat!($doc_name, ".")]
            #[derive(Clone, Eq, PartialEq)]
            pub struct VerifyingKey {
                bytes: [u8; PK_LEN],
            }

            impl VerifyingKey {
                /// Parses a verifying key from its exact byte encoding.
                pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
                    if bytes.len() != PK_LEN {
                        return Err(Error::InvalidLength {
                            expected: PK_LEN,
                            actual: bytes.len(),
                        });
                    }
                    let mut arr = [0u8; PK_LEN];
                    arr.copy_from_slice(bytes);
                    Ok(Self { bytes: arr })
                }

                /// Constructs a verifying key from a fixed-size byte array.
                #[inline]
                pub const fn from_array(bytes: [u8; PK_LEN]) -> Self {
                    Self { bytes }
                }

                /// Returns the canonical byte representation of the verifying key.
                #[inline]
                pub const fn as_bytes(&self) -> &[u8; PK_LEN] {
                    &self.bytes
                }

                /// Returns the 64-byte FIPS 204 public key hash `tr = SHAKE256(pk, 64)`.
                pub fn tr(&self) -> [u8; 64] {
                    crate::mldsa::compute_tr(&self.bytes)
                }

                /// Verifies `sig` over `msg` and domain-separation context `ctx` (`|ctx| <= 255`).
                pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<()> {
                    let tr = self.tr();
                    let mu = crate::mldsa::compute_pure_mu(&tr, msg, ctx)?;
                    crate::mldsa::verify_mu_internal::<
                        { P::K },
                        { P::L },
                        { P::TAU },
                        { P::BETA },
                        { P::GAMMA1 },
                        { P::GAMMA2 },
                        { P::OMEGA },
                        { P::C_TILDE_LEN },
                        { P::W1_LEN },
                        PK_LEN,
                        SIG_LEN,
                    >(&self.bytes, &mu, &sig.bytes)
                }
            }

            impl fmt::Debug for VerifyingKey {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    write!(f, "{}::VerifyingKey([{} bytes])", $doc_name, PK_LEN)
                }
            }

            /// Private signing key for
            #[doc = concat!($doc_name, " (automatically zeroized on drop, redacted in `Debug`).")]
            pub struct SigningKey {
                bytes: SecretBytes<SK_LEN>,
            }

            impl SigningKey {
                /// Parses and validates an expanded FIPS 204 signing key.
                ///
                /// Validates that secret polynomial vectors `s1` and `s2` decode within `[−η, η]`.
                pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
                    if bytes.len() != SK_LEN {
                        return Err(Error::InvalidLength {
                            expected: SK_LEN,
                            actual: bytes.len(),
                        });
                    }
                    let mut arr = [0u8; SK_LEN];
                    arr.copy_from_slice(bytes);
                    let res =
                        crate::mldsa::validate_sk::<{ P::K }, { P::L }, { P::ETA }, SK_LEN>(&arr);
                    if let Err(e) = res {
                        arr.zeroize();
                        return Err(e);
                    }
                    let secret = SecretBytes::new(arr);
                    arr.zeroize();
                    Ok(Self { bytes: secret })
                }

                /// Exposes the raw expanded signing key bytes (handle with extreme care!).
                #[inline]
                pub fn expose_bytes(&self) -> &[u8; SK_LEN] {
                    self.bytes.expose_secret()
                }

                /// Returns the 64-byte public key hash `tr` stored inside this signing key.
                pub fn tr(&self) -> [u8; 64] {
                    crate::mldsa::sk_tr(self.bytes.expose_secret())
                }

                /// Signs `msg` with context `ctx` using fresh OS/CSPRNG randomness (hedged mode,
                /// FIPS 204 Algorithm 2).
                pub fn sign<R: CryptoRng + ?Sized>(
                    &self,
                    msg: &[u8],
                    ctx: &[u8],
                    rng: &mut R,
                ) -> Result<Signature> {
                    let mut rnd = [0u8; RND_LEN];
                    rng.try_fill_bytes(&mut rnd)?;
                    let tr = self.tr();
                    let mu = crate::mldsa::compute_pure_mu(&tr, msg, ctx)?;
                    let sig_res = crate::mldsa::sign_mu_internal::<
                        { P::K },
                        { P::L },
                        { P::ETA },
                        { P::TAU },
                        { P::BETA },
                        { P::GAMMA1 },
                        { P::GAMMA2 },
                        { P::OMEGA },
                        { P::C_TILDE_LEN },
                        { P::W1_LEN },
                        SK_LEN,
                        SIG_LEN,
                    >(self.bytes.expose_secret(), &mu, &rnd);
                    rnd.zeroize();
                    Ok(Signature { bytes: sig_res? })
                }

                /// Signs `msg` with context `ctx` in deterministic mode (`rnd = [0; 32]`, FIPS 204).
                pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<Signature> {
                    let rnd = [0u8; RND_LEN];
                    let tr = self.tr();
                    let mu = crate::mldsa::compute_pure_mu(&tr, msg, ctx)?;
                    let bytes = crate::mldsa::sign_mu_internal::<
                        { P::K },
                        { P::L },
                        { P::ETA },
                        { P::TAU },
                        { P::BETA },
                        { P::GAMMA1 },
                        { P::GAMMA2 },
                        { P::OMEGA },
                        { P::C_TILDE_LEN },
                        { P::W1_LEN },
                        SK_LEN,
                        SIG_LEN,
                    >(self.bytes.expose_secret(), &mu, &rnd)?;
                    Ok(Signature { bytes })
                }
            }

            impl Zeroize for SigningKey {
                #[inline]
                fn zeroize(&mut self) {
                    self.bytes.zeroize();
                }
            }

            impl fmt::Debug for SigningKey {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    write!(f, "{}::SigningKey([REDACTED])", $doc_name)
                }
            }

            /// Digital signature for
            #[doc = concat!($doc_name, ".")]
            #[derive(Clone, Eq, PartialEq)]
            pub struct Signature {
                bytes: [u8; SIG_LEN],
            }

            impl Signature {
                /// Parses a signature from its exact byte encoding.
                pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
                    if bytes.len() != SIG_LEN {
                        return Err(Error::InvalidLength {
                            expected: SIG_LEN,
                            actual: bytes.len(),
                        });
                    }
                    let mut arr = [0u8; SIG_LEN];
                    arr.copy_from_slice(bytes);
                    Ok(Self { bytes: arr })
                }

                /// Constructs a signature from a fixed-size byte array.
                #[inline]
                pub const fn from_array(bytes: [u8; SIG_LEN]) -> Self {
                    Self { bytes }
                }

                /// Returns the canonical byte representation of the signature.
                #[inline]
                pub const fn as_bytes(&self) -> &[u8; SIG_LEN] {
                    &self.bytes
                }
            }

            impl fmt::Debug for Signature {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    write!(f, "{}::Signature([{} bytes])", $doc_name, SIG_LEN)
                }
            }

            /// Low-level deterministic and internal FIPS 204 interfaces for KAT testing and
            /// RFC 9881 External-mu workflows.
            pub mod hazmat {
                use super::*;

                /// FIPS 204 Algorithm 6: `ML-DSA.KeyGen_internal(xi)`.
                pub fn keygen_internal(xi: &[u8; SEED_LEN]) -> (VerifyingKey, SigningKey) {
                    let (pk_bytes, mut sk_bytes) = crate::mldsa::keygen_internal::<
                        { P::K },
                        { P::L },
                        { P::ETA },
                        PK_LEN,
                        SK_LEN,
                    >(xi);
                    let sk = SigningKey {
                        bytes: SecretBytes::new(sk_bytes),
                    };
                    sk_bytes.zeroize();
                    (VerifyingKey { bytes: pk_bytes }, sk)
                }

                /// FIPS 204 Algorithm 7: `ML-DSA.Sign_internal(sk, M', rnd)`.
                pub fn sign_internal(
                    sk: &SigningKey,
                    msg_prime: &[u8],
                    rnd: &[u8; RND_LEN],
                ) -> Result<Signature> {
                    let tr = sk.tr();
                    let mu = crate::mldsa::compute_internal_mu(&tr, msg_prime);
                    sign_mu_internal(sk, &mu, rnd)
                }

                /// Signs a precomputed 64-byte `mu = SHAKE256(tr || M', 64)`
                /// (RFC 9881 External-mu / streaming support).
                pub fn sign_mu_internal(
                    sk: &SigningKey,
                    mu: &[u8; MU_LEN],
                    rnd: &[u8; RND_LEN],
                ) -> Result<Signature> {
                    let bytes = crate::mldsa::sign_mu_internal::<
                        { P::K },
                        { P::L },
                        { P::ETA },
                        { P::TAU },
                        { P::BETA },
                        { P::GAMMA1 },
                        { P::GAMMA2 },
                        { P::OMEGA },
                        { P::C_TILDE_LEN },
                        { P::W1_LEN },
                        SK_LEN,
                        SIG_LEN,
                    >(sk.expose_bytes(), mu, rnd)?;
                    Ok(Signature { bytes })
                }

                /// FIPS 204 Algorithm 8: `ML-DSA.Verify_internal(pk, M', sigma)`.
                pub fn verify_internal(
                    vk: &VerifyingKey,
                    msg_prime: &[u8],
                    sig: &Signature,
                ) -> Result<()> {
                    let tr = vk.tr();
                    let mu = crate::mldsa::compute_internal_mu(&tr, msg_prime);
                    verify_mu_internal(vk, &mu, sig)
                }

                /// Verifies a signature against a precomputed 64-byte `mu`.
                pub fn verify_mu_internal(
                    vk: &VerifyingKey,
                    mu: &[u8; MU_LEN],
                    sig: &Signature,
                ) -> Result<()> {
                    crate::mldsa::verify_mu_internal::<
                        { P::K },
                        { P::L },
                        { P::TAU },
                        { P::BETA },
                        { P::GAMMA1 },
                        { P::GAMMA2 },
                        { P::OMEGA },
                        { P::C_TILDE_LEN },
                        { P::W1_LEN },
                        PK_LEN,
                        SIG_LEN,
                    >(vk.as_bytes(), mu, sig.as_bytes())
                }
            }
        }

        /// Marker type implementing [`quantaegis_core::Signature`] for
        #[doc = concat!("**", $doc_name, "** (NIST Security Category ", $sec_cat, ").")]
        pub struct $struct_name;

        impl $struct_name {
            /// Derives a `(VerifyingKey, SigningKey)` keypair deterministically from a 32-byte
            /// FIPS 204 seed `xi` (recommended format in RFC 9881).
            pub fn from_seed(
                seed: &[u8; SEED_LEN],
            ) -> ($mod_name::VerifyingKey, $mod_name::SigningKey) {
                $mod_name::hazmat::keygen_internal(seed)
            }

            /// Signs `msg` with context `ctx` in deterministic mode (`rnd = [0; 32]`).
            pub fn sign_deterministic(
                sk: &$mod_name::SigningKey,
                msg: &[u8],
                ctx: &[u8],
            ) -> Result<$mod_name::Signature> {
                sk.sign_deterministic(msg, ctx)
            }
        }

        impl SignatureTrait for $struct_name {
            type VerifyingKey = $mod_name::VerifyingKey;
            type SigningKey = $mod_name::SigningKey;
            type Sig = $mod_name::Signature;

            fn keygen<R: CryptoRng + ?Sized>(
                rng: &mut R,
            ) -> Result<(Self::VerifyingKey, Self::SigningKey)> {
                let mut xi = [0u8; SEED_LEN];
                rng.try_fill_bytes(&mut xi)?;
                let pair = $mod_name::hazmat::keygen_internal(&xi);
                xi.zeroize();
                Ok(pair)
            }

            fn sign<R: CryptoRng + ?Sized>(
                sk: &Self::SigningKey,
                msg: &[u8],
                ctx: &[u8],
                rng: &mut R,
            ) -> Result<Self::Sig> {
                sk.sign(msg, ctx, rng)
            }

            fn verify(
                vk: &Self::VerifyingKey,
                msg: &[u8],
                ctx: &[u8],
                sig: &Self::Sig,
            ) -> Result<()> {
                vk.verify(msg, ctx, sig)
            }
        }
    };
}

define_ml_dsa_variant! {
    mod_name: ml_dsa_44,
    struct_name: MlDsa44,
    params_mod: p44,
    doc_name: "ML-DSA-44",
    sec_cat: "2"
}

define_ml_dsa_variant! {
    mod_name: ml_dsa_65,
    struct_name: MlDsa65,
    params_mod: p65,
    doc_name: "ML-DSA-65",
    sec_cat: "3"
}

define_ml_dsa_variant! {
    mod_name: ml_dsa_87,
    struct_name: MlDsa87,
    params_mod: p87,
    doc_name: "ML-DSA-87",
    sec_cat: "5"
}
