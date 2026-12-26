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
//! > **Note**: Pre-`1.0.0` software — an independent third-party cryptographic audit has not yet
//! > been completed; please take this into account when using this crate. The project-wide maturity
//! > stage is tracked in one place:
//! > [SECURITY.md](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#maturity--production-readiness-status).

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
use quantaegis_sha3::Shake256;

/// Streaming FIPS 204 External-mu (`mu = SHAKE256(tr || 0x00 || len(ctx) || ctx || M, 64)`)
/// hasher for large messages, file streams, and HSM pre-hashing workflows.
///
/// Matches the Pure ML-DSA message representative `mu` bit-for-bit regardless of how the
/// input message is chunked across [`MuHasher::update`] calls.
pub struct MuHasher {
    xof: Shake256,
}

impl MuHasher {
    /// Initializes a streaming External-mu hasher from a 64-byte public key hash `tr`
    /// and domain-separation context `ctx` (`|ctx| <= 255`).
    pub fn new(tr: &[u8; params::TR_LEN], ctx: &[u8]) -> Result<Self> {
        if ctx.len() > MAX_CTX_LEN {
            return Err(Error::ContextTooLong {
                max: MAX_CTX_LEN,
                actual: ctx.len(),
            });
        }
        let mut xof = Shake256::new();
        xof.update(tr);
        #[allow(clippy::cast_possible_truncation)]
        let prefix = [0x00u8, ctx.len() as u8];
        xof.update(&prefix);
        xof.update(ctx);
        Ok(Self { xof })
    }

    /// Absorbs the next message chunk into the streaming SHAKE256 sponge.
    #[inline]
    pub fn update(&mut self, chunk: &[u8]) {
        self.xof.update(chunk);
    }

    /// Finalizes the stream and returns the 64-byte FIPS 204 message representative `mu`.
    pub fn finalize(self) -> [u8; MU_LEN] {
        let mut mu = [0u8; MU_LEN];
        self.xof.finalize_xof().squeeze(&mut mu);
        mu
    }
}

impl fmt::Debug for MuHasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MuHasher(..)")
    }
}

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
            /// Minimum workspace length in `u32` words for [workspace signing](SigningKey::sign_into_with_workspace).
            pub const SIGNING_WORKSPACE_WORDS: usize = P::K * P::L * crate::params::N;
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
                    Ok(Self::from_array(*Self::checked_bytes(bytes)?))
                }

                fn checked_bytes(bytes: &[u8]) -> Result<&[u8; PK_LEN]> {
                    bytes.try_into().map_err(|_| Error::InvalidLength {
                        expected: PK_LEN,
                        actual: bytes.len(),
                    })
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

                /// Returns an all-zero placeholder verifying key for in-place initialization.
                #[inline]
                pub const fn zeroed() -> Self {
                    Self {
                        bytes: [0u8; PK_LEN],
                    }
                }

                /// Returns the 64-byte FIPS 204 public key hash `tr = SHAKE256(pk, 64)`.
                pub fn tr(&self) -> [u8; 64] {
                    crate::mldsa::compute_tr(&self.bytes)
                }

                /// Creates a streaming [`MuHasher`] bound to this verifying key and `ctx`.
                pub fn mu_hasher(&self, ctx: &[u8]) -> Result<MuHasher> {
                    MuHasher::new(&self.tr(), ctx)
                }

                /// Starts a streaming [`MuHasher`] from an encoded verifying key.
                /// Checks the key as in [`Self::from_bytes`] before checking the context.
                /// The hasher does not retain the input slice.
                pub fn mu_hasher_from_bytes(pk: &[u8], ctx: &[u8]) -> Result<MuHasher> {
                    let pk = Self::checked_bytes(pk)?;
                    MuHasher::new(&crate::mldsa::compute_tr(pk), ctx)
                }

                /// Verifies `sig` against a precomputed 64-byte External-mu representative `mu`.
                pub fn verify_mu(&self, mu: &[u8; MU_LEN], sig: &Signature) -> Result<()> {
                    Self::verify_mu_raw(&self.bytes, mu, sig.as_bytes())
                }

                /// Verifies `sig` over `msg` and domain-separation context `ctx` (`|ctx| <= 255`).
                pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<()> {
                    self.verify_bytes(msg, ctx, sig.as_bytes())
                }

                /// Verifies a borrowed signature without copying it into a [`Signature`].
                /// Checks that the input is exactly [`SIG_LEN`] bytes before processing the context.
                pub fn verify_bytes(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<()> {
                    Self::verify_encoded(&self.bytes, msg, ctx, sig)
                }

                /// Verifies directly from encoded public key and signature slices.
                /// Checks key length, signature length, then context length, in that order.
                pub fn verify_encoded(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<()> {
                    let pk = Self::checked_bytes(pk)?;
                    let encoded = sig.try_into().map_err(|_| Error::InvalidLength {
                        expected: SIG_LEN,
                        actual: sig.len(),
                    })?;
                    let mu = crate::mldsa::compute_pure_mu(&crate::mldsa::compute_tr(pk), msg, ctx)?;
                    Self::verify_mu_raw(pk, &mu, encoded)
                }

                fn verify_mu_raw(pk: &[u8; PK_LEN], mu: &[u8; MU_LEN], sig: &[u8; SIG_LEN]) -> Result<()> {
                    crate::mldsa::verify_mu_internal::<
                        { P::K },
                        { P::L },
                        { P::TAU },
                        { P::BETA },
                        { P::GAMMA1 },
                        { P::GAMMA2 },
                        { P::OMEGA },
                        { P::C_TILDE_LEN },
                        { P::W1_LEN / P::K },
                        PK_LEN,
                        SIG_LEN,
                    >(pk, mu, sig)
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
                    let encoded = Self::checked_bytes(bytes)?;
                    let mut key = Self::zeroed();
                    key.bytes.expose_secret_mut().copy_from_slice(encoded);
                    Ok(key)
                }

                fn checked_bytes(bytes: &[u8]) -> Result<&[u8; SK_LEN]> {
                    let encoded: &[u8; SK_LEN] = bytes.try_into().map_err(|_| Error::InvalidLength {
                        expected: SK_LEN,
                        actual: bytes.len(),
                    })?;
                    crate::mldsa::validate_sk::<{ P::K }, { P::L }, { P::ETA }, SK_LEN>(encoded)?;
                    Ok(encoded)
                }

                /// Exposes the raw expanded signing key bytes (handle with extreme care!).
                #[inline]
                pub fn expose_bytes(&self) -> &[u8; SK_LEN] {
                    self.bytes.expose_secret()
                }

                /// Returns an all-zero placeholder signing key for in-place heap initialization
                /// without stack-to-heap secret moves.
                #[inline]
                pub const fn zeroed() -> Self {
                    Self {
                        bytes: SecretBytes::new([0u8; SK_LEN]),
                    }
                }

                /// Returns the 64-byte public key hash `tr` stored inside this signing key.
                pub fn tr(&self) -> [u8; 64] {
                    crate::mldsa::sk_tr(self.bytes.expose_secret())
                }

                /// Creates a streaming [`MuHasher`] bound to this signing key's public key hash `tr` and `ctx`.
                pub fn mu_hasher(&self, ctx: &[u8]) -> Result<MuHasher> {
                    MuHasher::new(&self.tr(), ctx)
                }

                /// Starts a streaming [`MuHasher`] from an expanded signing key.
                /// Validates the key as in [`Self::from_bytes`] before checking the context.
                /// The hasher does not retain the input slice.
                pub fn mu_hasher_from_bytes(sk: &[u8], ctx: &[u8]) -> Result<MuHasher> {
                    let sk = Self::checked_bytes(sk)?;
                    MuHasher::new(&crate::mldsa::sk_tr(sk), ctx)
                }

                /// Signs a precomputed 64-byte External-mu `mu` in hedged mode (fresh randomness).
                pub fn sign_mu<R: CryptoRng + ?Sized>(
                    &self,
                    mu: &[u8; MU_LEN],
                    rng: &mut R,
                ) -> Result<Signature> {
                    let mut rnd = SecretBytes::new([0u8; RND_LEN]);
                    rng.try_fill_bytes(rnd.expose_secret_mut())?;
                    sign_mu_raw(self, mu, rnd.expose_secret())
                }

                /// Signs a precomputed 64-byte External-mu `mu` in deterministic mode (`rnd = [0; 32]`).
                pub fn sign_mu_deterministic(&self, mu: &[u8; MU_LEN]) -> Result<Signature> {
                    let rnd = [0u8; RND_LEN];
                    sign_mu_raw(self, mu, &rnd)
                }

                /// Signs `msg` with context `ctx` using fresh OS/CSPRNG randomness, writing the
                /// signature directly into `sig_out` (`sig_out.len() == SIG_LEN`, FIPS 204
                /// Algorithm 2) without allocating a `SIG_LEN`-byte signature copy on the stack.
                pub fn sign_into<R: CryptoRng + ?Sized>(
                    &self,
                    msg: &[u8],
                    ctx: &[u8],
                    rng: &mut R,
                    sig_out: &mut [u8],
                ) -> Result<()> {
                    self.sign_into_impl(msg, ctx, rng, sig_out, None)
                }

                /// Signs as in FIPS 204 Algorithms 2 and 7 using caller-owned memory to expand
                /// the public matrix once per signature and reuse it across rejection attempts.
                ///
                /// Pass exactly [`SIG_LEN`] bytes for the signature and at least
                /// [`SIGNING_WORKSPACE_WORDS`] `u32` words for the matrix. The used workspace
                /// prefix is overwritten with data derived from the public key seed. Use a
                /// separate workspace for each concurrent signer.
                ///
                /// # Errors
                ///
                /// Returns [`Error::InvalidLength`] for a short workspace or a signature buffer
                /// of the wrong length. The error reports lengths in bytes. Both lengths are
                /// checked before reading the key, calling `rng`, or changing either buffer.
                /// Context and entropy errors behave as in [`Self::sign_into`].
                pub fn sign_into_with_workspace<R: CryptoRng + ?Sized>(
                    &self,
                    msg: &[u8],
                    ctx: &[u8],
                    rng: &mut R,
                    sig_out: &mut [u8],
                    workspace: &mut [u32],
                ) -> Result<()> {
                    let actual = core::mem::size_of_val(workspace);
                    let words = workspace.get_mut(..SIGNING_WORKSPACE_WORDS).ok_or(
                        Error::InvalidLength {
                            expected: SIGNING_WORKSPACE_WORDS * size_of::<u32>(),
                            actual,
                        },
                    )?;
                    let (matrix, _) = words.as_chunks_mut::<{ crate::params::N }>();
                    self.sign_into_impl(msg, ctx, rng, sig_out, Some(matrix))
                }

                fn sign_into_impl<R: CryptoRng + ?Sized>(
                    &self,
                    msg: &[u8],
                    ctx: &[u8],
                    rng: &mut R,
                    sig_out: &mut [u8],
                    matrix: Option<&mut [[u32; crate::params::N]]>,
                ) -> Result<()> {
                    let actual = sig_out.len();
                    let out_arr: &mut [u8; SIG_LEN] =
                        sig_out.try_into().map_err(|_| Error::InvalidLength {
                            expected: SIG_LEN,
                            actual,
                        })?;
                    let tr = self.tr();
                    let mu = crate::mldsa::compute_pure_mu(&tr, msg, ctx)?;
                    let mut rnd = SecretBytes::new([0u8; RND_LEN]);
                    rng.try_fill_bytes(rnd.expose_secret_mut())?;
                    self.sign_mu_into(&mu, rnd.expose_secret(), out_arr, matrix)
                }

                fn sign_mu_into(
                    &self,
                    mu: &[u8; MU_LEN],
                    rnd: &[u8; RND_LEN],
                    out: &mut [u8; SIG_LEN],
                    matrix: Option<&mut [[u32; crate::params::N]]>,
                ) -> Result<()> {
                    crate::mldsa::sign_mu_internal_into::<
                        { P::K },
                        { P::L },
                        { P::ETA },
                        { P::TAU },
                        { P::BETA },
                        { P::GAMMA1 },
                        { P::GAMMA2 },
                        { P::OMEGA },
                        { P::C_TILDE_LEN },
                        { P::W1_LEN / P::K },
                        SK_LEN,
                        SIG_LEN,
                    >(
                        self.bytes.expose_secret(),
                        mu,
                        rnd,
                        out,
                        matrix,
                    )
                }

                /// Signs `msg` with context `ctx` using fresh OS/CSPRNG randomness (hedged mode,
                /// FIPS 204 Algorithm 2).
                pub fn sign<R: CryptoRng + ?Sized>(
                    &self,
                    msg: &[u8],
                    ctx: &[u8],
                    rng: &mut R,
                ) -> Result<Signature> {
                    let mut bytes = [0u8; SIG_LEN];
                    self.sign_into(msg, ctx, rng, &mut bytes)?;
                    Ok(Signature { bytes })
                }

                /// Signs `msg` with context `ctx` in deterministic mode (`rnd = [0; 32]`, FIPS 204).
                pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<Signature> {
                    let mut bytes = [0u8; SIG_LEN];
                    self.sign_deterministic_into(msg, ctx, &mut bytes)?;
                    Ok(Signature { bytes })
                }

                /// Signs deterministically as in [`Self::sign_deterministic`] directly into
                /// `sig_out`. The buffer must be exactly [`SIG_LEN`] bytes. Length is checked
                /// before context processing, and errors leave the buffer unchanged.
                pub fn sign_deterministic_into(
                    &self,
                    msg: &[u8],
                    ctx: &[u8],
                    sig_out: &mut [u8],
                ) -> Result<()> {
                    let actual = sig_out.len();
                    let out = sig_out.try_into().map_err(|_| Error::InvalidLength {
                        expected: SIG_LEN,
                        actual,
                    })?;
                    let mu = crate::mldsa::compute_pure_mu(&self.tr(), msg, ctx)?;
                    self.sign_mu_into(&mu, &[0u8; RND_LEN], out, None)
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

            pub(crate) fn keygen_raw(xi: &[u8; SEED_LEN]) -> (VerifyingKey, SigningKey) {
                let mut pair = (VerifyingKey::zeroed(), SigningKey::zeroed());
                keygen_raw_into(xi, &mut pair.0, &mut pair.1);
                pair
            }

            pub(crate) fn keygen_raw_into(
                xi: &[u8; SEED_LEN],
                vk_out: &mut VerifyingKey,
                sk_out: &mut SigningKey,
            ) {
                crate::mldsa::keygen_internal_into::<
                    { P::K },
                    { P::L },
                    { P::ETA },
                    PK_LEN,
                    SK_LEN,
                >(xi, &mut vk_out.bytes, sk_out.bytes.expose_secret_mut());
            }

            pub(crate) fn sign_mu_raw(
                sk: &SigningKey,
                mu: &[u8; MU_LEN],
                rnd: &[u8; RND_LEN],
            ) -> Result<Signature> {
                let mut bytes = [0u8; SIG_LEN];
                sk.sign_mu_into(mu, rnd, &mut bytes, None)?;
                Ok(Signature { bytes })
            }

            /// Low-level deterministic and internal FIPS 204 interfaces for KAT testing and
            /// RFC 9881 External-mu workflows (requires Cargo feature `hazmat`).
            #[cfg(feature = "hazmat")]
            pub mod hazmat {
                use super::*;

                /// FIPS 204 Algorithm 6: `ML-DSA.KeyGen_internal(xi)`.
                pub fn keygen_internal(xi: &[u8; SEED_LEN]) -> (VerifyingKey, SigningKey) {
                    keygen_raw(xi)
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
                    sign_mu_raw(sk, mu, rnd)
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
                    vk.verify_mu(mu, sig)
                }
            }
        }

        /// Marker type implementing [`quantaegis_core::Signature`] for
        #[doc = concat!("**", $doc_name, "** (NIST Security Category ", $sec_cat, ").")]
        pub struct $struct_name;

        impl $struct_name {
            /// Derives a `(VerifyingKey, SigningKey)` keypair deterministically from a 32-byte
            /// FIPS 204 seed `xi` (recommended format in RFC 9881).
            ///
            /// Note: returning `SigningKey` by value in safe Rust can leave an unzeroized copy in
            /// the callee's return staging slot. For caller-owned storage use
            /// [`Self::from_seed_into`] with a seed or [`Self::keygen_into`] with fresh randomness.
            pub fn from_seed(
                seed: &[u8; SEED_LEN],
            ) -> ($mod_name::VerifyingKey, $mod_name::SigningKey) {
                $mod_name::keygen_raw(seed)
            }

            /// Derives the same keys as [`Self::from_seed`] directly in caller-owned storage.
            /// Both outputs are fully overwritten. The caller retains the secret seed and
            /// is responsible for clearing it when no longer needed.
            pub fn from_seed_into(
                seed: &[u8; SEED_LEN],
                vk_out: &mut $mod_name::VerifyingKey,
                sk_out: &mut $mod_name::SigningKey,
            ) {
                $mod_name::keygen_raw_into(seed, vk_out, sk_out);
            }

            /// Generates a fresh key pair directly into caller-owned storage and volatile-zeroizes
            /// stack temporaries (`FIPS 204, Algorithm 1`).
            pub fn keygen_into<R: CryptoRng + ?Sized>(
                rng: &mut R,
                vk_out: &mut $mod_name::VerifyingKey,
                sk_out: &mut $mod_name::SigningKey,
            ) -> Result<()> {
                let mut xi = SecretBytes::new([0u8; SEED_LEN]);
                rng.try_fill_bytes(xi.expose_secret_mut())?;
                $mod_name::keygen_raw_into(xi.expose_secret(), vk_out, sk_out);
                Ok(())
            }

            /// Signs `msg` with context `ctx` in deterministic mode (`rnd = [0; 32]`).
            pub fn sign_deterministic(
                sk: &$mod_name::SigningKey,
                msg: &[u8],
                ctx: &[u8],
            ) -> Result<$mod_name::Signature> {
                sk.sign_deterministic(msg, ctx)
            }

            /// Signs a precomputed 64-byte External-mu `mu` in hedged mode.
            pub fn sign_mu<R: CryptoRng + ?Sized>(
                sk: &$mod_name::SigningKey,
                mu: &[u8; MU_LEN],
                rng: &mut R,
            ) -> Result<$mod_name::Signature> {
                sk.sign_mu(mu, rng)
            }

            /// Signs a precomputed 64-byte External-mu `mu` in deterministic mode (`rnd = [0; 32]`).
            pub fn sign_mu_deterministic(
                sk: &$mod_name::SigningKey,
                mu: &[u8; MU_LEN],
            ) -> Result<$mod_name::Signature> {
                sk.sign_mu_deterministic(mu)
            }

            /// Verifies `sig` against a precomputed 64-byte External-mu `mu`.
            pub fn verify_mu(
                vk: &$mod_name::VerifyingKey,
                mu: &[u8; MU_LEN],
                sig: &$mod_name::Signature,
            ) -> Result<()> {
                vk.verify_mu(mu, sig)
            }
        }

        impl SignatureTrait for $struct_name {
            type VerifyingKey = $mod_name::VerifyingKey;
            type SigningKey = $mod_name::SigningKey;
            type Sig = $mod_name::Signature;

            /// Generates a fresh key pair by value; FIPS/zeroization-critical callers should prefer
            /// [`Self::keygen_into`] to avoid safe-Rust return-slot staging copies.
            fn keygen<R: CryptoRng + ?Sized>(
                rng: &mut R,
            ) -> Result<(Self::VerifyingKey, Self::SigningKey)> {
                // Do not construct (and then clear) a key pair on RNG failure.
                let mut xi = SecretBytes::new([0u8; SEED_LEN]);
                rng.try_fill_bytes(xi.expose_secret_mut())?;
                Ok($mod_name::keygen_raw(xi.expose_secret()))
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

#[cfg(test)]
#[allow(clippy::expect_used)]
mod streaming_mu_tests {
    use super::*;

    #[test]
    fn streaming_from_bytes_checks_keys_before_context() {
        macro_rules! check {
            ($alg:ident, $variant:ident) => {{
                use $variant::{SigningKey, VerifyingKey};
                let (vk, sk) = $alg::from_seed(&[0x24; SEED_LEN]);
                let pk = vk.as_bytes();
                let raw = sk.expose_bytes();
                let ctx = [0x11; 255];
                let mut public = VerifyingKey::mu_hasher_from_bytes(pk, &ctx).expect("valid pk");
                let mut private = SigningKey::mu_hasher_from_bytes(raw, &ctx).expect("valid sk");
                let mut owned = sk.mu_hasher(&ctx).expect("valid ctx");
                public.update(b"stream");
                private.update(b"str");
                private.update(b"eam");
                owned.update(b"stream");
                let expected = owned.finalize();
                assert_eq!(public.finalize(), expected);
                assert_eq!(private.finalize(), expected);

                let long = &[0; 256];
                let short = &pk[1..];
                assert_eq!(
                    VerifyingKey::mu_hasher_from_bytes(short, long).err(),
                    VerifyingKey::from_bytes(short).err()
                );
                let invalid = &[0xff; $variant::SK_LEN];
                for bad in [&raw[1..], invalid.as_slice()] {
                    let err = SigningKey::from_bytes(bad).expect_err("invalid key");
                    assert_eq!(SigningKey::mu_hasher_from_bytes(bad, long).err(), Some(err));
                }
                let ctx_err = Some(Error::ContextTooLong {
                    max: 255,
                    actual: 256,
                });
                assert_eq!(VerifyingKey::mu_hasher_from_bytes(pk, long).err(), ctx_err);
                assert_eq!(SigningKey::mu_hasher_from_bytes(raw, long).err(), ctx_err);
            }};
        }
        check!(MlDsa44, ml_dsa_44);
        check!(MlDsa65, ml_dsa_65);
        check!(MlDsa87, ml_dsa_87);
    }

    #[test]
    fn streaming_mu_hasher_matches_oneshot_pure_ml_dsa() {
        let seed = [0x42u8; SEED_LEN];
        let (vk, sk) = MlDsa65::from_seed(&seed);
        let msg = [0xABu8; 777];
        let ctx = b"stream-ctx";

        let mut signer_hasher = sk.mu_hasher(ctx).expect("valid ctx");
        signer_hasher.update(&msg[..1]);
        signer_hasher.update(&msg[1..137]);
        signer_hasher.update(&msg[137..500]);
        signer_hasher.update(&msg[500..]);
        let signer_mu = signer_hasher.finalize();

        let mut verifier_hasher = vk.mu_hasher(ctx).expect("valid ctx");
        verifier_hasher.update(&msg[..333]);
        verifier_hasher.update(&msg[333..]);
        let verifier_mu = verifier_hasher.finalize();
        assert_eq!(signer_mu, verifier_mu);

        let sig_oneshot = MlDsa65::sign_deterministic(&sk, &msg, ctx).expect("oneshot sign");
        let sig_mu = MlDsa65::sign_mu_deterministic(&sk, &signer_mu).expect("mu sign");
        assert_eq!(sig_oneshot, sig_mu);

        assert!(MlDsa65::verify(&vk, &msg, ctx, &sig_mu).is_ok());
        assert!(MlDsa65::verify_mu(&vk, &verifier_mu, &sig_oneshot).is_ok());

        let mut bad_mu = verifier_mu;
        bad_mu[0] ^= 0x01;
        assert_eq!(
            MlDsa65::verify_mu(&vk, &bad_mu, &sig_oneshot),
            Err(Error::InvalidSignature)
        );
        assert!(vk.mu_hasher(&[0u8; 256]).is_err());
    }

    #[test]
    fn sign_rejects_overlong_context_before_consuming_rng() {
        struct CountingFailRng {
            calls: usize,
        }

        impl CryptoRng for CountingFailRng {
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
                self.calls += 1;
                dest.fill(0xA5);
                Err(Error::RngFailure)
            }
        }

        let seed = [0x42u8; SEED_LEN];
        let (_vk, sk) = MlDsa65::from_seed(&seed);
        let mut rng = CountingFailRng { calls: 0 };
        let res = sk.sign(b"msg", &[0u8; 256], &mut rng);
        assert_eq!(
            res,
            Err(Error::ContextTooLong {
                max: 255,
                actual: 256,
            })
        );
        assert_eq!(rng.calls, 0);
    }
}
