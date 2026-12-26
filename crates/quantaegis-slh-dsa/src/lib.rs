//! Pure-Rust, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-external-dependency implementation of
//! **NIST FIPS 205: Stateless Hash-Based Digital Signature Standard (SLH-DSA)**.
//!
//! Provides conservative, hash-only post-quantum security with zero reliance on lattice assumptions,
//! implementing all six FIPS 205 SHAKE256 parameter sets:
//! - [`SlhDsaShake128s`] / [`SlhDsaShake128f`] (NIST Security Category 1 — `pk = 32 B`, `sk = 64 B`, `sig = 7,856 / 17,088 B`)
//! - [`SlhDsaShake192s`] / [`SlhDsaShake192f`] (NIST Security Category 3 — `pk = 48 B`, `sk = 96 B`, `sig = 16,224 / 35,664 B`)
//! - [`SlhDsaShake256s`] / [`SlhDsaShake256f`] (NIST Security Category 5 — `pk = 64 B`, `sk = 128 B`, `sig = 29,792 / 49,856 B`)
//!
//! # Standards & Security Design
//! - **Pure SLH-DSA** (FIPS 205 Algorithms 21–24) with domain-separation context strings (`|ctx| <= 255`).
//! - **Hedged signing** (default via [`quantaegis_core::Signature::sign`]) and **deterministic signing**
//!   (`opt_rand = PK.seed` via `sign_deterministic`).
//! - **Zero external dependencies**, **zero heap allocation**, **zero hardware division instructions**.
//! - Secret keys zeroize automatically on drop and redact in `Debug`.
//!
//! > **Note**: Pre-`1.0.0` software — an independent third-party cryptographic audit has not yet
//! > been completed; please take this into account when using this crate. The project-wide maturity
//! > stage is tracked in one place:
//! > [SECURITY.md](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#maturity--production-readiness-status).

#![no_std]
#![forbid(unsafe_code)]
// FIPS 205 SLH-DSA signatures are up to 49,856 bytes (`SLH-DSA-SHAKE-256f`) and are held inline
// without `alloc` in `#![no_std]` mode; `sign_into` / `verify_bytes` are also provided for
// zero-copy caller-owned buffers.
#![allow(clippy::large_stack_arrays)]

#[cfg(any(test, feature = "std"))]
extern crate std;

mod address;
mod fors;
mod hypertree;
pub mod params;
mod shake_hash;
mod slhdsa;
mod wots;

pub use params::MAX_CTX_LEN;

use core::fmt;
use quantaegis_core::{
    CryptoRng, Error, Result, SecretBytes, Signature as SignatureTrait, Zeroize,
};

macro_rules! define_slh_dsa_variant {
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

            /// Security parameter `n` in bytes (`16`, `24`, or `32`).
            pub const N: usize = P::N;
            /// Public verifying key size in bytes (`2n`).
            pub const PK_LEN: usize = P::PK_LEN;
            /// Private signing key size in bytes (`4n`).
            pub const SK_LEN: usize = P::SK_LEN;
            /// Signature size in bytes.
            pub const SIG_LEN: usize = P::SIG_LEN;

            /// Public verifying key for
            #[doc = concat!($doc_name, ".")]
            #[derive(Clone, Eq, PartialEq)]
            pub struct VerifyingKey {
                bytes: [u8; PK_LEN],
            }

            impl VerifyingKey {
                /// Parses a verifying key from its exact `2n`-byte encoding (`PK.seed || PK.root`).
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

                /// Returns an all-zero placeholder verifying key for in-place initialization.
                #[inline]
                pub const fn zeroed() -> Self {
                    Self {
                        bytes: [0u8; PK_LEN],
                    }
                }

                /// Verifies `sig` over `msg` and domain-separation context `ctx` (`|ctx| <= 255`).
                pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<()> {
                    self.verify_bytes(msg, ctx, &sig.bytes)
                }

                /// Verifies raw signature slice `sig` over `msg` and `ctx` without copying `sig` onto the stack.
                pub fn verify_bytes(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<()> {
                    crate::slhdsa::check_ctx(ctx)?;
                    let sig_arr: &[u8; SIG_LEN] =
                        sig.try_into().map_err(|_| Error::InvalidLength {
                            expected: SIG_LEN,
                            actual: sig.len(),
                        })?;
                    crate::slhdsa::verify_raw::<
                        { P::N },
                        { P::H },
                        { P::D },
                        { P::HP },
                        { P::A },
                        { P::K },
                        { P::M },
                        { P::WOTS_LEN },
                        PK_LEN,
                        SIG_LEN,
                    >(&self.bytes, Some(ctx), msg, sig_arr)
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
                /// Parses a signing key from its exact `4n`-byte encoding
                /// (`SK.seed || SK.prf || PK.seed || PK.root`).
                pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
                    if bytes.len() != SK_LEN {
                        return Err(Error::InvalidLength {
                            expected: SK_LEN,
                            actual: bytes.len(),
                        });
                    }
                    let mut key = Self::zeroed();
                    key.bytes.expose_secret_mut().copy_from_slice(bytes);
                    Ok(key)
                }

                /// Exposes the raw `4n`-byte signing key (handle with extreme care!).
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

                /// Extracts the embedded `2n`-byte verifying key (`PK.seed || PK.root`).
                pub fn verifying_key(&self) -> VerifyingKey {
                    let mut pk = [0u8; PK_LEN];
                    pk.copy_from_slice(&self.bytes.expose_secret()[2 * N..4 * N]);
                    VerifyingKey { bytes: pk }
                }

                /// Signs `msg` with context `ctx` directly into caller-owned `sig_out` (hedged mode).
                pub fn sign_into<R: CryptoRng + ?Sized>(
                    &self,
                    msg: &[u8],
                    ctx: &[u8],
                    rng: &mut R,
                    sig_out: &mut [u8; SIG_LEN],
                ) -> Result<()> {
                    crate::slhdsa::check_ctx(ctx)?;
                    let mut opt_rand = SecretBytes::new([0u8; N]);
                    rng.try_fill_bytes(opt_rand.expose_secret_mut())?;
                    self.sign_prepared_into(
                        Some(ctx),
                        msg,
                        Some(opt_rand.expose_secret()),
                        sig_out,
                    );
                    Ok(())
                }

                /// Signs `msg` with context `ctx` using fresh randomness (hedged mode, FIPS 205 Alg. 22).
                pub fn sign<R: CryptoRng + ?Sized>(
                    &self,
                    msg: &[u8],
                    ctx: &[u8],
                    rng: &mut R,
                ) -> Result<Signature> {
                    crate::slhdsa::check_ctx(ctx)?;
                    let mut opt_rand = SecretBytes::new([0u8; N]);
                    rng.try_fill_bytes(opt_rand.expose_secret_mut())?;
                    Ok(self.sign_prepared(Some(ctx), msg, Some(opt_rand.expose_secret())))
                }

                /// Signs `msg` with context `ctx` directly into `sig_out` in deterministic mode (`opt_rand = PK.seed`).
                pub fn sign_deterministic_into(
                    &self,
                    msg: &[u8],
                    ctx: &[u8],
                    sig_out: &mut [u8; SIG_LEN],
                ) -> Result<()> {
                    crate::slhdsa::check_ctx(ctx)?;
                    self.sign_prepared_into(Some(ctx), msg, None, sig_out);
                    Ok(())
                }

                /// Signs `msg` with context `ctx` in deterministic mode (`opt_rand = PK.seed`).
                pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<Signature> {
                    crate::slhdsa::check_ctx(ctx)?;
                    Ok(self.sign_prepared(Some(ctx), msg, None))
                }

                // Initialize the large owned signature only after all fallible checks.
                #[inline]
                fn sign_prepared(
                    &self,
                    ctx: Option<&[u8]>,
                    msg: &[u8],
                    opt_rand: Option<&[u8; N]>,
                ) -> Signature {
                    let mut sig = Signature {
                        bytes: [0; SIG_LEN],
                    };
                    self.sign_prepared_into(ctx, msg, opt_rand, &mut sig.bytes);
                    sig
                }

                #[inline]
                fn sign_prepared_into(
                    &self,
                    ctx: Option<&[u8]>,
                    msg: &[u8],
                    opt_rand: Option<&[u8; N]>,
                    sig_out: &mut [u8; SIG_LEN],
                ) {
                    crate::slhdsa::sign_into::<
                        { P::N },
                        { P::H },
                        { P::D },
                        { P::HP },
                        { P::A },
                        { P::K },
                        { P::M },
                        { P::WOTS_LEN },
                        SK_LEN,
                        SIG_LEN,
                    >(self.bytes.expose_secret(), ctx, msg, opt_rand, sig_out);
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

            #[cfg(feature = "hazmat")]
            pub(crate) fn keygen_raw(
                sk_seed: &[u8; N],
                sk_prf: &[u8; N],
                pk_seed: &[u8; N],
            ) -> (VerifyingKey, SigningKey) {
                let mut pair = (VerifyingKey::zeroed(), SigningKey::zeroed());
                keygen_raw_into(sk_seed, sk_prf, pk_seed, &mut pair.0, &mut pair.1);
                pair
            }

            pub(crate) fn keygen_raw_into(
                sk_seed: &[u8; N],
                sk_prf: &[u8; N],
                pk_seed: &[u8; N],
                vk_out: &mut VerifyingKey,
                sk_out: &mut SigningKey,
            ) {
                crate::slhdsa::keygen_internal_into::<
                    { P::N },
                    { P::D },
                    { P::HP },
                    { P::WOTS_LEN },
                    PK_LEN,
                    SK_LEN,
                >(
                    sk_seed,
                    sk_prf,
                    pk_seed,
                    &mut vk_out.bytes,
                    sk_out.bytes.expose_secret_mut(),
                );
            }

            /// Low-level FIPS 205 internal algorithms (`Algorithms 18–20`) for NIST ACVP KAT
            /// validation (requires Cargo feature `hazmat`).
            #[cfg(feature = "hazmat")]
            pub mod hazmat {
                use super::*;

                /// FIPS 205 Algorithm 18: `slh_keygen_internal(SK.seed, SK.prf, PK.seed)`.
                pub fn keygen_internal(
                    sk_seed: &[u8; N],
                    sk_prf: &[u8; N],
                    pk_seed: &[u8; N],
                ) -> (VerifyingKey, SigningKey) {
                    keygen_raw(sk_seed, sk_prf, pk_seed)
                }

                /// FIPS 205 Algorithm 19: `slh_sign_internal(M', SK, opt_rand)`.
                pub fn sign_internal(
                    sk: &SigningKey,
                    msg_prime: &[u8],
                    opt_rand: Option<&[u8; N]>,
                ) -> Signature {
                    sk.sign_prepared(None, msg_prime, opt_rand)
                }

                /// FIPS 205 Algorithm 20: `slh_verify_internal(M', SIG, PK)`.
                pub fn verify_internal(
                    vk: &VerifyingKey,
                    msg_prime: &[u8],
                    sig: &Signature,
                ) -> Result<()> {
                    crate::slhdsa::verify_raw::<
                        { P::N },
                        { P::H },
                        { P::D },
                        { P::HP },
                        { P::A },
                        { P::K },
                        { P::M },
                        { P::WOTS_LEN },
                        PK_LEN,
                        SIG_LEN,
                    >(vk.as_bytes(), None, msg_prime, sig.as_bytes())
                }
            }
        }

        /// Marker type implementing [`quantaegis_core::Signature`] for
        #[doc = concat!("**", $doc_name, "** (NIST Security Category ", $sec_cat, ").")]
        pub struct $struct_name;

        impl $struct_name {
            /// Generates a fresh key pair directly into caller-owned storage and volatile-zeroizes
            /// stack temporaries (`FIPS 205, Algorithm 21`).
            pub fn keygen_into<R: CryptoRng + ?Sized>(
                rng: &mut R,
                vk_out: &mut $mod_name::VerifyingKey,
                sk_out: &mut $mod_name::SigningKey,
            ) -> Result<()> {
                let mut sk_seed = SecretBytes::new([0u8; $mod_name::N]);
                let mut sk_prf = SecretBytes::new([0u8; $mod_name::N]);
                let mut pk_seed = [0u8; $mod_name::N];
                rng.try_fill_bytes(sk_seed.expose_secret_mut())?;
                rng.try_fill_bytes(sk_prf.expose_secret_mut())?;
                rng.try_fill_bytes(&mut pk_seed)?;
                $mod_name::keygen_raw_into(
                    sk_seed.expose_secret(),
                    sk_prf.expose_secret(),
                    &pk_seed,
                    vk_out,
                    sk_out,
                );
                Ok(())
            }

            /// Signs `msg` with context `ctx` in deterministic mode (`opt_rand = PK.seed`).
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

            /// Generates a fresh key pair by value; FIPS/zeroization-critical callers should prefer
            /// [`Self::keygen_into`] to avoid safe-Rust return-slot staging copies.
            fn keygen<R: CryptoRng + ?Sized>(
                rng: &mut R,
            ) -> Result<(Self::VerifyingKey, Self::SigningKey)> {
                let mut res = Ok((
                    $mod_name::VerifyingKey::zeroed(),
                    $mod_name::SigningKey::zeroed(),
                ));
                if let Ok((ref mut vk, ref mut sk)) = res
                    && let Err(e) = Self::keygen_into(rng, vk, sk)
                {
                    res = Err(e);
                }
                res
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

define_slh_dsa_variant! {
    mod_name: slh_dsa_shake_128s,
    struct_name: SlhDsaShake128s,
    params_mod: shake_128s,
    doc_name: "SLH-DSA-SHAKE-128s",
    sec_cat: "1"
}

define_slh_dsa_variant! {
    mod_name: slh_dsa_shake_128f,
    struct_name: SlhDsaShake128f,
    params_mod: shake_128f,
    doc_name: "SLH-DSA-SHAKE-128f",
    sec_cat: "1"
}

define_slh_dsa_variant! {
    mod_name: slh_dsa_shake_192s,
    struct_name: SlhDsaShake192s,
    params_mod: shake_192s,
    doc_name: "SLH-DSA-SHAKE-192s",
    sec_cat: "3"
}

define_slh_dsa_variant! {
    mod_name: slh_dsa_shake_192f,
    struct_name: SlhDsaShake192f,
    params_mod: shake_192f,
    doc_name: "SLH-DSA-SHAKE-192f",
    sec_cat: "3"
}

define_slh_dsa_variant! {
    mod_name: slh_dsa_shake_256s,
    struct_name: SlhDsaShake256s,
    params_mod: shake_256s,
    doc_name: "SLH-DSA-SHAKE-256s",
    sec_cat: "5"
}

define_slh_dsa_variant! {
    mod_name: slh_dsa_shake_256f,
    struct_name: SlhDsaShake256f,
    params_mod: shake_256f,
    doc_name: "SLH-DSA-SHAKE-256f",
    sec_cat: "5"
}

#[cfg(test)]
mod rng_failure_tests {
    use super::*;
    use quantaegis_core::{CryptoRng, Error, Result, Signature as SignatureTrait};

    struct FailAfterNCalls {
        succeed_calls: usize,
        calls: usize,
    }

    impl CryptoRng for FailAfterNCalls {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
            self.calls += 1;
            dest.fill(0x5A);
            if self.calls > self.succeed_calls {
                return Err(Error::RngFailure);
            }
            Ok(())
        }
    }

    #[test]
    #[allow(clippy::expect_used)]
    fn largest_sign_into_preserves_output_on_input_and_rng_errors() {
        use slh_dsa_shake_256f::{SIG_LEN, SigningKey};
        let sk = SigningKey::zeroed();
        let mut rng = FailAfterNCalls {
            succeed_calls: 0,
            calls: 0,
        };
        let mut storage = std::vec![0x7b; SIG_LEN];
        let sig = storage
            .first_chunk_mut::<SIG_LEN>()
            .expect("signature buffer");
        let long = [0; MAX_CTX_LEN + 1];
        let invalid = Err(Error::ContextTooLong {
            max: MAX_CTX_LEN,
            actual: long.len(),
        });
        assert_eq!(sk.sign_into(b"msg", &long, &mut rng, sig), invalid);
        assert_eq!(sk.sign_deterministic_into(b"msg", &long, sig), invalid);
        assert_eq!(rng.calls, 0);
        assert_eq!(
            sk.sign_into(b"msg", &[], &mut rng, sig),
            Err(Error::RngFailure)
        );
        assert_eq!(rng.calls, 1);
        assert!(sig.iter().all(|&b| b == 0x7b));
    }

    #[test]
    fn owned_signatures_validate_context_before_rng() {
        let sk = slh_dsa_shake_256f::SigningKey::zeroed();
        let long = [0; MAX_CTX_LEN + 1];
        let invalid = Error::ContextTooLong {
            max: MAX_CTX_LEN,
            actual: long.len(),
        };
        let mut rng = FailAfterNCalls {
            succeed_calls: 0,
            calls: 0,
        };
        assert_eq!(sk.sign_deterministic(b"msg", &long).err(), Some(invalid));
        assert_eq!(
            SlhDsaShake256f::sign_deterministic(&sk, b"msg", &long).err(),
            Some(invalid)
        );
        assert_eq!(sk.sign(b"msg", &long, &mut rng).err(), Some(invalid));
        assert_eq!(
            SlhDsaShake256f::sign(&sk, b"msg", &long, &mut rng).err(),
            Some(invalid)
        );
        assert_eq!(rng.calls, 0);
        assert_eq!(
            SlhDsaShake256f::sign(&sk, b"msg", &[0; MAX_CTX_LEN], &mut rng).err(),
            Some(Error::RngFailure)
        );
        assert_eq!(rng.calls, 1);
    }

    #[test]
    fn keygen_propagates_rng_failure_on_intermediate_seed_calls() {
        for succeed_calls in [0usize, 1, 2] {
            let mut rng = FailAfterNCalls {
                succeed_calls,
                calls: 0,
            };
            assert!(matches!(
                SlhDsaShake128f::keygen(&mut rng),
                Err(Error::RngFailure)
            ));
            assert_eq!(rng.calls, succeed_calls + 1);
        }
    }
}
