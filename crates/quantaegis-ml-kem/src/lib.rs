//! From-scratch, pure-Rust, `#![no_std]`, constant-time implementation of **NIST FIPS 203**
//! (Module-Lattice-Based Key-Encapsulation Mechanism Standard: **ML-KEM-512**, **ML-KEM-768**,
//! and **ML-KEM-1024**).
//!
//! # Security & Engineering Properties
//! - Zero external cryptographic dependencies; `#![no_std]`; `#![forbid(unsafe_code)]`.
//! - Division-free finite-field arithmetic and `Compress_d` (immune to KyberSlash-class timing
//!   side-channels).
//! - Mandatory FIPS 203 Section 7.2 / 7.3 encapsulation and decapsulation key validation checks.
//! - Constant-time Fujisaki-Okamoto ciphertext verification and implicit rejection.
//! - Automatic zeroization on drop and redacted `Debug` formatting for all secret material.
//! - Strict separation between randomized production APIs ([`quantaegis_core::Kem`]) and deterministic
//!   internal APIs (`hazmat`, matching FIPS 203 Section 6 `*_internal`).
//!
//! > **Note**: Pre-`1.0.0` software — an independent third-party cryptographic audit has not yet
//! > been completed; please take this into account when using this crate. The project-wide maturity
//! > stage is tracked in one place:
//! > [SECURITY.md](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#maturity--production-readiness-status).

#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "std")]
extern crate std;

mod encoding;
mod field;
mod kpke;
mod mlkem;
mod ntt;
pub mod params;
mod poly;
mod sampling;

/// Generates a strongly typed parameter-set module (`ml_kem_512`, `ml_kem_768`, `ml_kem_1024`).
macro_rules! define_ml_kem_variant {
    (
        mod_name: $mod_name:ident,
        kem_type: $kem_type:ident,
        doc_name: $doc_name:literal,
        security_cat: $sec_cat:literal,
        k: $k:expr,
        eta1: $eta1:expr,
        eta2: $eta2:expr,
        du: $du:expr,
        dv: $dv:expr,
        ek_len: $ek_len:expr,
        dk_len: $dk_len:expr,
        ct_len: $ct_len:expr,
    ) => {
        #[doc = concat!("**", $doc_name, "** parameter set (", $sec_cat, ", NIST FIPS 203).")]
        pub mod $mod_name {
            use core::fmt;

            use quantaegis_core::{CryptoRng, Error, Kem, Result, SecretBytes, SharedSecret, Zeroize};

            use crate::mlkem::{
                mlkem_decaps_internal, mlkem_encaps_internal, mlkem_keygen_internal,
                validate_decapsulation_key, validate_encapsulation_key,
            };
            use crate::params::SEED_LEN;

            /// Encapsulation (public) key length in bytes.
            pub const EK_LEN: usize = $ek_len;
            /// Decapsulation (private) key length in bytes.
            pub const DK_LEN: usize = $dk_len;
            /// Ciphertext length in bytes.
            pub const CT_LEN: usize = $ct_len;

            #[doc = concat!("Validated ", $doc_name, " encapsulation (public) key.")]
            #[derive(Clone, Eq, PartialEq)]
            pub struct EncapsulationKey([u8; EK_LEN]);

            impl EncapsulationKey {
                /// Parses and validates an encapsulation key per **FIPS 203, Section 7.2**
                /// (exact length + every 12-bit coefficient `< 3329`).
                pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
                    let validated = validate_encapsulation_key::<$k, EK_LEN>(bytes)?;
                    Ok(Self(validated))
                }

                /// Returns the canonical byte representation of this encapsulation key.
                #[inline]
                pub const fn as_bytes(&self) -> &[u8; EK_LEN] {
                    &self.0
                }
            }

            impl fmt::Debug for EncapsulationKey {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    write!(f, concat!($doc_name, "::EncapsulationKey([{} bytes])"), EK_LEN)
                }
            }

            #[doc = concat!("Validated ", $doc_name, " decapsulation (private) key. Automatically zeroized on drop.")]
            pub struct DecapsulationKey(SecretBytes<DK_LEN>);

            impl DecapsulationKey {
                /// Parses and validates a decapsulation key per **FIPS 203, Section 7.3**
                /// (exact length + coefficient bounds + constant-time `H(ek)` hash check).
                pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
                    let validated = validate_decapsulation_key::<$k, EK_LEN, DK_LEN>(bytes)?;
                    Ok(Self(SecretBytes::new(validated)))
                }

                /// Explicitly borrows the underlying secret key bytes.
                #[inline]
                pub const fn expose_bytes(&self) -> &[u8; DK_LEN] {
                    self.0.expose_secret()
                }
            }

            impl Zeroize for DecapsulationKey {
                #[inline]
                fn zeroize(&mut self) {
                    self.0.zeroize();
                }
            }

            impl fmt::Debug for DecapsulationKey {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    write!(f, concat!($doc_name, "::DecapsulationKey([REDACTED; {} bytes])"), DK_LEN)
                }
            }

            #[doc = concat!($doc_name, " encapsulated ciphertext.")]
            #[derive(Clone, Eq, PartialEq)]
            pub struct Ciphertext([u8; CT_LEN]);

            impl Ciphertext {
                /// Constructs a ciphertext after checking exact length (`CT_LEN`).
                pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
                    if bytes.len() != CT_LEN {
                        return Err(Error::InvalidLength {
                            expected: CT_LEN,
                            actual: bytes.len(),
                        });
                    }
                    let mut out = [0u8; CT_LEN];
                    out.copy_from_slice(bytes);
                    Ok(Self(out))
                }

                /// Returns the canonical byte representation of this ciphertext.
                #[inline]
                pub const fn as_bytes(&self) -> &[u8; CT_LEN] {
                    &self.0
                }
            }

            impl fmt::Debug for Ciphertext {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    write!(f, concat!($doc_name, "::Ciphertext([{} bytes])"), CT_LEN)
                }
            }

            #[doc = concat!($doc_name, " KEM marker type implementing [`quantaegis_core::Kem`].")]
            pub struct $kem_type;

            impl Kem for $kem_type {
                type EncapsulationKey = EncapsulationKey;
                type DecapsulationKey = DecapsulationKey;
                type Ciphertext = Ciphertext;
                type SharedSecret = SharedSecret;

                /// Generates a fresh key pair (`FIPS 203, Algorithm 19: ML-KEM.KeyGen()`).
                fn keygen<R: CryptoRng + ?Sized>(
                    rng: &mut R,
                ) -> Result<(Self::EncapsulationKey, Self::DecapsulationKey)> {
                    let mut d = SecretBytes::new([0u8; SEED_LEN]);
                    let mut z = SecretBytes::new([0u8; SEED_LEN]);
                    rng.try_fill_bytes(d.expose_secret_mut())?;
                    rng.try_fill_bytes(z.expose_secret_mut())?;

                    let (ek, dk) = mlkem_keygen_internal::<$k, $eta1, EK_LEN, DK_LEN>(
                        d.expose_secret(),
                        z.expose_secret(),
                    );
                    Ok((EncapsulationKey(ek), DecapsulationKey(SecretBytes::new(dk))))
                }

                /// Encapsulates a shared secret to `ek` (`FIPS 203, Algorithm 20: ML-KEM.Encaps()`).
                fn encaps<R: CryptoRng + ?Sized>(
                    ek: &Self::EncapsulationKey,
                    rng: &mut R,
                ) -> Result<(Self::Ciphertext, Self::SharedSecret)> {
                    let mut m = SecretBytes::new([0u8; SEED_LEN]);
                    rng.try_fill_bytes(m.expose_secret_mut())?;

                    let (ct, ss) =
                        mlkem_encaps_internal::<$k, $eta1, $eta2, $du, $dv, EK_LEN, CT_LEN>(
                            ek.as_bytes(),
                            m.expose_secret(),
                        );
                    Ok((Ciphertext(ct), ss))
                }

                /// Decapsulates `ct` using `dk` (`FIPS 203, Algorithm 21: ML-KEM.Decaps()`).
                fn decaps(
                    dk: &Self::DecapsulationKey,
                    ct: &Self::Ciphertext,
                ) -> Result<Self::SharedSecret> {
                    Ok(
                        mlkem_decaps_internal::<$k, $eta1, $eta2, $du, $dv, EK_LEN, DK_LEN, CT_LEN>(
                            dk.expose_bytes(),
                            ct.as_bytes(),
                        ),
                    )
                }
            }

            /// Deterministic internal FIPS 203 algorithms (`Section 6`) for ACVP/KAT validation.
            ///
            /// **Hazardous Materials** (requires Cargo feature `hazmat`): Never pass static,
            /// predictable, or reused seeds in production. Prefer the randomized [`Kem`] trait
            /// methods instead.
            #[cfg(feature = "hazmat")]
            pub mod hazmat {
                use super::*;

                /// `ML-KEM.KeyGen_internal(d, z)` (FIPS 203, Algorithm 16).
                pub fn keygen_internal(
                    d: &[u8; SEED_LEN],
                    z: &[u8; SEED_LEN],
                ) -> (EncapsulationKey, DecapsulationKey) {
                    let (ek, dk) = mlkem_keygen_internal::<$k, $eta1, EK_LEN, DK_LEN>(d, z);
                    (EncapsulationKey(ek), DecapsulationKey(SecretBytes::new(dk)))
                }

                /// `ML-KEM.Encaps_internal(ek, m)` (FIPS 203, Algorithm 17).
                pub fn encaps_internal(
                    ek: &EncapsulationKey,
                    m: &[u8; SEED_LEN],
                ) -> (Ciphertext, SharedSecret) {
                    let (ct, ss) =
                        mlkem_encaps_internal::<$k, $eta1, $eta2, $du, $dv, EK_LEN, CT_LEN>(
                            ek.as_bytes(),
                            m,
                        );
                    (Ciphertext(ct), ss)
                }

                /// `ML-KEM.Decaps_internal(dk, c)` (FIPS 203, Algorithm 18).
                pub fn decaps_internal(
                    dk: &DecapsulationKey,
                    ct: &Ciphertext,
                ) -> SharedSecret {
                    mlkem_decaps_internal::<$k, $eta1, $eta2, $du, $dv, EK_LEN, DK_LEN, CT_LEN>(
                        dk.expose_bytes(),
                        ct.as_bytes(),
                    )
                }
            }
        }
    };
}

define_ml_kem_variant! {
    mod_name: ml_kem_512,
    kem_type: MlKem512,
    doc_name: "ML-KEM-512",
    security_cat: "NIST Security Category 1",
    k: 2,
    eta1: 3,
    eta2: 2,
    du: 10,
    dv: 4,
    ek_len: 800,
    dk_len: 1632,
    ct_len: 768,
}

define_ml_kem_variant! {
    mod_name: ml_kem_768,
    kem_type: MlKem768,
    doc_name: "ML-KEM-768",
    security_cat: "NIST Security Category 3",
    k: 3,
    eta1: 2,
    eta2: 2,
    du: 10,
    dv: 4,
    ek_len: 1184,
    dk_len: 2400,
    ct_len: 1088,
}

define_ml_kem_variant! {
    mod_name: ml_kem_1024,
    kem_type: MlKem1024,
    doc_name: "ML-KEM-1024",
    security_cat: "NIST Security Category 5",
    k: 4,
    eta1: 2,
    eta2: 2,
    du: 11,
    dv: 5,
    ek_len: 1568,
    dk_len: 3168,
    ct_len: 1568,
}

pub use ml_kem_512::MlKem512;
pub use ml_kem_768::MlKem768;
pub use ml_kem_1024::MlKem1024;

#[cfg(test)]
#[allow(clippy::expect_used)]
mod rng_failure_tests {
    use super::*;
    use quantaegis_core::{CryptoRng, Error, Kem, Result};

    struct FailAfterNCalls {
        succeed_calls: usize,
        calls: usize,
    }

    impl CryptoRng for FailAfterNCalls {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
            self.calls += 1;
            if self.calls > self.succeed_calls {
                let half = dest.len() / 2;
                dest[..half].fill(0xA5);
                return Err(Error::RngFailure);
            }
            dest.fill(0xA5);
            Ok(())
        }
    }

    #[test]
    fn keygen_propagates_rng_failure_on_second_seed_call() {
        let mut rng = FailAfterNCalls {
            succeed_calls: 1,
            calls: 0,
        };
        assert!(matches!(MlKem768::keygen(&mut rng), Err(Error::RngFailure)));
        assert_eq!(rng.calls, 2);
    }

    #[test]
    fn encaps_propagates_rng_failure_after_partial_write() {
        let mut ok_rng = FailAfterNCalls {
            succeed_calls: 2,
            calls: 0,
        };
        let (ek, _dk) = MlKem768::keygen(&mut ok_rng).expect("keygen with 2 RNG calls succeeds");
        let mut fail_rng = FailAfterNCalls {
            succeed_calls: 0,
            calls: 0,
        };
        assert!(matches!(
            MlKem768::encaps(&ek, &mut fail_rng),
            Err(Error::RngFailure)
        ));
        assert_eq!(fail_rng.calls, 1);
    }
}
