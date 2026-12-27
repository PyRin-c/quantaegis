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
                mlkem_decaps_internal_into, mlkem_encaps_internal_into, mlkem_keygen_internal_into,
                validate_decapsulation_key_ref, validate_encapsulation_key,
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

            /// A validated encapsulation key borrowed from its encoded bytes.
            pub struct EncapsulationKeyRef<'a>(&'a [u8; EK_LEN]);

            impl<'a> EncapsulationKeyRef<'a> {
                /// Checks the length and coefficients as in [`EncapsulationKey::from_bytes`].
                pub fn from_bytes(bytes: &'a [u8]) -> Result<Self> {
                    validate_encapsulation_key::<$k, EK_LEN>(bytes).map(Self)
                }

                /// Encapsulates using the checked key. Both outputs stay unchanged on RNG failure.
                pub fn encaps_into<R: CryptoRng + ?Sized>(
                    &self,
                    rng: &mut R,
                    ct_out: &mut Ciphertext,
                    ss_out: &mut SharedSecret,
                ) -> Result<()> {
                    let mut m = SecretBytes::new([0u8; SEED_LEN]);
                    rng.try_fill_bytes(m.expose_secret_mut())?;
                    mlkem_encaps_internal_into::<$k, $eta1, $eta2, $du, $dv, EK_LEN, CT_LEN>(
                        self.0,
                        m.expose_secret(),
                        &mut ct_out.0,
                        ss_out,
                    );
                    Ok(())
                }
            }

            impl EncapsulationKey {
                /// Parses and validates an encapsulation key per **FIPS 203, Section 7.2**
                /// (exact length + every 12-bit coefficient `< 3329`).
                pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
                    let validated = validate_encapsulation_key::<$k, EK_LEN>(bytes)?;
                    Ok(Self(*validated))
                }

                /// Checks a borrowed key as in [`Self::from_bytes`] without copying it.
                pub fn validate_bytes(bytes: &[u8]) -> Result<()> {
                    validate_encapsulation_key::<$k, EK_LEN>(bytes).map(|_| ())
                }

                /// Returns the canonical byte representation of this encapsulation key.
                #[inline]
                pub const fn as_bytes(&self) -> &[u8; EK_LEN] {
                    &self.0
                }

                /// Returns an all-zero placeholder encapsulation key for in-place initialization.
                #[inline]
                pub const fn zeroed() -> Self {
                    Self([0u8; EK_LEN])
                }
            }

            impl fmt::Debug for EncapsulationKey {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    write!(f, concat!($doc_name, "::EncapsulationKey([{} bytes])"), EK_LEN)
                }
            }

            #[doc = concat!("Validated ", $doc_name, " decapsulation (private) key. Automatically zeroized on drop.")]
            pub struct DecapsulationKey {
                bytes: SecretBytes<DK_LEN>,
                initialized: bool,
            }

            impl DecapsulationKey {
                /// Parses and validates a decapsulation key per **FIPS 203, Section 7.3**
                /// (exact length + coefficient bounds + constant-time `H(ek)` hash check).
                pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
                    Self::validate_bytes(bytes)?;
                    let mut dk = Self::zeroed();
                    dk.bytes.expose_secret_mut().copy_from_slice(bytes);
                    dk.initialized = true;
                    Ok(dk)
                }

                /// Validates this decapsulation key in place per **FIPS 203, Section 7.3**
                /// without creating a stack copy of the key material.
                pub fn validate(&self) -> Result<()> {
                    if !self.initialized {
                        return Err(Error::InvalidDecapsulationKey);
                    }
                    Self::validate_bytes(self.expose_bytes())
                }

                /// Checks a borrowed key as in [`Self::from_bytes`] without copying it.
                pub fn validate_bytes(bytes: &[u8]) -> Result<()> {
                    validate_decapsulation_key_ref::<$k, EK_LEN, DK_LEN>(bytes).map(|_| ())
                }

                /// Explicitly borrows the underlying secret key bytes.
                #[inline]
                pub const fn expose_bytes(&self) -> &[u8; DK_LEN] {
                    self.bytes.expose_secret()
                }

                /// Returns an uninitialized all-zero placeholder decapsulation key for in-place
                /// heap initialization without stack-to-heap secret moves.
                ///
                /// Uninitialized (or subsequently zeroized) placeholder keys are rejected by
                /// [`DecapsulationKey::validate`], [`Kem::decaps`], and `decaps_into` with
                /// [`Error::InvalidDecapsulationKey`] until populated by `keygen_into`.
                #[inline]
                pub const fn zeroed() -> Self {
                    Self {
                        bytes: SecretBytes::new([0u8; DK_LEN]),
                        initialized: false,
                    }
                }
            }

            impl Zeroize for DecapsulationKey {
                #[inline]
                fn zeroize(&mut self) {
                    self.bytes.zeroize();
                    self.initialized = false;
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

                /// Returns an all-zero placeholder ciphertext for in-place initialization.
                #[inline]
                pub const fn zeroed() -> Self {
                    Self([0u8; CT_LEN])
                }
            }

            impl fmt::Debug for Ciphertext {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    write!(f, concat!($doc_name, "::Ciphertext([{} bytes])"), CT_LEN)
                }
            }

            #[doc = concat!($doc_name, " KEM marker type implementing [`quantaegis_core::Kem`].")]
            pub struct $kem_type;

            impl $kem_type {
                /// Generates a fresh key pair directly into caller-owned storage without creating
                /// serialized stack copies of the decapsulation key (`FIPS 203, Algorithm 19`).
                pub fn keygen_into<R: CryptoRng + ?Sized>(
                    rng: &mut R,
                    ek_out: &mut EncapsulationKey,
                    dk_out: &mut DecapsulationKey,
                ) -> Result<()> {
                    dk_out.zeroize();
                    let mut d = SecretBytes::new([0u8; SEED_LEN]);
                    let mut z = SecretBytes::new([0u8; SEED_LEN]);
                    rng.try_fill_bytes(d.expose_secret_mut())?;
                    rng.try_fill_bytes(z.expose_secret_mut())?;

                    mlkem_keygen_internal_into::<$k, $eta1, EK_LEN, DK_LEN>(
                        d.expose_secret(),
                        z.expose_secret(),
                        &mut ek_out.0,
                        dk_out.bytes.expose_secret_mut(),
                    );
                    dk_out.initialized = true;
                    Ok(())
                }

                /// Encapsulates directly into caller-owned `ct_out` and `ss_out` without leaving
                /// an unwiped stack copy of the shared secret (`FIPS 203, Algorithm 20`).
                pub fn encaps_into<R: CryptoRng + ?Sized>(
                    ek: &EncapsulationKey,
                    rng: &mut R,
                    ct_out: &mut Ciphertext,
                    ss_out: &mut SharedSecret,
                ) -> Result<()> {
                    EncapsulationKeyRef(ek.as_bytes()).encaps_into(rng, ct_out, ss_out)
                }

                /// Validates a borrowed decapsulation key and decapsulates a borrowed ciphertext.
                ///
                /// Checks the key as in [`DecapsulationKey::from_bytes`] before checking the
                /// exact ciphertext length. Errors leave `ss_out` unchanged. As with
                /// [`Self::decaps_into`], implicit rejection applies to exact-length ciphertexts.
                /// For repeated calls with a validated key, use [`Self::decaps_into`].
                pub fn decaps_bytes_into(
                    dk: &[u8],
                    ct: &[u8],
                    ss_out: &mut SharedSecret,
                ) -> Result<()> {
                    let dk = validate_decapsulation_key_ref::<$k, EK_LEN, DK_LEN>(dk)?;
                    let ct = ct.try_into().map_err(|_| Error::InvalidLength {
                        expected: CT_LEN,
                        actual: ct.len(),
                    })?;
                    mlkem_decaps_internal_into::<$k, $eta1, $eta2, $du, $dv, EK_LEN, DK_LEN, CT_LEN>(
                        dk, ct, ss_out,
                    );
                    Ok(())
                }

                /// Decapsulates directly into caller-owned `ss_out` without leaving an unwiped
                /// stack copy of the shared secret (`FIPS 203, Algorithm 21`).
                ///
                /// Returns [`Error::InvalidDecapsulationKey`] if `dk` is an uninitialized or
                /// zeroized placeholder.
                pub fn decaps_into(
                    dk: &DecapsulationKey,
                    ct: &Ciphertext,
                    ss_out: &mut SharedSecret,
                ) -> Result<()> {
                    Self::decaps_ciphertext_into(dk, ct.as_bytes(), ss_out)
                }

                /// Like [`Self::decaps_into`], with a borrowed fixed-length ciphertext.
                /// An uninitialized or zeroized key leaves the output unchanged.
                /// Implicit rejection applies to all ciphertexts of the required length.
                pub fn decaps_ciphertext_into(
                    dk: &DecapsulationKey,
                    ct: &[u8; CT_LEN],
                    ss_out: &mut SharedSecret,
                ) -> Result<()> {
                    if !dk.initialized {
                        return Err(Error::InvalidDecapsulationKey);
                    }
                    mlkem_decaps_internal_into::<$k, $eta1, $eta2, $du, $dv, EK_LEN, DK_LEN, CT_LEN>(
                        dk.expose_bytes(),
                        ct,
                        ss_out,
                    );
                    Ok(())
                }
            }

            impl Kem for $kem_type {
                type EncapsulationKey = EncapsulationKey;
                type DecapsulationKey = DecapsulationKey;
                type Ciphertext = Ciphertext;
                type SharedSecret = SharedSecret;

                /// Generates a fresh key pair (`FIPS 203, Algorithm 19: ML-KEM.KeyGen()`).
                ///
                /// Note: returning secret key material by value in safe Rust can leave an
                /// unzeroized copy in the callee's return staging slot; FIPS/zeroization-critical
                /// callers should use `keygen_into` directly into caller-owned storage.
                fn keygen<R: CryptoRng + ?Sized>(
                    rng: &mut R,
                ) -> Result<(Self::EncapsulationKey, Self::DecapsulationKey)> {
                    let mut res = Ok((EncapsulationKey::zeroed(), DecapsulationKey::zeroed()));
                    if let Ok((ref mut ek, ref mut dk)) = res
                        && let Err(e) = Self::keygen_into(rng, ek, dk)
                    {
                        res = Err(e);
                    }
                    res
                }

                /// Encapsulates a shared secret to `ek` (`FIPS 203, Algorithm 20: ML-KEM.Encaps()`).
                ///
                /// Note: returning `SharedSecret` by value in safe Rust can leave an unzeroized
                /// copy in the callee's return staging slot; FIPS/zeroization-critical callers
                /// should use `encaps_into` directly into caller-owned storage.
                fn encaps<R: CryptoRng + ?Sized>(
                    ek: &Self::EncapsulationKey,
                    rng: &mut R,
                ) -> Result<(Self::Ciphertext, Self::SharedSecret)> {
                    let mut res = Ok((Ciphertext::zeroed(), SharedSecret::new([0u8; 32])));
                    if let Ok((ref mut ct, ref mut ss)) = res
                        && let Err(e) = Self::encaps_into(ek, rng, ct, ss)
                    {
                        res = Err(e);
                    }
                    res
                }

                /// Decapsulates `ct` using `dk` (`FIPS 203, Algorithm 21: ML-KEM.Decaps()`).
                ///
                /// Note: returning `SharedSecret` by value in safe Rust can leave an unzeroized
                /// copy in the callee's return staging slot; FIPS/zeroization-critical callers
                /// should use `decaps_into` directly into caller-owned storage.
                fn decaps(
                    dk: &Self::DecapsulationKey,
                    ct: &Self::Ciphertext,
                ) -> Result<Self::SharedSecret> {
                    let mut res = Ok(SharedSecret::new([0u8; 32]));
                    if let Ok(ref mut ss) = res
                        && let Err(e) = Self::decaps_into(dk, ct, ss)
                    {
                        res = Err(e);
                    }
                    res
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
                    let mut pair = (EncapsulationKey::zeroed(), DecapsulationKey::zeroed());
                    keygen_internal_into(d, z, &mut pair.0, &mut pair.1);
                    pair
                }

                /// FIPS 203, Algorithm 16. Overwrites both outputs with keys derived
                /// from the supplied seeds. Use fresh, independent seeds per key.
                pub fn keygen_internal_into(
                    d: &[u8; SEED_LEN],
                    z: &[u8; SEED_LEN],
                    ek: &mut EncapsulationKey,
                    dk: &mut DecapsulationKey,
                ) {
                    dk.initialized = false;
                    mlkem_keygen_internal_into::<$k, $eta1, EK_LEN, DK_LEN>(
                        d,
                        z,
                        &mut ek.0,
                        dk.bytes.expose_secret_mut(),
                    );
                    dk.initialized = true;
                }

                /// `ML-KEM.Encaps_internal(ek, m)` (FIPS 203, Algorithm 17).
                pub fn encaps_internal(
                    ek: &EncapsulationKey,
                    m: &[u8; SEED_LEN],
                ) -> (Ciphertext, SharedSecret) {
                    let mut pair = (Ciphertext::zeroed(), SharedSecret::new([0u8; 32]));
                    encaps_internal_into(&EncapsulationKeyRef(ek.as_bytes()), m, &mut pair.0.0, &mut pair.1);
                    pair
                }

                /// FIPS 203, Algorithm 17 with a checked borrowed key and caller-owned outputs.
                /// For test vectors and protocol implementations only. Never reuse `m`.
                pub fn encaps_internal_into(
                    ek: &EncapsulationKeyRef<'_>,
                    m: &[u8; SEED_LEN],
                    ct_out: &mut [u8; CT_LEN],
                    ss_out: &mut SharedSecret,
                ) {
                    mlkem_encaps_internal_into::<$k, $eta1, $eta2, $du, $dv, EK_LEN, CT_LEN>(
                        ek.0, m, ct_out, ss_out,
                    );
                }

                /// `ML-KEM.Decaps_internal(dk, c)` (FIPS 203, Algorithm 18).
                ///
                /// # Preconditions
                /// `dk` MUST be an initialized, validated [`DecapsulationKey`] produced by
                /// [`DecapsulationKey::from_bytes`], [`Kem::keygen`], `keygen_into`, or
                /// [`keygen_internal`] — never an uninitialized [`DecapsulationKey::zeroed`]
                /// placeholder or a previously zeroized key. Unlike [`Kem::decaps`] and
                /// `decaps_into`, this raw KAT entry point is infallible and relies on the caller
                /// to uphold this precondition (checked via `debug_assert!` in debug builds).
                pub fn decaps_internal(
                    dk: &DecapsulationKey,
                    ct: &Ciphertext,
                ) -> SharedSecret {
                    debug_assert!(
                        dk.initialized,
                        "hazmat::decaps_internal requires an initialized DecapsulationKey"
                    );
                    let mut ss = SharedSecret::new([0u8; 32]);
                    mlkem_decaps_internal_into::<$k, $eta1, $eta2, $du, $dv, EK_LEN, DK_LEN, CT_LEN>(
                        dk.expose_bytes(),
                        ct.as_bytes(),
                        &mut ss,
                    );
                    ss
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

    #[cfg(feature = "hazmat")]
    #[test]
    fn seeded_in_place_outputs_match_randomized_entry_points() -> Result<()> {
        macro_rules! check {
            ($scheme:ident,$p:ident) => {{
                let mut rng = FailAfterNCalls {
                    succeed_calls: 3,
                    calls: 0,
                };
                let (ek, dk) = $scheme::keygen(&mut rng)?;
                let mut public = $p::EncapsulationKey::zeroed();
                let mut secret = $p::DecapsulationKey::zeroed();
                $p::hazmat::keygen_internal_into(
                    &[0xa5; 32],
                    &[0xa5; 32],
                    &mut public,
                    &mut secret,
                );
                assert_eq!(ek.as_bytes(), public.as_bytes());
                assert!(dk.expose_bytes() == secret.expose_bytes());
                let borrowed = $p::EncapsulationKeyRef::from_bytes(public.as_bytes())?;
                let (expected, shared) = $scheme::encaps(&ek, &mut rng)?;
                let mut ct = [0x55; $p::CT_LEN];
                let mut ss = quantaegis_core::SharedSecret::new([0; 32]);
                $p::hazmat::encaps_internal_into(&borrowed, &[0xa5; 32], &mut ct, &mut ss);
                assert_eq!(expected.as_bytes(), &ct);
                assert!(shared.expose_secret() == ss.expose_secret());
                $scheme::decaps_ciphertext_into(&secret, &ct, &mut ss)?;
                assert!(shared.expose_secret() == ss.expose_secret());
            }};
        }
        check!(MlKem512, ml_kem_512);
        check!(MlKem768, ml_kem_768);
        check!(MlKem1024, ml_kem_1024);
        Ok(())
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
        let borrowed =
            ml_kem_768::EncapsulationKeyRef::from_bytes(ek.as_bytes()).expect("valid key");
        let mut ct = ml_kem_768::Ciphertext::from_bytes(&[0x31; ml_kem_768::CT_LEN])
            .expect("exact ciphertext length");
        let mut ss = quantaegis_core::SharedSecret::new([0x42; 32]);
        assert_eq!(
            borrowed.encaps_into(&mut fail_rng, &mut ct, &mut ss),
            Err(Error::RngFailure)
        );
        assert_eq!(ct.as_bytes(), &[0x31; ml_kem_768::CT_LEN]);
        assert_eq!(ss.expose_secret(), &[0x42; 32]);
    }

    #[test]
    fn placeholder_and_zeroized_decapsulation_keys_are_rejected() {
        use quantaegis_core::{SharedSecret, Zeroize};

        let ct = ml_kem_768::Ciphertext::zeroed();
        let placeholder = ml_kem_768::DecapsulationKey::zeroed();
        let mut ss = SharedSecret::new([0xAA; 32]);

        assert!(matches!(
            placeholder.validate(),
            Err(Error::InvalidDecapsulationKey)
        ));
        assert!(matches!(
            MlKem768::decaps(&placeholder, &ct),
            Err(Error::InvalidDecapsulationKey)
        ));
        assert!(matches!(
            MlKem768::decaps_into(&placeholder, &ct, &mut ss),
            Err(Error::InvalidDecapsulationKey)
        ));
        assert_eq!(ss.expose_secret(), &[0xAA; 32]);

        let mut ok_rng = FailAfterNCalls {
            succeed_calls: 2,
            calls: 0,
        };
        let mut ek = ml_kem_768::EncapsulationKey::zeroed();
        let mut dk = ml_kem_768::DecapsulationKey::zeroed();
        MlKem768::keygen_into(&mut ok_rng, &mut ek, &mut dk).expect("keygen_into succeeds");
        dk.validate().expect("generated key passes §7.3 check");

        dk.zeroize();
        assert!(matches!(dk.validate(), Err(Error::InvalidDecapsulationKey)));
        assert!(matches!(
            MlKem768::decaps(&dk, &ct),
            Err(Error::InvalidDecapsulationKey)
        ));
        assert!(matches!(
            MlKem768::decaps_into(&dk, &ct, &mut ss),
            Err(Error::InvalidDecapsulationKey)
        ));
    }
}
