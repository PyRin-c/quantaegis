//! **X-Wing** general-purpose hybrid post-quantum KEM (`ML-KEM-768` + `X25519`)
//! conforming to **`draft-connolly-cfrg-xwing-kem-11`** (IRTF CFRG Internet-Draft, revision `-11`).
//!
//! # Specification Notes (`draft-connolly-cfrg-xwing-kem-11`)
//! - **Status**: Internet-Draft (not yet an RFC); wire format and combiner match revision `-11`
//!   (`XWingLabel = 0x5c2e2f2f5e5c` appended at the end of the `SHA3-256` combiner input) and
//!   are verified against all official test vectors in `spec/test-vectors.json`.
//!
//! # Wire Sizes
//! - Encapsulation (public) key: **1,216 bytes** (`pk_M[1184] || pk_X[32]`)
//! - Decapsulation (private) key: **32 bytes** (root seed `sk`, expanded via `SHAKE256(sk, 96)`)
//! - Ciphertext: **1,120 bytes** (`ct_M[1088] || ct_X[32]`)
//! - Shared secret: **32 bytes** (`SHA3-256(ss_M || ss_X || ct_X || pk_X || 0x5c2e2f2f5e5c)`)

use core::fmt;

use quantaegis_core::{CryptoRng, Error, Kem, Result, SecretBytes, SharedSecret, Zeroize};
use quantaegis_ml_kem::{MlKem768, ml_kem_768};
use quantaegis_sha3::{Sha3_256, Shake256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};

/// X-Wing 6-byte domain separation label (`\./^\` -> hex `5c2e2f2f5e5c`).
pub const XWING_LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

/// Encapsulation (public) key length in bytes (`1184 + 32 = 1216`).
pub const EK_LEN: usize = ml_kem_768::EK_LEN + 32;

/// Decapsulation (private) key seed length in bytes (`32`).
pub const DK_LEN: usize = 32;

/// Ciphertext length in bytes (`1088 + 32 = 1120`).
pub const CT_LEN: usize = ml_kem_768::CT_LEN + 32;

/// Deterministic encapsulation seed length in bytes (`32` ML-KEM + `32` X25519 = `64`).
pub const ENCAPS_SEED_LEN: usize = 64;

/// Shared secret length in bytes (`32`).
pub const SHARED_SECRET_LEN: usize = 32;

/// Validated X-Wing encapsulation (public) key (`pk_M || pk_X`, 1,216 bytes).
#[derive(Clone, Eq, PartialEq)]
pub struct EncapsulationKey([u8; EK_LEN]);

impl EncapsulationKey {
    /// Parses and validates an X-Wing public key.
    ///
    /// Checks exact length (`1216`) and runs the mandatory FIPS 203 Section 7.2 modulus check on
    /// the embedded ML-KEM-768 encapsulation key (`bytes[..1184]`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::validate_bytes(bytes)?;
        let mut out = [0u8; EK_LEN];
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    /// Performs the same checks as [`Self::from_bytes`] without retaining a copy.
    pub fn validate_bytes(bytes: &[u8]) -> Result<()> {
        if bytes.len() != EK_LEN {
            return Err(Error::InvalidLength {
                expected: EK_LEN,
                actual: bytes.len(),
            });
        }
        // Validate embedded ML-KEM-768 key per FIPS 203 Section 7.2
        ml_kem_768::EncapsulationKey::validate_bytes(&bytes[..ml_kem_768::EK_LEN])
    }

    /// Returns the canonical 1,216-byte representation (`pk_M || pk_X`).
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; EK_LEN] {
        &self.0
    }
}

impl fmt::Debug for EncapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "XWing::EncapsulationKey([{EK_LEN} bytes])")
    }
}

/// X-Wing compact decapsulation (private) key (32-byte root seed).
///
/// Automatically zeroized on drop and redacted in `Debug` output.
pub struct DecapsulationKey(SecretBytes<DK_LEN>);

impl DecapsulationKey {
    /// Imports a 32-byte X-Wing private seed.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::validate_bytes(bytes)?;
        let mut seed = SecretBytes::new([0u8; DK_LEN]);
        seed.expose_secret_mut().copy_from_slice(bytes);
        Ok(Self(seed))
    }

    /// Performs the same checks as [`Self::from_bytes`] without retaining a copy.
    pub fn validate_bytes(bytes: &[u8]) -> Result<()> {
        if bytes.len() != DK_LEN {
            return Err(Error::InvalidLength {
                expected: DK_LEN,
                actual: bytes.len(),
            });
        }
        Ok(())
    }

    /// Explicitly borrows the underlying 32-byte secret seed.
    #[inline]
    pub const fn expose_bytes(&self) -> &[u8; DK_LEN] {
        self.0.expose_secret()
    }

    /// Derives the corresponding 1,216-byte [`EncapsulationKey`] deterministically from this seed.
    pub fn encapsulation_key(&self) -> EncapsulationKey {
        expand_decapsulation_key(self.expose_bytes(), |_, _, pk_m, pk_x| {
            let mut ek = [0u8; EK_LEN];
            ek[..ml_kem_768::EK_LEN].copy_from_slice(pk_m.as_bytes());
            ek[ml_kem_768::EK_LEN..].copy_from_slice(pk_x.as_bytes());
            EncapsulationKey(ek)
        })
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
        write!(f, "XWing::DecapsulationKey([REDACTED; {DK_LEN} bytes])")
    }
}

/// X-Wing encapsulated ciphertext (`ct_M || ct_X`, 1,120 bytes).
#[derive(Clone, Eq, PartialEq)]
pub struct Ciphertext([u8; CT_LEN]);

impl Ciphertext {
    /// Parses a 1,120-byte X-Wing ciphertext.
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

    /// Returns the canonical 1,120-byte representation (`ct_M || ct_X`).
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; CT_LEN] {
        &self.0
    }
}

impl fmt::Debug for Ciphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "XWing::Ciphertext([{CT_LEN} bytes])")
    }
}

/// `expandDecapsulationKey(sk)` per `draft-connolly-cfrg-xwing-kem`.
///
/// Expands the 32-byte root seed via `SHAKE256(sk, 96)` into ML-KEM-768 `(d, z)` and X25519 `sk_X`.
/// Keep the expanded key pair in this scope instead of returning it by value.
fn expand_decapsulation_key<T>(
    sk: &[u8; DK_LEN],
    use_keys: impl FnOnce(
        &ml_kem_768::DecapsulationKey,
        &X25519Secret,
        &ml_kem_768::EncapsulationKey,
        &X25519PublicKey,
    ) -> T,
) -> T {
    let mut expanded = SecretBytes::new([0u8; 96]);
    Shake256::xof(sk, expanded.expose_secret_mut());
    let (parts, _) = expanded.expose_secret().as_chunks::<32>();
    let mut ek = ml_kem_768::EncapsulationKey::zeroed();
    let mut dk = ml_kem_768::DecapsulationKey::zeroed();
    ml_kem_768::hazmat::keygen_internal_into(&parts[0], &parts[1], &mut ek, &mut dk);
    let sk_x = X25519Secret::from(parts[2]);
    expanded.zeroize();
    let pk_x = X25519PublicKey::from(&sk_x);
    use_keys(&dk, &sk_x, &ek, &pk_x)
}

/// X-Wing SHA3-256 Combiner: `SHA3-256(ss_M || ss_X || ct_X || pk_X || XWING_LABEL)`.
fn combiner(ss_m: &[u8; 32], ss_x: &[u8; 32], ct_x: &[u8; 32], pk_x: &[u8; 32]) -> SharedSecret {
    SharedSecret::new(Sha3_256::digest_chunks(&[
        ss_m,
        ss_x,
        ct_x,
        pk_x,
        &XWING_LABEL,
    ]))
}

/// **X-Wing** hybrid KEM (`ML-KEM-768` + `X25519`) implementing [`quantaegis_core::Kem`].
pub struct XWing;

impl XWing {
    /// Decapsulates a borrowed ciphertext (draft-connolly-cfrg-xwing-kem-11, Decapsulate).
    /// Checks its length exactly as [`Ciphertext::from_bytes`] does.
    pub fn decaps_bytes(dk: &DecapsulationKey, ct: &[u8]) -> Result<SharedSecret> {
        let encoded = ct.try_into().map_err(|_| Error::InvalidLength {
            expected: CT_LEN,
            actual: ct.len(),
        })?;
        decaps_internal_raw(dk, encoded)
    }
}

impl Kem for XWing {
    type EncapsulationKey = EncapsulationKey;
    type DecapsulationKey = DecapsulationKey;
    type Ciphertext = Ciphertext;
    type SharedSecret = SharedSecret;

    fn keygen<R: CryptoRng + ?Sized>(
        rng: &mut R,
    ) -> Result<(Self::EncapsulationKey, Self::DecapsulationKey)> {
        let mut sk = SecretBytes::new([0u8; DK_LEN]);
        rng.try_fill_bytes(sk.expose_secret_mut())?;
        Ok(keygen_derand_raw(sk.expose_secret()))
    }

    fn encaps<R: CryptoRng + ?Sized>(
        ek: &Self::EncapsulationKey,
        rng: &mut R,
    ) -> Result<(Self::Ciphertext, Self::SharedSecret)> {
        let mut eseed = SecretBytes::new([0u8; ENCAPS_SEED_LEN]);
        rng.try_fill_bytes(eseed.expose_secret_mut())?;
        encaps_derand_raw(ek, eseed.expose_secret())
    }

    fn decaps(dk: &Self::DecapsulationKey, ct: &Self::Ciphertext) -> Result<Self::SharedSecret> {
        decaps_internal_raw(dk, ct.as_bytes())
    }
}

fn keygen_derand_raw(sk: &[u8; DK_LEN]) -> (EncapsulationKey, DecapsulationKey) {
    let dk = DecapsulationKey(SecretBytes::new(*sk));
    (dk.encapsulation_key(), dk)
}

fn encaps_derand_raw(
    ek: &EncapsulationKey,
    eseed: &[u8; ENCAPS_SEED_LEN],
) -> Result<(Ciphertext, SharedSecret)> {
    let pk_m = ml_kem_768::EncapsulationKeyRef::from_bytes(&ek.0[..ml_kem_768::EK_LEN])?;
    let mut pk_x_bytes = [0u8; 32];
    pk_x_bytes.copy_from_slice(&ek.0[ml_kem_768::EK_LEN..]);
    let pk_x = X25519PublicKey::from(pk_x_bytes);

    let (seeds, _) = eseed.as_chunks::<32>();
    let mut ct = [0u8; CT_LEN];
    let (ct_m, ct_tail) = ct
        .split_first_chunk_mut::<{ ml_kem_768::CT_LEN }>()
        .ok_or(Error::InvalidCiphertext)?;
    let mut mlkem_ss = SharedSecret::new([0; 32]);
    ml_kem_768::hazmat::encaps_internal_into(&pk_m, &seeds[0], ct_m, &mut mlkem_ss);
    let eph_sk_x = X25519Secret::from(seeds[1]);
    let ct_x = X25519PublicKey::from(&eph_sk_x);
    let x25519_ss = eph_sk_x.diffie_hellman(&pk_x);

    let ss = combiner(
        mlkem_ss.expose_secret(),
        x25519_ss.as_bytes(),
        ct_x.as_bytes(),
        pk_x.as_bytes(),
    );

    ct_tail.copy_from_slice(ct_x.as_bytes());

    Ok((Ciphertext(ct), ss))
}

fn decaps_internal_raw(dk: &DecapsulationKey, ct: &[u8; CT_LEN]) -> Result<SharedSecret> {
    let (ct_m, ct_tail) = ct
        .split_first_chunk::<{ ml_kem_768::CT_LEN }>()
        .ok_or(Error::InvalidCiphertext)?;
    let mut ct_x_bytes = [0u8; 32];
    ct_x_bytes.copy_from_slice(ct_tail);
    let ct_x = X25519PublicKey::from(ct_x_bytes);

    expand_decapsulation_key(dk.expose_bytes(), |mlkem_dk, sk_x, _, pk_x| {
        let mut mlkem_ss = SharedSecret::new([0; 32]);
        MlKem768::decaps_ciphertext_into(mlkem_dk, ct_m, &mut mlkem_ss)?;
        let dh_secret = sk_x.diffie_hellman(&ct_x);
        Ok(combiner(
            mlkem_ss.expose_secret(),
            dh_secret.as_bytes(),
            ct_x.as_bytes(),
            pk_x.as_bytes(),
        ))
    })
}

/// Deterministic X-Wing internal algorithms (`GenerateKeyPairDerand` / `EncapsulateDerand`)
/// for specification test-vector validation (requires Cargo feature `hazmat`).
///
/// **Hazardous Materials**: Never pass static or reused seeds in production.
#[cfg(feature = "hazmat")]
pub mod hazmat {
    use quantaegis_core::{Result, SharedSecret};

    use super::{
        Ciphertext, DK_LEN, DecapsulationKey, ENCAPS_SEED_LEN, EncapsulationKey,
        decaps_internal_raw, encaps_derand_raw, keygen_derand_raw,
    };

    /// `GenerateKeyPairDerand(sk)` per `draft-connolly-cfrg-xwing-kem-11`.
    pub fn keygen_derand(sk: &[u8; DK_LEN]) -> (EncapsulationKey, DecapsulationKey) {
        keygen_derand_raw(sk)
    }

    /// `EncapsulateDerand(pk, eseed)` per `draft-connolly-cfrg-xwing-kem-11`.
    ///
    /// `eseed[0..32]` seeds ML-KEM-768 encapsulation; `eseed[32..64]` is the ephemeral X25519 scalar.
    pub fn encaps_derand(
        ek: &EncapsulationKey,
        eseed: &[u8; ENCAPS_SEED_LEN],
    ) -> Result<(Ciphertext, SharedSecret)> {
        encaps_derand_raw(ek, eseed)
    }

    /// `Decapsulate(ct, sk)` per `draft-connolly-cfrg-xwing-kem-11`.
    pub fn decaps_internal(dk: &DecapsulationKey, ct: &Ciphertext) -> Result<SharedSecret> {
        decaps_internal_raw(dk, ct.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quantaegis_sha3::Shake128;

    struct TestRng(quantaegis_sha3::Shake128Reader);

    impl CryptoRng for TestRng {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
            self.0.squeeze(dest);
            Ok(())
        }
    }

    fn hex32(hex: &str) -> [u8; 32] {
        assert_eq!(hex.len(), 64);
        let b = hex.as_bytes();
        let mut out = [0u8; 32];
        for i in 0..32 {
            let hi = match b[2 * i] {
                b'0'..=b'9' => b[2 * i] - b'0',
                b'a'..=b'f' => b[2 * i] - b'a' + 10,
                _ => 0,
            };
            let lo = match b[2 * i + 1] {
                b'0'..=b'9' => b[2 * i + 1] - b'0',
                b'a'..=b'f' => b[2 * i + 1] - b'a' + 10,
                _ => 0,
            };
            out[i] = (hi << 4) | lo;
        }
        out
    }

    #[test]
    fn xwing_roundtrip_and_tamper_resistance() {
        let mut xof = Shake128::new();
        xof.update(b"quantaegis-hybrid-xwing-test");
        let mut rng = TestRng(xof.finalize_xof());

        let (ek, dk) = XWing::keygen(&mut rng)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(ek.as_bytes().len(), 1216);
        assert_eq!(dk.expose_bytes().len(), 32);
        assert_eq!(dk.encapsulation_key(), ek);

        let (ct, ss_enc) = XWing::encaps(&ek, &mut rng)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(ct.as_bytes().len(), 1120);

        let ss_dec = XWing::decaps(&dk, &ct)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert!(ss_enc.ct_eq(&ss_dec).into_bool());

        // Tamper ML-KEM-768 portion of ciphertext -> implicit rejection alters combined ss
        let mut tampered_mlkem = *ct.as_bytes();
        tampered_mlkem[0] ^= 0x01;
        let Ok(ct_bad_mlkem) = Ciphertext::from_bytes(&tampered_mlkem) else {
            unreachable!();
        };
        let ss_bad_mlkem = XWing::decaps(&dk, &ct_bad_mlkem)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert!(!ss_bad_mlkem.ct_eq(&ss_enc).into_bool());

        // Tamper X25519 portion of ciphertext -> alters combined ss
        let mut tampered_x25519 = *ct.as_bytes();
        tampered_x25519[ml_kem_768::CT_LEN] ^= 0x01;
        let Ok(ct_bad_x25519) = Ciphertext::from_bytes(&tampered_x25519) else {
            unreachable!();
        };
        let ss_bad_x25519 = XWing::decaps(&dk, &ct_bad_x25519)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert!(!ss_bad_x25519.ct_eq(&ss_enc).into_bool());
    }

    #[test]
    fn xwing_rejects_malformed_ml_kem_public_key_modulus() {
        let sk = [0x42u8; 32];
        let (ek, _dk) = keygen_derand_raw(&sk);
        let mut bad_ek = *ek.as_bytes();
        bad_ek[0] = 0x01;
        bad_ek[1] = (bad_ek[1] & 0xF0) | 0x0D; // coeff 0 = 3329
        assert_eq!(
            EncapsulationKey::from_bytes(&bad_ek),
            Err(Error::InvalidEncapsulationKey)
        );
    }

    #[test]
    fn xwing_from_bytes_rejects_zero_and_off_by_one_lengths() {
        let sk = [0x42u8; 32];
        let (ek, _dk) = keygen_derand_raw(&sk);

        // EncapsulationKey::from_bytes: 0, EK_LEN - 1, EK_LEN + 1
        assert_eq!(
            EncapsulationKey::from_bytes(&[]),
            Err(Error::InvalidLength {
                expected: EK_LEN,
                actual: 0,
            })
        );
        assert_eq!(
            EncapsulationKey::from_bytes(&ek.as_bytes()[..EK_LEN - 1]),
            Err(Error::InvalidLength {
                expected: EK_LEN,
                actual: EK_LEN - 1,
            })
        );
        let mut ek_plus_one = [0u8; EK_LEN + 1];
        ek_plus_one[..EK_LEN].copy_from_slice(ek.as_bytes());
        assert_eq!(
            EncapsulationKey::from_bytes(&ek_plus_one),
            Err(Error::InvalidLength {
                expected: EK_LEN,
                actual: EK_LEN + 1,
            })
        );

        // DecapsulationKey::from_bytes: 0, DK_LEN - 1, DK_LEN + 1
        assert_eq!(
            DecapsulationKey::from_bytes(&[]).err(),
            Some(Error::InvalidLength {
                expected: DK_LEN,
                actual: 0,
            })
        );
        assert_eq!(
            DecapsulationKey::from_bytes(&[0x42u8; DK_LEN - 1]).err(),
            Some(Error::InvalidLength {
                expected: DK_LEN,
                actual: DK_LEN - 1,
            })
        );
        assert_eq!(
            DecapsulationKey::from_bytes(&[0x42u8; DK_LEN + 1]).err(),
            Some(Error::InvalidLength {
                expected: DK_LEN,
                actual: DK_LEN + 1,
            })
        );

        // Ciphertext::from_bytes: 0, CT_LEN - 1, CT_LEN + 1
        assert_eq!(
            Ciphertext::from_bytes(&[]),
            Err(Error::InvalidLength {
                expected: CT_LEN,
                actual: 0,
            })
        );
        assert_eq!(
            Ciphertext::from_bytes(&[0u8; CT_LEN - 1]),
            Err(Error::InvalidLength {
                expected: CT_LEN,
                actual: CT_LEN - 1,
            })
        );
        assert_eq!(
            Ciphertext::from_bytes(&[0u8; CT_LEN + 1]),
            Err(Error::InvalidLength {
                expected: CT_LEN,
                actual: CT_LEN + 1,
            })
        );
    }

    #[test]
    fn xwing_matches_independent_go_stdlib_cfrg_reference_kat() {
        // Cross-verified bit-for-bit against Go 1.27.4 stdlib (crypto/mlkem + crypto/ecdh X25519 + crypto/sha3)
        let sk = [0x7fu8; 32];
        let eseed = [0x3eu8; 64];
        let (ek, dk) = keygen_derand_raw(&sk);
        let (ct, ss1) = encaps_derand_raw(&ek, &eseed)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert!(matches!(
            XWing::decaps_bytes(&dk, &ct.as_bytes()[1..]),
            Err(Error::InvalidLength { expected: CT_LEN, actual }) if actual == CT_LEN - 1
        ));
        let ss2 = XWing::decaps_bytes(&dk, ct.as_bytes())
            .ok()
            .unwrap_or_else(|| unreachable!());

        assert_eq!(
            Sha3_256::digest(ek.as_bytes()),
            hex32("6601edc8a6d170d6f4871c5aa5a4eaf9a49ce6b1c46bc8912d5d8beccbf7eeee")
        );
        assert_eq!(
            Sha3_256::digest(ct.as_bytes()),
            hex32("d9c8a42a28854ef7a4f7e3b3f4dbbed20582859c4f2c868135197a1af456fe47")
        );
        assert_eq!(
            ss1.expose_secret(),
            &hex32("619ad73cda73270d9444e15f2f1b433aad8c08f18507a7511ce64406226a3f09")
        );
        assert!(ss1.ct_eq(&ss2).into_bool());
    }
}
