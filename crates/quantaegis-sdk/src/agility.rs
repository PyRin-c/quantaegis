//! Crypto-agile self-describing key containers supporting seamless algorithm migration.

use core::fmt;

use quantaegis_core::{CryptoRng, Error, Kem, Result, SharedSecret, Zeroize};
use quantaegis_hybrid::{XWing, xwing};
use quantaegis_ml_kem::{MlKem512, MlKem768, MlKem1024, ml_kem_512, ml_kem_768, ml_kem_1024};

#[cfg(feature = "os-rng")]
use crate::OsRng;
use crate::algorithm::KemAlgorithm;
use crate::policy::SecurityPolicy;

const PUBLIC_WIRE_MAGIC: &[u8; 4] = b"QAPK";
const SECRET_WIRE_MAGIC: &[u8; 4] = b"QASK";
const WIRE_VERSION: u8 = 0x01;

fn kem_header(magic: [u8; 4], alg: KemAlgorithm) -> [u8; 7] {
    let [hi, lo] = alg.wire_id().to_be_bytes();
    [magic[0], magic[1], magic[2], magic[3], WIRE_VERSION, hi, lo]
}

/// Self-describing, validated crypto-agile public encapsulation key.
#[derive(Clone, Eq, PartialEq)]
pub struct AgilePublicKey {
    inner: PublicInner,
}

#[derive(Clone, Eq, PartialEq)]
enum PublicInner {
    MlKem512(Box<ml_kem_512::EncapsulationKey>),
    MlKem768(Box<ml_kem_768::EncapsulationKey>),
    MlKem1024(Box<ml_kem_1024::EncapsulationKey>),
    XWing(Box<xwing::EncapsulationKey>),
}

impl AgilePublicKey {
    /// Returns the KEM algorithm associated with this key.
    #[inline]
    pub const fn algorithm(&self) -> KemAlgorithm {
        match &self.inner {
            PublicInner::MlKem512(_) => KemAlgorithm::MlKem512,
            PublicInner::MlKem768(_) => KemAlgorithm::MlKem768,
            PublicInner::MlKem1024(_) => KemAlgorithm::MlKem1024,
            PublicInner::XWing(_) => KemAlgorithm::XWing,
        }
    }

    /// Returns the raw algorithm-specific encapsulation key bytes.
    pub fn raw_bytes(&self) -> &[u8] {
        match &self.inner {
            PublicInner::MlKem512(ek) => ek.as_bytes(),
            PublicInner::MlKem768(ek) => ek.as_bytes(),
            PublicInner::MlKem1024(ek) => ek.as_bytes(),
            PublicInner::XWing(ek) => ek.as_bytes(),
        }
    }

    /// Imports raw key bytes for an explicit `algorithm` and enforces `policy` + spec validation.
    pub fn from_raw(policy: SecurityPolicy, algorithm: KemAlgorithm, bytes: &[u8]) -> Result<Self> {
        policy.validate_kem(algorithm)?;
        let inner = match algorithm {
            KemAlgorithm::MlKem512 => {
                PublicInner::MlKem512(Box::new(ml_kem_512::EncapsulationKey::from_bytes(bytes)?))
            }
            KemAlgorithm::MlKem768 => {
                PublicInner::MlKem768(Box::new(ml_kem_768::EncapsulationKey::from_bytes(bytes)?))
            }
            KemAlgorithm::MlKem1024 => {
                PublicInner::MlKem1024(Box::new(ml_kem_1024::EncapsulationKey::from_bytes(bytes)?))
            }
            KemAlgorithm::XWing => {
                PublicInner::XWing(Box::new(xwing::EncapsulationKey::from_bytes(bytes)?))
            }
        };
        Ok(Self { inner })
    }

    /// Header for this key. Append [`Self::raw_bytes`] to serialize it.
    pub fn wire_header(&self) -> [u8; 7] {
        kem_header(*PUBLIC_WIRE_MAGIC, self.algorithm())
    }

    /// Checks the policy and raw key as in [`Self::from_raw`] without allocating a key.
    /// Append the same `raw` bytes to the returned header to produce the wire format.
    pub fn checked_wire_header(
        policy: SecurityPolicy,
        alg: KemAlgorithm,
        raw: &[u8],
    ) -> Result<[u8; 7]> {
        policy.validate_kem(alg)?;
        match alg {
            KemAlgorithm::MlKem512 => ml_kem_512::EncapsulationKey::validate_bytes(raw)?,
            KemAlgorithm::MlKem768 => ml_kem_768::EncapsulationKey::validate_bytes(raw)?,
            KemAlgorithm::MlKem1024 => ml_kem_1024::EncapsulationKey::validate_bytes(raw)?,
            KemAlgorithm::XWing => xwing::EncapsulationKey::validate_bytes(raw)?,
        }
        Ok(kem_header(*PUBLIC_WIRE_MAGIC, alg))
    }

    /// Validates the complete wire frame under `policy` and borrows its raw key bytes.
    pub fn parse_wire_bytes(policy: SecurityPolicy, bytes: &[u8]) -> Result<(KemAlgorithm, &[u8])> {
        let alg = Self::wire_algorithm(bytes)?;
        let raw = &bytes[7..];
        Self::checked_wire_header(policy, alg, raw)?;
        Ok((alg, raw))
    }

    /// Serializes this public key into a self-describing versioned binary format:
    /// `QAPK || 0x01 || alg_id(u16 BE) || raw_key_bytes`.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let raw = self.raw_bytes();
        let mut out = Vec::with_capacity(7 + raw.len());
        out.extend_from_slice(&self.wire_header());
        out.extend_from_slice(raw);
        out
    }

    /// Deserializes a self-describing public key and enforces `policy` + spec key checks.
    ///
    /// Returns [`Error::UnsupportedVersion`] for unknown wire versions and
    /// [`Error::UnsupportedAlgorithm`] for unknown algorithm wire IDs.
    pub fn from_wire_bytes(policy: SecurityPolicy, bytes: &[u8]) -> Result<Self> {
        let alg = Self::wire_algorithm(bytes)?;
        Self::from_raw(policy, alg, &bytes[7..])
    }

    fn wire_algorithm(bytes: &[u8]) -> Result<KemAlgorithm> {
        if bytes.len() < 7 || &bytes[0..4] != PUBLIC_WIRE_MAGIC {
            return Err(Error::InvalidEncapsulationKey);
        }
        if bytes[4] != WIRE_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let alg_id = u16::from_be_bytes([bytes[5], bytes[6]]);
        KemAlgorithm::from_wire_id(alg_id)
    }

    /// Encapsulates a fresh `(kem_ciphertext, shared_secret)` using caller-supplied `rng`.
    pub fn encaps_with_rng<R: CryptoRng>(
        &self,
        policy: SecurityPolicy,
        rng: &mut R,
    ) -> Result<(Vec<u8>, SharedSecret)> {
        self.encaps_with_output(policy, rng, |ct| Ok(ct.to_vec()))
    }

    // Borrow the typed ciphertext just long enough to write its final representation.
    // The shared secret never enters the encoder.
    pub(crate) fn encaps_with_output<R: CryptoRng, T>(
        &self,
        policy: SecurityPolicy,
        rng: &mut R,
        encode: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Result<(T, SharedSecret)> {
        policy.validate_kem(self.algorithm())?;
        match &self.inner {
            PublicInner::MlKem512(ek) => {
                let (ct, ss) = MlKem512::encaps(ek, rng)?;
                Ok((encode(ct.as_bytes())?, ss))
            }
            PublicInner::MlKem768(ek) => {
                let (ct, ss) = MlKem768::encaps(ek, rng)?;
                Ok((encode(ct.as_bytes())?, ss))
            }
            PublicInner::MlKem1024(ek) => {
                let (ct, ss) = MlKem1024::encaps(ek, rng)?;
                Ok((encode(ct.as_bytes())?, ss))
            }
            PublicInner::XWing(ek) => {
                let (ct, ss) = XWing::encaps(ek, rng)?;
                Ok((encode(ct.as_bytes())?, ss))
            }
        }
    }

    /// Encapsulates a fresh `(kem_ciphertext, shared_secret)` using the OS CSPRNG.
    #[cfg(feature = "os-rng")]
    pub fn encaps(&self, policy: SecurityPolicy) -> Result<(Vec<u8>, SharedSecret)> {
        let mut rng = OsRng;
        self.encaps_with_rng(policy, &mut rng)
    }
}

impl fmt::Debug for AgilePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AgilePublicKey({}, {} bytes)",
            self.algorithm().name(),
            self.raw_bytes().len()
        )
    }
}

/// Self-describing crypto-agile secret decapsulation key (automatically zeroized on drop).
pub struct AgileSecretKey {
    inner: SecretInner,
}

enum SecretInner {
    MlKem512(Box<ml_kem_512::DecapsulationKey>),
    MlKem768(Box<ml_kem_768::DecapsulationKey>),
    MlKem1024(Box<ml_kem_1024::DecapsulationKey>),
    // Boxed so `Vec<KemSlot>` reallocations in `KemKeyring` never relocate secret seed bytes.
    XWing(Box<xwing::DecapsulationKey>),
}

impl AgileSecretKey {
    /// Returns the KEM algorithm associated with this secret key.
    #[inline]
    pub const fn algorithm(&self) -> KemAlgorithm {
        match &self.inner {
            SecretInner::MlKem512(_) => KemAlgorithm::MlKem512,
            SecretInner::MlKem768(_) => KemAlgorithm::MlKem768,
            SecretInner::MlKem1024(_) => KemAlgorithm::MlKem1024,
            SecretInner::XWing(_) => KemAlgorithm::XWing,
        }
    }

    /// Explicitly borrows the raw algorithm-specific secret key bytes.
    pub fn expose_raw_bytes(&self) -> &[u8] {
        match &self.inner {
            SecretInner::MlKem512(dk) => dk.expose_bytes(),
            SecretInner::MlKem768(dk) => dk.expose_bytes(),
            SecretInner::MlKem1024(dk) => dk.expose_bytes(),
            SecretInner::XWing(dk) => dk.expose_bytes(),
        }
    }

    /// Imports raw secret key bytes for an explicit `algorithm`, validating policy and FIPS 203 §7.3.
    pub fn from_raw(policy: SecurityPolicy, algorithm: KemAlgorithm, bytes: &[u8]) -> Result<Self> {
        policy.validate_kem(algorithm)?;
        let inner = match algorithm {
            KemAlgorithm::MlKem512 => SecretInner::MlKem512(
                ml_kem_512::DecapsulationKey::from_bytes(bytes).map(Box::new)?,
            ),
            KemAlgorithm::MlKem768 => SecretInner::MlKem768(
                ml_kem_768::DecapsulationKey::from_bytes(bytes).map(Box::new)?,
            ),
            KemAlgorithm::MlKem1024 => SecretInner::MlKem1024(
                ml_kem_1024::DecapsulationKey::from_bytes(bytes).map(Box::new)?,
            ),
            KemAlgorithm::XWing => {
                SecretInner::XWing(xwing::DecapsulationKey::from_bytes(bytes).map(Box::new)?)
            }
        };
        Ok(Self { inner })
    }

    /// Header for this key. Append [`Self::expose_raw_bytes`] to serialize it.
    pub fn wire_header(&self) -> [u8; 7] {
        kem_header(*SECRET_WIRE_MAGIC, self.algorithm())
    }

    /// Checks the policy and raw key as in [`Self::from_raw`] without allocating a key.
    /// Append the same `raw` bytes to the returned header to produce the wire format.
    pub fn checked_wire_header(
        policy: SecurityPolicy,
        alg: KemAlgorithm,
        raw: &[u8],
    ) -> Result<[u8; 7]> {
        policy.validate_kem(alg)?;
        match alg {
            KemAlgorithm::MlKem512 => ml_kem_512::DecapsulationKey::validate_bytes(raw)?,
            KemAlgorithm::MlKem768 => ml_kem_768::DecapsulationKey::validate_bytes(raw)?,
            KemAlgorithm::MlKem1024 => ml_kem_1024::DecapsulationKey::validate_bytes(raw)?,
            KemAlgorithm::XWing => xwing::DecapsulationKey::validate_bytes(raw)?,
        }
        Ok(kem_header(*SECRET_WIRE_MAGIC, alg))
    }

    /// Validates the complete wire frame under `policy` and borrows its raw key bytes.
    pub fn parse_wire_bytes(policy: SecurityPolicy, bytes: &[u8]) -> Result<(KemAlgorithm, &[u8])> {
        let alg = Self::wire_algorithm(bytes)?;
        let raw = &bytes[7..];
        Self::checked_wire_header(policy, alg, raw)?;
        Ok((alg, raw))
    }

    /// Serializes this secret key into a self-describing versioned binary format:
    /// `QASK || 0x01 || alg_id(u16 BE) || raw_secret_bytes`.
    ///
    /// Callers MUST zeroize the returned `Vec<u8>` after writing it to secure storage.
    pub fn expose_wire_bytes(&self) -> Vec<u8> {
        let raw = self.expose_raw_bytes();
        let mut out = Vec::with_capacity(7 + raw.len());
        out.extend_from_slice(&self.wire_header());
        out.extend_from_slice(raw);
        out
    }

    fn secret_wire_id(bytes: &[u8]) -> Result<u16> {
        if bytes.len() < 7 || &bytes[0..4] != SECRET_WIRE_MAGIC {
            return Err(Error::InvalidDecapsulationKey);
        }
        if bytes[4] != WIRE_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        Ok(u16::from_be_bytes([bytes[5], bytes[6]]))
    }

    /// Reads the KEM algorithm declared by a self-describing secret key wire frame **without**
    /// enforcing any policy or validating the key material.
    ///
    /// Intended for keyring routing: callers holding serialized keys can select the candidates
    /// whose algorithm matches an envelope (see [`crate::Envelope::inspect`]) and parse only those
    /// with [`AgileSecretKey::from_wire_bytes`] under the active policy, so that unrelated legacy
    /// keys in the ring never trigger a policy violation.
    ///
    /// Returns [`Error::InvalidDecapsulationKey`] if the wire header is truncated or has the wrong
    /// magic, [`Error::UnsupportedVersion`] for unknown wire versions, and
    /// [`Error::UnsupportedAlgorithm`] for unknown algorithm wire IDs.
    pub fn wire_algorithm(bytes: &[u8]) -> Result<KemAlgorithm> {
        let alg_id = Self::secret_wire_id(bytes)?;
        KemAlgorithm::from_wire_id(alg_id)
    }

    /// Parses the 7-byte `QASK` wire header, distinguishing structurally plausible unknown
    /// algorithm wire IDs (`Ok(Err(wire_id))`) from malformed headers and unsupported versions.
    pub(crate) fn inspect_wire_header(
        bytes: &[u8],
    ) -> Result<core::result::Result<KemAlgorithm, u16>> {
        let alg_id = Self::secret_wire_id(bytes)?;
        match KemAlgorithm::from_wire_id(alg_id) {
            Ok(alg) => Ok(Ok(alg)),
            Err(Error::UnsupportedAlgorithm) => {
                // Unknown-algorithm key frames must still carry a non-empty key payload.
                if bytes.len() == 7 {
                    return Err(Error::InvalidDecapsulationKey);
                }
                Ok(Err(alg_id))
            }
            Err(other) => Err(other),
        }
    }

    /// Deserializes a self-describing secret key and enforces `policy` + spec key checks.
    pub fn from_wire_bytes(policy: SecurityPolicy, bytes: &[u8]) -> Result<Self> {
        let alg = Self::wire_algorithm(bytes)?;
        Self::from_raw(policy, alg, &bytes[7..])
    }

    /// Returns the embedded raw encapsulation key bytes for an ML-KEM secret key without
    /// allocation. Returns [`Error::InvalidDecapsulationKey`] for non-ML-KEM keys.
    pub(crate) fn embedded_ml_kem_encapsulation_key(&self) -> Result<&[u8]> {
        let ek_len = match self.algorithm() {
            KemAlgorithm::MlKem512 => ml_kem_512::EK_LEN,
            KemAlgorithm::MlKem768 => ml_kem_768::EK_LEN,
            KemAlgorithm::MlKem1024 => ml_kem_1024::EK_LEN,
            KemAlgorithm::XWing => return Err(Error::InvalidDecapsulationKey),
        };
        let dk = self.expose_raw_bytes();
        let end = dk
            .len()
            .checked_sub(64)
            .ok_or(Error::InvalidDecapsulationKey)?;
        let start = end
            .checked_sub(ek_len)
            .ok_or(Error::InvalidDecapsulationKey)?;
        dk.get(start..end).ok_or(Error::InvalidDecapsulationKey)
    }

    /// Invokes `f` with the raw encapsulation (public) key bytes corresponding to this secret key.
    ///
    /// For ML-KEM keys, borrows the embedded `ek` directly (FIPS 203 Algorithm 16); for X-Wing,
    /// derives `ek` deterministically from the 32-byte seed.
    pub(crate) fn with_raw_encapsulation_key<T>(&self, f: impl FnOnce(&[u8]) -> T) -> Result<T> {
        match &self.inner {
            SecretInner::MlKem512(_) | SecretInner::MlKem768(_) | SecretInner::MlKem1024(_) => {
                Ok(f(self.embedded_ml_kem_encapsulation_key()?))
            }
            SecretInner::XWing(dk) => {
                let ek = dk.encapsulation_key();
                Ok(f(ek.as_bytes()))
            }
        }
    }

    /// Decapsulates raw `kem_ct` bytes under `policy`.
    pub fn decaps(&self, policy: SecurityPolicy, kem_ct: &[u8]) -> Result<SharedSecret> {
        policy.validate_kem(self.algorithm())?;
        match &self.inner {
            SecretInner::MlKem512(dk) => {
                let ct = ml_kem_512::Ciphertext::from_bytes(kem_ct)?;
                MlKem512::decaps(dk, &ct)
            }
            SecretInner::MlKem768(dk) => {
                let ct = ml_kem_768::Ciphertext::from_bytes(kem_ct)?;
                MlKem768::decaps(dk, &ct)
            }
            SecretInner::MlKem1024(dk) => {
                let ct = ml_kem_1024::Ciphertext::from_bytes(kem_ct)?;
                MlKem1024::decaps(dk, &ct)
            }
            SecretInner::XWing(dk) => {
                let ct = xwing::Ciphertext::from_bytes(kem_ct)?;
                XWing::decaps(dk, &ct)
            }
        }
    }
}

impl Zeroize for AgileSecretKey {
    fn zeroize(&mut self) {
        match &mut self.inner {
            SecretInner::MlKem512(dk) => dk.zeroize(),
            SecretInner::MlKem768(dk) => dk.zeroize(),
            SecretInner::MlKem1024(dk) => dk.zeroize(),
            SecretInner::XWing(dk) => dk.zeroize(),
        }
    }
}

impl fmt::Debug for AgileSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AgileSecretKey({}, [REDACTED; {} bytes])",
            self.algorithm().name(),
            self.expose_raw_bytes().len()
        )
    }
}

/// Generated crypto-agile `(AgilePublicKey, AgileSecretKey)` pair.
pub struct AgileKeyPair {
    /// Public encapsulation key.
    pub public: AgilePublicKey,
    /// Private decapsulation key (zeroized on drop).
    pub secret: AgileSecretKey,
}

impl AgileKeyPair {
    /// Generates a fresh key pair for `algorithm` under `policy` using caller-supplied `rng`.
    pub fn generate_with_rng<R: CryptoRng>(
        policy: SecurityPolicy,
        algorithm: KemAlgorithm,
        rng: &mut R,
    ) -> Result<Self> {
        policy.validate_kem(algorithm)?;
        let (pub_inner, sec_inner) = match algorithm {
            KemAlgorithm::MlKem512 => {
                let mut ek = Box::new(ml_kem_512::EncapsulationKey::zeroed());
                let mut dk = Box::new(ml_kem_512::DecapsulationKey::zeroed());
                MlKem512::keygen_into(rng, &mut ek, &mut dk)?;
                (PublicInner::MlKem512(ek), SecretInner::MlKem512(dk))
            }
            KemAlgorithm::MlKem768 => {
                let mut ek = Box::new(ml_kem_768::EncapsulationKey::zeroed());
                let mut dk = Box::new(ml_kem_768::DecapsulationKey::zeroed());
                MlKem768::keygen_into(rng, &mut ek, &mut dk)?;
                (PublicInner::MlKem768(ek), SecretInner::MlKem768(dk))
            }
            KemAlgorithm::MlKem1024 => {
                let mut ek = Box::new(ml_kem_1024::EncapsulationKey::zeroed());
                let mut dk = Box::new(ml_kem_1024::DecapsulationKey::zeroed());
                MlKem1024::keygen_into(rng, &mut ek, &mut dk)?;
                (PublicInner::MlKem1024(ek), SecretInner::MlKem1024(dk))
            }
            KemAlgorithm::XWing => {
                let (ek, dk) = XWing::keygen(rng)?;
                (
                    PublicInner::XWing(Box::new(ek)),
                    SecretInner::XWing(Box::new(dk)),
                )
            }
        };

        Ok(Self {
            public: AgilePublicKey { inner: pub_inner },
            secret: AgileSecretKey { inner: sec_inner },
        })
    }

    /// Generates a fresh key pair for `algorithm` under `policy` using the OS CSPRNG.
    #[cfg(feature = "os-rng")]
    pub fn generate(policy: SecurityPolicy, algorithm: KemAlgorithm) -> Result<Self> {
        let mut rng = OsRng;
        Self::generate_with_rng(policy, algorithm, &mut rng)
    }
}

#[cfg(all(test, feature = "os-rng"))]
mod tests {
    use super::*;

    #[test]
    fn secret_wire_algorithm_reads_header_without_policy_check() {
        let kp = AgileKeyPair::generate(SecurityPolicy::Permissive, KemAlgorithm::MlKem768)
            .ok()
            .unwrap_or_else(|| unreachable!());
        let mut wire = kp.secret.expose_wire_bytes();

        // ML-KEM-768 violates HybridRequired, but routing only reads the declared algorithm.
        assert_eq!(
            AgileSecretKey::wire_algorithm(&wire),
            Ok(KemAlgorithm::MlKem768)
        );
        assert_eq!(
            AgileSecretKey::from_wire_bytes(SecurityPolicy::HybridRequired, &wire).err(),
            Some(Error::PolicyViolation)
        );

        // Malformed headers are still rejected.
        assert_eq!(
            AgileSecretKey::wire_algorithm(&wire[..6]),
            Err(Error::InvalidDecapsulationKey)
        );
        let mut bad_magic = wire.clone();
        bad_magic[0] ^= 0xFF;
        assert_eq!(
            AgileSecretKey::wire_algorithm(&bad_magic),
            Err(Error::InvalidDecapsulationKey)
        );
        let mut bad_ver = wire.clone();
        bad_ver[4] = 0x02;
        assert_eq!(
            AgileSecretKey::wire_algorithm(&bad_ver),
            Err(Error::UnsupportedVersion)
        );
        let mut bad_alg = wire.clone();
        bad_alg[5] = 0xFF;
        assert_eq!(
            AgileSecretKey::wire_algorithm(&bad_alg),
            Err(Error::UnsupportedAlgorithm)
        );

        bad_magic.zeroize();
        bad_ver.zeroize();
        bad_alg.zeroize();
        wire.zeroize();
    }

    fn check_malformed_keys(
        policy: SecurityPolicy,
        alg: KemAlgorithm,
        pk_wire: Vec<u8>,
        sk_wire: &mut [u8],
    ) {
        let mut bad_public = pk_wire;
        bad_public[7..10].fill(0xff);
        let bad = AgilePublicKey::parse_wire_bytes(policy, &bad_public);
        assert!(bad.is_err());
        assert_eq!(
            bad.err(),
            AgilePublicKey::from_wire_bytes(policy, &bad_public).err()
        );
        if alg != KemAlgorithm::XWing {
            let last = sk_wire.len() - 33;
            sk_wire[last] ^= 1;
            let bad = AgileSecretKey::parse_wire_bytes(policy, sk_wire);
            assert!(bad.is_err());
            assert_eq!(
                bad.err(),
                AgileSecretKey::from_wire_bytes(policy, sk_wire).err()
            );
        }
    }

    #[test]
    fn public_and_secret_wire_format_roundtrip_and_length_bounds() {
        let policy = SecurityPolicy::Permissive;

        for alg in [
            KemAlgorithm::MlKem512,
            KemAlgorithm::MlKem768,
            KemAlgorithm::MlKem1024,
            KemAlgorithm::XWing,
        ] {
            let kp = AgileKeyPair::generate(policy, alg)
                .ok()
                .unwrap_or_else(|| unreachable!());

            let pk_wire = kp.public.to_wire_bytes();
            let pk_rt = AgilePublicKey::from_wire_bytes(policy, &pk_wire)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(pk_rt, kp.public);

            let mut sk_wire = kp.secret.expose_wire_bytes();
            assert_eq!(
                AgilePublicKey::parse_wire_bytes(policy, &pk_wire),
                Ok((alg, kp.public.raw_bytes()))
            );
            assert_eq!(
                AgileSecretKey::parse_wire_bytes(policy, &sk_wire),
                Ok((alg, kp.secret.expose_raw_bytes()))
            );
            assert_eq!(
                AgilePublicKey::checked_wire_header(policy, alg, &pk_wire[7..]),
                Ok(kp.public.wire_header())
            );
            assert_eq!(
                AgileSecretKey::checked_wire_header(policy, alg, &sk_wire[7..]),
                Ok(kp.secret.wire_header())
            );
            for len in [0, 6, 7, pk_wire.len() - 1] {
                let bytes = &pk_wire[..len];
                assert_eq!(
                    AgilePublicKey::parse_wire_bytes(policy, bytes).err(),
                    AgilePublicKey::from_wire_bytes(policy, bytes).err()
                );
            }
            for len in [0, 6, 7, sk_wire.len() - 1] {
                let bytes = &sk_wire[..len];
                assert_eq!(
                    AgileSecretKey::parse_wire_bytes(policy, bytes).err(),
                    AgileSecretKey::from_wire_bytes(policy, bytes).err()
                );
            }
            let sk_rt = AgileSecretKey::from_wire_bytes(policy, &sk_wire)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(sk_rt.algorithm(), alg);
            assert_eq!(sk_rt.expose_raw_bytes(), kp.secret.expose_raw_bytes());

            // Payload length - 1 and + 1 -> InvalidLength
            assert_eq!(
                AgilePublicKey::from_wire_bytes(policy, &pk_wire[..pk_wire.len() - 1]),
                Err(Error::InvalidLength {
                    expected: alg.encapsulation_key_len(),
                    actual: alg.encapsulation_key_len() - 1,
                })
            );
            let mut pk_extra = pk_wire.clone();
            pk_extra.push(0x00);
            assert_eq!(
                AgilePublicKey::from_wire_bytes(policy, &pk_extra),
                Err(Error::InvalidLength {
                    expected: alg.encapsulation_key_len(),
                    actual: alg.encapsulation_key_len() + 1,
                })
            );

            assert_eq!(
                AgileSecretKey::from_wire_bytes(policy, &sk_wire[..sk_wire.len() - 1]).err(),
                Some(Error::InvalidLength {
                    expected: alg.decapsulation_key_len(),
                    actual: alg.decapsulation_key_len() - 1,
                })
            );
            let mut sk_extra = sk_wire.clone();
            sk_extra.push(0x00);
            assert_eq!(
                AgileSecretKey::from_wire_bytes(policy, &sk_extra).err(),
                Some(Error::InvalidLength {
                    expected: alg.decapsulation_key_len(),
                    actual: alg.decapsulation_key_len() + 1,
                })
            );
            check_malformed_keys(policy, alg, pk_wire, &mut sk_wire);
            sk_extra.zeroize();
            sk_wire.zeroize();
        }
    }

    #[test]
    fn public_and_secret_wire_format_rejects_bad_magic_version_and_algorithm() {
        let policy = SecurityPolicy::Permissive;

        for alg in [
            KemAlgorithm::MlKem512,
            KemAlgorithm::MlKem768,
            KemAlgorithm::MlKem1024,
            KemAlgorithm::XWing,
        ] {
            let kp = AgileKeyPair::generate(policy, alg)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let pk_wire = kp.public.to_wire_bytes();
            let mut sk_wire = kp.secret.expose_wire_bytes();

            // Cross-magic confusion (QASK -> AgilePublicKey, QAPK -> AgileSecretKey)
            assert_eq!(
                AgilePublicKey::from_wire_bytes(policy, &sk_wire),
                Err(Error::InvalidEncapsulationKey)
            );
            assert_eq!(
                AgileSecretKey::from_wire_bytes(policy, &pk_wire).err(),
                Some(Error::InvalidDecapsulationKey)
            );

            // Truncated headers (0 and 6 bytes)
            for trunc in [0usize, 6] {
                assert_eq!(
                    AgilePublicKey::from_wire_bytes(policy, &pk_wire[..trunc]),
                    Err(Error::InvalidEncapsulationKey)
                );
                assert_eq!(
                    AgileSecretKey::from_wire_bytes(policy, &sk_wire[..trunc]).err(),
                    Some(Error::InvalidDecapsulationKey)
                );
            }

            // Flipping each magic byte -> InvalidEncapsulationKey / InvalidDecapsulationKey
            for pos in 0..4 {
                let mut corrupt_public = pk_wire.clone();
                corrupt_public[pos] ^= 0x01;
                assert_eq!(
                    AgilePublicKey::from_wire_bytes(policy, &corrupt_public),
                    Err(Error::InvalidEncapsulationKey)
                );

                let mut corrupt_secret = sk_wire.clone();
                corrupt_secret[pos] ^= 0x01;
                assert_eq!(
                    AgileSecretKey::from_wire_bytes(policy, &corrupt_secret).err(),
                    Some(Error::InvalidDecapsulationKey)
                );
                corrupt_secret.zeroize();
            }

            // Bad wire versions (0x00, 0x02, 0xFF) -> UnsupportedVersion
            for bad_ver in [0x00u8, 0x02, 0xFF] {
                let mut public_ver = pk_wire.clone();
                public_ver[4] = bad_ver;
                assert_eq!(
                    AgilePublicKey::from_wire_bytes(policy, &public_ver),
                    Err(Error::UnsupportedVersion)
                );

                let mut secret_ver = sk_wire.clone();
                secret_ver[4] = bad_ver;
                assert_eq!(
                    AgileSecretKey::from_wire_bytes(policy, &secret_ver).err(),
                    Some(Error::UnsupportedVersion)
                );
                secret_ver.zeroize();
            }

            // Unknown algorithm wire ID -> UnsupportedAlgorithm
            let mut public_alg = pk_wire.clone();
            public_alg[5] = 0xFF;
            public_alg[6] = 0xFF;
            assert_eq!(
                AgilePublicKey::from_wire_bytes(policy, &public_alg),
                Err(Error::UnsupportedAlgorithm)
            );

            let mut secret_alg = sk_wire.clone();
            secret_alg[5] = 0xFF;
            secret_alg[6] = 0xFF;
            assert_eq!(
                AgileSecretKey::from_wire_bytes(policy, &secret_alg).err(),
                Some(Error::UnsupportedAlgorithm)
            );
            secret_alg.zeroize();
            sk_wire.zeroize();
        }
    }
}
