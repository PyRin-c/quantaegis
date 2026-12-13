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

/// Self-describing, validated crypto-agile public encapsulation key.
#[derive(Clone, Eq, PartialEq)]
pub struct AgilePublicKey {
    algorithm: KemAlgorithm,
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
        self.algorithm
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
        Ok(Self { algorithm, inner })
    }

    /// Serializes this public key into a self-describing versioned binary format:
    /// `QAPK || 0x01 || alg_id(u16 BE) || raw_key_bytes`.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let raw = self.raw_bytes();
        let mut out = Vec::with_capacity(7 + raw.len());
        out.extend_from_slice(PUBLIC_WIRE_MAGIC);
        out.push(WIRE_VERSION);
        out.extend_from_slice(&self.algorithm.wire_id().to_be_bytes());
        out.extend_from_slice(raw);
        out
    }

    /// Deserializes a self-describing public key and enforces `policy` + spec key checks.
    ///
    /// Returns [`Error::UnsupportedVersion`] for unknown wire versions and
    /// [`Error::UnsupportedAlgorithm`] for unknown algorithm wire IDs.
    pub fn from_wire_bytes(policy: SecurityPolicy, bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 7 || &bytes[0..4] != PUBLIC_WIRE_MAGIC {
            return Err(Error::InvalidEncapsulationKey);
        }
        if bytes[4] != WIRE_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let alg_id = u16::from_be_bytes([bytes[5], bytes[6]]);
        let alg = KemAlgorithm::from_wire_id(alg_id)?;
        Self::from_raw(policy, alg, &bytes[7..])
    }

    /// Encapsulates a fresh `(kem_ciphertext, shared_secret)` using caller-supplied `rng`.
    pub fn encaps_with_rng<R: CryptoRng>(
        &self,
        policy: SecurityPolicy,
        rng: &mut R,
    ) -> Result<(Vec<u8>, SharedSecret)> {
        policy.validate_kem(self.algorithm)?;
        match &self.inner {
            PublicInner::MlKem512(ek) => {
                let (ct, ss) = MlKem512::encaps(ek, rng)?;
                Ok((ct.as_bytes().to_vec(), ss))
            }
            PublicInner::MlKem768(ek) => {
                let (ct, ss) = MlKem768::encaps(ek, rng)?;
                Ok((ct.as_bytes().to_vec(), ss))
            }
            PublicInner::MlKem1024(ek) => {
                let (ct, ss) = MlKem1024::encaps(ek, rng)?;
                Ok((ct.as_bytes().to_vec(), ss))
            }
            PublicInner::XWing(ek) => {
                let (ct, ss) = XWing::encaps(ek, rng)?;
                Ok((ct.as_bytes().to_vec(), ss))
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
            self.algorithm.name(),
            self.raw_bytes().len()
        )
    }
}

/// Self-describing crypto-agile secret decapsulation key (automatically zeroized on drop).
pub struct AgileSecretKey {
    algorithm: KemAlgorithm,
    inner: SecretInner,
}

enum SecretInner {
    MlKem512(Box<ml_kem_512::DecapsulationKey>),
    MlKem768(Box<ml_kem_768::DecapsulationKey>),
    MlKem1024(Box<ml_kem_1024::DecapsulationKey>),
    XWing(xwing::DecapsulationKey),
}

impl AgileSecretKey {
    /// Returns the KEM algorithm associated with this secret key.
    #[inline]
    pub const fn algorithm(&self) -> KemAlgorithm {
        self.algorithm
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
            KemAlgorithm::MlKem512 => {
                SecretInner::MlKem512(Box::new(ml_kem_512::DecapsulationKey::from_bytes(bytes)?))
            }
            KemAlgorithm::MlKem768 => {
                SecretInner::MlKem768(Box::new(ml_kem_768::DecapsulationKey::from_bytes(bytes)?))
            }
            KemAlgorithm::MlKem1024 => {
                SecretInner::MlKem1024(Box::new(ml_kem_1024::DecapsulationKey::from_bytes(bytes)?))
            }
            KemAlgorithm::XWing => SecretInner::XWing(xwing::DecapsulationKey::from_bytes(bytes)?),
        };
        Ok(Self { algorithm, inner })
    }

    /// Serializes this secret key into a self-describing versioned binary format:
    /// `QASK || 0x01 || alg_id(u16 BE) || raw_secret_bytes`.
    ///
    /// Callers MUST zeroize the returned `Vec<u8>` after writing it to secure storage.
    pub fn expose_wire_bytes(&self) -> Vec<u8> {
        let raw = self.expose_raw_bytes();
        let mut out = Vec::with_capacity(7 + raw.len());
        out.extend_from_slice(SECRET_WIRE_MAGIC);
        out.push(WIRE_VERSION);
        out.extend_from_slice(&self.algorithm.wire_id().to_be_bytes());
        out.extend_from_slice(raw);
        out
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
        if bytes.len() < 7 || &bytes[0..4] != SECRET_WIRE_MAGIC {
            return Err(Error::InvalidDecapsulationKey);
        }
        if bytes[4] != WIRE_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let alg_id = u16::from_be_bytes([bytes[5], bytes[6]]);
        KemAlgorithm::from_wire_id(alg_id)
    }

    /// Parses the 7-byte `QASK` wire header, distinguishing structurally plausible unknown
    /// algorithm wire IDs (`Ok(Err(wire_id))`) from malformed headers and unsupported versions.
    pub(crate) fn inspect_wire_header(
        bytes: &[u8],
    ) -> Result<core::result::Result<KemAlgorithm, u16>> {
        if bytes.len() < 7 || &bytes[0..4] != SECRET_WIRE_MAGIC {
            return Err(Error::InvalidDecapsulationKey);
        }
        if bytes[4] != WIRE_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let alg_id = u16::from_be_bytes([bytes[5], bytes[6]]);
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

    /// Decapsulates raw `kem_ct` bytes under `policy`.
    pub fn decaps(&self, policy: SecurityPolicy, kem_ct: &[u8]) -> Result<SharedSecret> {
        policy.validate_kem(self.algorithm)?;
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
            self.algorithm.name(),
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
                let (ek, dk) = MlKem512::keygen(rng)?;
                (
                    PublicInner::MlKem512(Box::new(ek)),
                    SecretInner::MlKem512(Box::new(dk)),
                )
            }
            KemAlgorithm::MlKem768 => {
                let (ek, dk) = MlKem768::keygen(rng)?;
                (
                    PublicInner::MlKem768(Box::new(ek)),
                    SecretInner::MlKem768(Box::new(dk)),
                )
            }
            KemAlgorithm::MlKem1024 => {
                let (ek, dk) = MlKem1024::keygen(rng)?;
                (
                    PublicInner::MlKem1024(Box::new(ek)),
                    SecretInner::MlKem1024(Box::new(dk)),
                )
            }
            KemAlgorithm::XWing => {
                let (ek, dk) = XWing::keygen(rng)?;
                (PublicInner::XWing(Box::new(ek)), SecretInner::XWing(dk))
            }
        };

        Ok(Self {
            public: AgilePublicKey {
                algorithm,
                inner: pub_inner,
            },
            secret: AgileSecretKey {
                algorithm,
                inner: sec_inner,
            },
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
