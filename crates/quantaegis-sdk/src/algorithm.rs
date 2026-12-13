//! Algorithm identifiers and metadata for crypto-agile key management and envelopes.

use quantaegis_core::{Error, Result};

/// Supported Key Encapsulation Mechanism (KEM) algorithms.
#[repr(u16)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum KemAlgorithm {
    /// NIST FIPS 203 ML-KEM-512 (NIST Security Category 1).
    MlKem512 = 0x0101,
    /// NIST FIPS 203 ML-KEM-768 (NIST Security Category 3).
    MlKem768 = 0x0102,
    /// NIST FIPS 203 ML-KEM-1024 (NIST Security Category 5).
    MlKem1024 = 0x0103,
    /// IETF/CFRG X-Wing Hybrid KEM (`ML-KEM-768` + `X25519`, NIST Category 3 + Classical 128-bit).
    XWing = 0x0201,
}

impl KemAlgorithm {
    /// Stable 16-bit big-endian wire identifier used in `AgilePublicKey` and `Envelope` headers.
    #[inline]
    pub const fn wire_id(self) -> u16 {
        self as u16
    }

    /// Parses a 16-bit wire identifier.
    ///
    /// Returns [`Error::UnsupportedAlgorithm`] for unknown wire IDs.
    pub const fn from_wire_id(id: u16) -> Result<Self> {
        match id {
            0x0101 => Ok(Self::MlKem512),
            0x0102 => Ok(Self::MlKem768),
            0x0103 => Ok(Self::MlKem1024),
            0x0201 => Ok(Self::XWing),
            _ => Err(Error::UnsupportedAlgorithm),
        }
    }

    /// Raw encapsulation (public) key length in bytes.
    #[inline]
    pub const fn encapsulation_key_len(self) -> usize {
        match self {
            Self::MlKem512 => quantaegis_ml_kem::ml_kem_512::EK_LEN,
            Self::MlKem768 => quantaegis_ml_kem::ml_kem_768::EK_LEN,
            Self::MlKem1024 => quantaegis_ml_kem::ml_kem_1024::EK_LEN,
            Self::XWing => quantaegis_hybrid::xwing::EK_LEN,
        }
    }

    /// Raw decapsulation (secret) key length in bytes.
    #[inline]
    pub const fn decapsulation_key_len(self) -> usize {
        match self {
            Self::MlKem512 => quantaegis_ml_kem::ml_kem_512::DK_LEN,
            Self::MlKem768 => quantaegis_ml_kem::ml_kem_768::DK_LEN,
            Self::MlKem1024 => quantaegis_ml_kem::ml_kem_1024::DK_LEN,
            Self::XWing => quantaegis_hybrid::xwing::DK_LEN,
        }
    }

    /// Raw KEM ciphertext length in bytes.
    #[inline]
    pub const fn ciphertext_len(self) -> usize {
        match self {
            Self::MlKem512 => quantaegis_ml_kem::ml_kem_512::CT_LEN,
            Self::MlKem768 => quantaegis_ml_kem::ml_kem_768::CT_LEN,
            Self::MlKem1024 => quantaegis_ml_kem::ml_kem_1024::CT_LEN,
            Self::XWing => quantaegis_hybrid::xwing::CT_LEN,
        }
    }

    /// Shared secret length in bytes (`32` for all currently supported KEMs).
    #[inline]
    pub const fn shared_secret_len(self) -> usize {
        match self {
            Self::MlKem512 | Self::MlKem768 | Self::MlKem1024 | Self::XWing => 32,
        }
    }

    /// Canonical human-readable algorithm name (suitable for CBOM / inventory reporting).
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlKem512 => "ML-KEM-512",
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
            Self::XWing => "X-Wing",
        }
    }

    /// NIST Post-Quantum Security Category (`1`, `3`, or `5`).
    #[inline]
    pub const fn nist_category(self) -> u8 {
        match self {
            Self::MlKem512 => 1,
            Self::MlKem768 | Self::XWing => 3,
            Self::MlKem1024 => 5,
        }
    }

    /// Returns `true` if this algorithm combines both classical and post-quantum security.
    #[inline]
    pub const fn is_hybrid(self) -> bool {
        matches!(self, Self::XWing)
    }

    /// Returns the official RFC 9935 / NIST CSOR OID string if standardized for X.509/PKCS#8.
    #[inline]
    pub const fn oid(self) -> Option<&'static str> {
        match self {
            Self::MlKem512 => Some("2.16.840.1.101.3.4.4.1"),
            Self::MlKem768 => Some("2.16.840.1.101.3.4.4.2"),
            Self::MlKem1024 => Some("2.16.840.1.101.3.4.4.3"),
            Self::XWing => None,
        }
    }
}

/// Supported 256-bit quantum-resistant Authenticated Encryption with Associated Data (AEAD) schemes.
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Default)]
#[non_exhaustive]
pub enum AeadAlgorithm {
    /// AES-256-GCM (NIST SP 800-38D, 256-bit key, 96-bit nonce, 128-bit tag).
    #[default]
    Aes256Gcm = 0x01,
    /// ChaCha20-Poly1305 (RFC 8439, 256-bit key, 96-bit nonce, 128-bit tag).
    ChaCha20Poly1305 = 0x02,
}

impl AeadAlgorithm {
    /// Stable 8-bit wire identifier used in `Envelope` headers.
    #[inline]
    pub const fn wire_id(self) -> u8 {
        self as u8
    }

    /// Parses an 8-bit wire identifier.
    ///
    /// Returns [`Error::UnsupportedAlgorithm`] for unknown wire IDs.
    pub const fn from_wire_id(id: u8) -> Result<Self> {
        match id {
            0x01 => Ok(Self::Aes256Gcm),
            0x02 => Ok(Self::ChaCha20Poly1305),
            _ => Err(Error::UnsupportedAlgorithm),
        }
    }

    /// Authentication tag length in bytes (`16` for all currently supported AEADs).
    #[inline]
    pub const fn tag_len(self) -> usize {
        match self {
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 16,
        }
    }

    /// Canonical algorithm name.
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "AES-256-GCM",
            Self::ChaCha20Poly1305 => "ChaCha20-Poly1305",
        }
    }
}

/// Supported Post-Quantum & Hybrid Digital Signature algorithms.
#[repr(u16)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum SignatureAlgorithm {
    /// NIST FIPS 204 ML-DSA-44 (NIST Security Category 2).
    MlDsa44 = 0x0301,
    /// NIST FIPS 204 ML-DSA-65 (NIST Security Category 3).
    MlDsa65 = 0x0302,
    /// NIST FIPS 204 ML-DSA-87 (NIST Security Category 5).
    MlDsa87 = 0x0303,
    /// NIST FIPS 205 SLH-DSA-SHAKE-128s (NIST Category 1, hash-only, small signature).
    SlhDsaShake128s = 0x0401,
    /// NIST FIPS 205 SLH-DSA-SHAKE-128f (NIST Category 1, hash-only, fast signing).
    SlhDsaShake128f = 0x0402,
    /// NIST FIPS 205 SLH-DSA-SHAKE-192s (NIST Category 3, hash-only, small signature).
    SlhDsaShake192s = 0x0403,
    /// NIST FIPS 205 SLH-DSA-SHAKE-192f (NIST Category 3, hash-only, fast signing).
    SlhDsaShake192f = 0x0404,
    /// NIST FIPS 205 SLH-DSA-SHAKE-256s (NIST Category 5, hash-only, small signature).
    SlhDsaShake256s = 0x0405,
    /// NIST FIPS 205 SLH-DSA-SHAKE-256f (NIST Category 5, hash-only, fast signing).
    SlhDsaShake256f = 0x0406,
    /// IETF LAMPS Composite ML-DSA (`MLDSA65-Ed25519-SHA512`, NIST Category 3 + Classical 128-bit).
    MlDsa65Ed25519 = 0x0501,
}

impl SignatureAlgorithm {
    /// Stable 16-bit big-endian wire identifier used in agile signature keys and signatures.
    #[inline]
    pub const fn wire_id(self) -> u16 {
        self as u16
    }

    /// Parses a 16-bit wire identifier.
    ///
    /// Returns [`Error::UnsupportedAlgorithm`] for unknown wire IDs.
    pub const fn from_wire_id(id: u16) -> Result<Self> {
        match id {
            0x0301 => Ok(Self::MlDsa44),
            0x0302 => Ok(Self::MlDsa65),
            0x0303 => Ok(Self::MlDsa87),
            0x0401 => Ok(Self::SlhDsaShake128s),
            0x0402 => Ok(Self::SlhDsaShake128f),
            0x0403 => Ok(Self::SlhDsaShake192s),
            0x0404 => Ok(Self::SlhDsaShake192f),
            0x0405 => Ok(Self::SlhDsaShake256s),
            0x0406 => Ok(Self::SlhDsaShake256f),
            0x0501 => Ok(Self::MlDsa65Ed25519),
            _ => Err(Error::UnsupportedAlgorithm),
        }
    }

    /// Canonical human-readable algorithm name (suitable for CBOM / inventory reporting).
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
            Self::SlhDsaShake128s => "SLH-DSA-SHAKE-128s",
            Self::SlhDsaShake128f => "SLH-DSA-SHAKE-128f",
            Self::SlhDsaShake192s => "SLH-DSA-SHAKE-192s",
            Self::SlhDsaShake192f => "SLH-DSA-SHAKE-192f",
            Self::SlhDsaShake256s => "SLH-DSA-SHAKE-256s",
            Self::SlhDsaShake256f => "SLH-DSA-SHAKE-256f",
            Self::MlDsa65Ed25519 => "MLDSA65-Ed25519-SHA512",
        }
    }

    /// NIST Post-Quantum Security Category (`1`, `2`, `3`, or `5`).
    #[inline]
    pub const fn nist_category(self) -> u8 {
        match self {
            Self::SlhDsaShake128s | Self::SlhDsaShake128f => 1,
            Self::MlDsa44 => 2,
            Self::MlDsa65
            | Self::SlhDsaShake192s
            | Self::SlhDsaShake192f
            | Self::MlDsa65Ed25519 => 3,
            Self::MlDsa87 | Self::SlhDsaShake256s | Self::SlhDsaShake256f => 5,
        }
    }

    /// Returns `true` if this algorithm combines classical and post-quantum security.
    #[inline]
    pub const fn is_hybrid(self) -> bool {
        matches!(self, Self::MlDsa65Ed25519)
    }

    /// Returns the official RFC 9881 / RFC 9909 NIST CSOR OID string if standardized.
    #[inline]
    pub const fn oid(self) -> Option<&'static str> {
        match self {
            Self::MlDsa44 => Some("2.16.840.1.101.3.4.3.17"),
            Self::MlDsa65 => Some("2.16.840.1.101.3.4.3.18"),
            Self::MlDsa87 => Some("2.16.840.1.101.3.4.3.19"),
            Self::SlhDsaShake128s => Some("2.16.840.1.101.3.4.3.26"),
            Self::SlhDsaShake128f => Some("2.16.840.1.101.3.4.3.27"),
            Self::SlhDsaShake192s => Some("2.16.840.1.101.3.4.3.28"),
            Self::SlhDsaShake192f => Some("2.16.840.1.101.3.4.3.29"),
            Self::SlhDsaShake256s => Some("2.16.840.1.101.3.4.3.30"),
            Self::SlhDsaShake256f => Some("2.16.840.1.101.3.4.3.31"),
            Self::MlDsa65Ed25519 => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::SecurityPolicy;

    #[test]
    fn kem_algorithm_metadata_and_wire_id_consistency() {
        let cases = [
            (
                KemAlgorithm::MlKem512,
                0x0101u16,
                quantaegis_ml_kem::ml_kem_512::EK_LEN,
                quantaegis_ml_kem::ml_kem_512::DK_LEN,
                quantaegis_ml_kem::ml_kem_512::CT_LEN,
                32usize,
                "ML-KEM-512",
                1u8,
                false,
                Some("2.16.840.1.101.3.4.4.1"),
            ),
            (
                KemAlgorithm::MlKem768,
                0x0102,
                quantaegis_ml_kem::ml_kem_768::EK_LEN,
                quantaegis_ml_kem::ml_kem_768::DK_LEN,
                quantaegis_ml_kem::ml_kem_768::CT_LEN,
                32,
                "ML-KEM-768",
                3,
                false,
                Some("2.16.840.1.101.3.4.4.2"),
            ),
            (
                KemAlgorithm::MlKem1024,
                0x0103,
                quantaegis_ml_kem::ml_kem_1024::EK_LEN,
                quantaegis_ml_kem::ml_kem_1024::DK_LEN,
                quantaegis_ml_kem::ml_kem_1024::CT_LEN,
                32,
                "ML-KEM-1024",
                5,
                false,
                Some("2.16.840.1.101.3.4.4.3"),
            ),
            (
                KemAlgorithm::XWing,
                0x0201,
                quantaegis_hybrid::xwing::EK_LEN,
                quantaegis_hybrid::xwing::DK_LEN,
                quantaegis_hybrid::xwing::CT_LEN,
                32,
                "X-Wing",
                3,
                true,
                None,
            ),
        ];

        for (alg, wire_id, ek_len, dk_len, ct_len, ss_len, name, cat, hybrid, oid) in cases {
            assert_eq!(alg.wire_id(), wire_id);
            assert_eq!(KemAlgorithm::from_wire_id(wire_id), Ok(alg));
            assert_eq!(alg.encapsulation_key_len(), ek_len);
            assert_eq!(alg.decapsulation_key_len(), dk_len);
            assert_eq!(alg.ciphertext_len(), ct_len);
            assert_eq!(alg.shared_secret_len(), ss_len);
            assert_eq!(alg.name(), name);
            assert_eq!(alg.nist_category(), cat);
            assert_eq!(alg.is_hybrid(), hybrid);
            assert_eq!(alg.oid(), oid);
            assert_eq!(
                SecurityPolicy::CryptrecCategory3Plus
                    .validate_kem(alg)
                    .is_ok(),
                cat >= 3
            );
            assert_eq!(
                SecurityPolicy::HybridRequired.validate_kem(alg).is_ok(),
                hybrid
            );
        }

        for unknown in [0x0000u16, 0x0100, 0x0104, 0x0200, 0x0202, 0xFFFF] {
            assert_eq!(
                KemAlgorithm::from_wire_id(unknown),
                Err(Error::UnsupportedAlgorithm)
            );
        }
    }

    #[test]
    fn aead_algorithm_metadata_and_wire_id_consistency() {
        assert_eq!(AeadAlgorithm::default(), AeadAlgorithm::Aes256Gcm);
        for (alg, wire_id, name) in [
            (AeadAlgorithm::Aes256Gcm, 0x01u8, "AES-256-GCM"),
            (AeadAlgorithm::ChaCha20Poly1305, 0x02, "ChaCha20-Poly1305"),
        ] {
            assert_eq!(alg.wire_id(), wire_id);
            assert_eq!(AeadAlgorithm::from_wire_id(wire_id), Ok(alg));
            assert_eq!(alg.tag_len(), 16);
            assert_eq!(alg.name(), name);
        }
        for unknown in [0x00u8, 0x03, 0xFF] {
            assert_eq!(
                AeadAlgorithm::from_wire_id(unknown),
                Err(Error::UnsupportedAlgorithm)
            );
        }
    }

    type SigMeta = (
        SignatureAlgorithm,
        u16,
        &'static str,
        u8,
        bool,
        Option<&'static str>,
    );

    const SIGNATURE_METADATA_CASES: [SigMeta; 10] = [
        (
            SignatureAlgorithm::MlDsa44,
            0x0301,
            "ML-DSA-44",
            2,
            false,
            Some("2.16.840.1.101.3.4.3.17"),
        ),
        (
            SignatureAlgorithm::MlDsa65,
            0x0302,
            "ML-DSA-65",
            3,
            false,
            Some("2.16.840.1.101.3.4.3.18"),
        ),
        (
            SignatureAlgorithm::MlDsa87,
            0x0303,
            "ML-DSA-87",
            5,
            false,
            Some("2.16.840.1.101.3.4.3.19"),
        ),
        (
            SignatureAlgorithm::SlhDsaShake128s,
            0x0401,
            "SLH-DSA-SHAKE-128s",
            1,
            false,
            Some("2.16.840.1.101.3.4.3.26"),
        ),
        (
            SignatureAlgorithm::SlhDsaShake128f,
            0x0402,
            "SLH-DSA-SHAKE-128f",
            1,
            false,
            Some("2.16.840.1.101.3.4.3.27"),
        ),
        (
            SignatureAlgorithm::SlhDsaShake192s,
            0x0403,
            "SLH-DSA-SHAKE-192s",
            3,
            false,
            Some("2.16.840.1.101.3.4.3.28"),
        ),
        (
            SignatureAlgorithm::SlhDsaShake192f,
            0x0404,
            "SLH-DSA-SHAKE-192f",
            3,
            false,
            Some("2.16.840.1.101.3.4.3.29"),
        ),
        (
            SignatureAlgorithm::SlhDsaShake256s,
            0x0405,
            "SLH-DSA-SHAKE-256s",
            5,
            false,
            Some("2.16.840.1.101.3.4.3.30"),
        ),
        (
            SignatureAlgorithm::SlhDsaShake256f,
            0x0406,
            "SLH-DSA-SHAKE-256f",
            5,
            false,
            Some("2.16.840.1.101.3.4.3.31"),
        ),
        (
            SignatureAlgorithm::MlDsa65Ed25519,
            0x0501,
            "MLDSA65-Ed25519-SHA512",
            3,
            true,
            None,
        ),
    ];

    #[test]
    fn signature_algorithm_metadata_and_wire_id_consistency() {
        for (alg, wire_id, name, cat, hybrid, oid) in SIGNATURE_METADATA_CASES {
            assert_eq!(alg.wire_id(), wire_id);
            assert_eq!(SignatureAlgorithm::from_wire_id(wire_id), Ok(alg));
            assert_eq!(alg.name(), name);
            assert_eq!(alg.nist_category(), cat);
            assert_eq!(alg.is_hybrid(), hybrid);
            assert_eq!(alg.oid(), oid);
            assert_eq!(
                SecurityPolicy::CryptrecCategory3Plus
                    .validate_signature(alg)
                    .is_ok(),
                cat >= 3
            );
            assert_eq!(
                SecurityPolicy::HybridRequired
                    .validate_signature(alg)
                    .is_ok(),
                hybrid
            );
        }

        for unknown in [
            0x0000u16, 0x0300, 0x0304, 0x0400, 0x0407, 0x0500, 0x0502, 0xFFFF,
        ] {
            assert_eq!(
                SignatureAlgorithm::from_wire_id(unknown),
                Err(Error::UnsupportedAlgorithm)
            );
        }
    }
}
