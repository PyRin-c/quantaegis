//! Compliance security policies for commercial PQC migration.

use quantaegis_core::{Error, Result};

use crate::algorithm::{KemAlgorithm, SignatureAlgorithm};

/// Security policy enforced across key generation, key import, and envelope encryption/decryption.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
#[non_exhaustive]
pub enum SecurityPolicy {
    /// Allows all supported NIST PQC and hybrid KEMs (including Category 1 `ML-KEM-512`).
    Permissive,
    /// Aligned with **NIST IR 8547 (Post-2030)**: requires NIST-standardized PQC
    /// (FIPS 203 / 204 / 205) or a PQ/T hybrid built on it, and excludes quantum-vulnerable
    /// classical-only algorithms.
    ///
    /// **Currently accepts exactly the same algorithms as [`Self::Permissive`].** This is
    /// intentional. IR 8547 deprecates and then disallows only quantum-vulnerable algorithms
    /// (RSA, ECDSA, `EdDSA`, (EC)DH, ...). It keeps every parameter set of ML-KEM, ML-DSA and
    /// SLH-DSA, including Category 1 / 2 sets such as `ML-KEM-512`, and it allows hybrids. Every
    /// algorithm this SDK implements is in that set: ML-KEM, ML-DSA, SLH-DSA, `X-Wing` and
    /// `MLDSA65-Ed25519-SHA512`. Unlike [`Self::Permissive`], this policy states the compliance
    /// intent explicitly, and it must reject any classical-only algorithm, and any post-quantum
    /// algorithm NIST has not standardized, that is added in the future. For a minimum security category, use [`Self::CryptrecCategory3Plus`].
    NistPost2030,
    /// Aligned with **Japan CRYPTREC PQC List (2026)** baseline: enforces **NIST Category 3+**
    /// (`ML-KEM-768`, `ML-KEM-1024`, or `X-Wing`); rejects `ML-KEM-512`.
    #[default]
    CryptrecCategory3Plus,
    /// Enforces **PQ + Classical Hybrid** (`X-Wing`) for migration windows requiring defense-in-depth
    /// against both classical and quantum cryptanalysis.
    HybridRequired,
}

impl SecurityPolicy {
    /// Checks whether `alg` satisfies this security policy.
    ///
    /// Returns [`Error::PolicyViolation`] if `alg` is disallowed.
    pub const fn validate_kem(self, alg: KemAlgorithm) -> Result<()> {
        // Exhaustive by algorithm so every addition requires a policy decision.
        let allowed = match alg {
            KemAlgorithm::MlKem512 => matches!(self, Self::Permissive | Self::NistPost2030),
            KemAlgorithm::MlKem768 | KemAlgorithm::MlKem1024 => matches!(
                self,
                Self::Permissive | Self::NistPost2030 | Self::CryptrecCategory3Plus
            ),
            KemAlgorithm::XWing => matches!(
                self,
                Self::Permissive
                    | Self::NistPost2030
                    | Self::CryptrecCategory3Plus
                    | Self::HybridRequired
            ),
        };

        if allowed {
            Ok(())
        } else {
            Err(Error::PolicyViolation)
        }
    }

    /// Recommended default KEM algorithm under this policy (`X-Wing` satisfies all policies).
    #[inline]
    pub const fn default_kem(self) -> KemAlgorithm {
        KemAlgorithm::XWing
    }

    /// Checks whether digital signature algorithm `alg` satisfies this security policy.
    ///
    /// Returns [`Error::PolicyViolation`] if `alg` is disallowed.
    pub const fn validate_signature(self, alg: SignatureAlgorithm) -> Result<()> {
        let allowed = match alg {
            SignatureAlgorithm::MlDsa44
            | SignatureAlgorithm::SlhDsaShake128s
            | SignatureAlgorithm::SlhDsaShake128f => {
                matches!(self, Self::Permissive | Self::NistPost2030)
            }
            SignatureAlgorithm::MlDsa65
            | SignatureAlgorithm::MlDsa87
            | SignatureAlgorithm::SlhDsaShake192s
            | SignatureAlgorithm::SlhDsaShake192f
            | SignatureAlgorithm::SlhDsaShake256s
            | SignatureAlgorithm::SlhDsaShake256f => matches!(
                self,
                Self::Permissive | Self::NistPost2030 | Self::CryptrecCategory3Plus
            ),
            SignatureAlgorithm::MlDsa65Ed25519 => matches!(
                self,
                Self::Permissive
                    | Self::NistPost2030
                    | Self::CryptrecCategory3Plus
                    | Self::HybridRequired
            ),
        };

        if allowed {
            Ok(())
        } else {
            Err(Error::PolicyViolation)
        }
    }

    /// Recommended default digital signature algorithm under this policy.
    ///
    /// Returns [`SignatureAlgorithm::MlDsa65Ed25519`] for [`Self::HybridRequired`] and
    /// [`SignatureAlgorithm::MlDsa65`] otherwise.
    #[inline]
    pub const fn default_signature(self) -> SignatureAlgorithm {
        match self {
            Self::HybridRequired => SignatureAlgorithm::MlDsa65Ed25519,
            Self::Permissive | Self::NistPost2030 | Self::CryptrecCategory3Plus => {
                SignatureAlgorithm::MlDsa65
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_matrix_enforcement() {
        assert_eq!(
            SecurityPolicy::Permissive.validate_kem(KemAlgorithm::MlKem512),
            Ok(())
        );
        assert_eq!(
            SecurityPolicy::NistPost2030.validate_kem(KemAlgorithm::MlKem512),
            Ok(())
        );

        // Japan CRYPTREC Category 3+ rejects ML-KEM-512, allows 768 / 1024 / X-Wing
        assert_eq!(
            SecurityPolicy::CryptrecCategory3Plus.validate_kem(KemAlgorithm::MlKem512),
            Err(Error::PolicyViolation)
        );
        assert_eq!(
            SecurityPolicy::CryptrecCategory3Plus.validate_kem(KemAlgorithm::MlKem768),
            Ok(())
        );
        assert_eq!(
            SecurityPolicy::CryptrecCategory3Plus.validate_kem(KemAlgorithm::MlKem1024),
            Ok(())
        );
        assert_eq!(
            SecurityPolicy::CryptrecCategory3Plus.validate_kem(KemAlgorithm::XWing),
            Ok(())
        );

        // HybridRequired rejects pure PQC, allows X-Wing
        assert_eq!(
            SecurityPolicy::HybridRequired.validate_kem(KemAlgorithm::MlKem768),
            Err(Error::PolicyViolation)
        );
        assert_eq!(
            SecurityPolicy::HybridRequired.validate_kem(KemAlgorithm::XWing),
            Ok(())
        );
    }

    /// Pins the documented intent: `NistPost2030` admits every currently supported algorithm
    /// (all are NIST PQC or PQ/T hybrids permitted by NIST IR 8547), i.e. the same set as
    /// `Permissive`. Adding a classical-only or non-NIST algorithm must update this test.
    #[test]
    fn nist_post_2030_admits_all_supported_pqc_and_hybrid_algorithms() {
        for alg in [
            KemAlgorithm::MlKem512,
            KemAlgorithm::MlKem768,
            KemAlgorithm::MlKem1024,
            KemAlgorithm::XWing,
        ] {
            assert_eq!(SecurityPolicy::NistPost2030.validate_kem(alg), Ok(()));
            assert_eq!(SecurityPolicy::Permissive.validate_kem(alg), Ok(()));
        }
        for alg in [
            SignatureAlgorithm::MlDsa44,
            SignatureAlgorithm::MlDsa65,
            SignatureAlgorithm::MlDsa87,
            SignatureAlgorithm::SlhDsaShake128s,
            SignatureAlgorithm::SlhDsaShake128f,
            SignatureAlgorithm::SlhDsaShake192s,
            SignatureAlgorithm::SlhDsaShake192f,
            SignatureAlgorithm::SlhDsaShake256s,
            SignatureAlgorithm::SlhDsaShake256f,
            SignatureAlgorithm::MlDsa65Ed25519,
        ] {
            assert_eq!(SecurityPolicy::NistPost2030.validate_signature(alg), Ok(()));
            assert_eq!(SecurityPolicy::Permissive.validate_signature(alg), Ok(()));
        }
    }
}
