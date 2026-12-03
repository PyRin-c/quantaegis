//! Compliance security policies for commercial PQC migration.

use quantaegis_core::{Error, Result};

use crate::algorithm::{KemAlgorithm, SignatureAlgorithm};

/// Security policy enforced across key generation, key import, and envelope encryption/decryption.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
pub enum SecurityPolicy {
    /// Allows all supported NIST PQC and hybrid KEMs (including Category 1 `ML-KEM-512`).
    Permissive,
    /// Aligned with **NIST IR 8547 (Post-2030)**: requires NIST FIPS 203 or hybrid PQC KEMs.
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
        let allowed = match self {
            Self::Permissive | Self::NistPost2030 => true,
            Self::CryptrecCategory3Plus => alg.nist_category() >= 3,
            Self::HybridRequired => alg.is_hybrid(),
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
        let allowed = match self {
            Self::Permissive | Self::NistPost2030 => true,
            Self::CryptrecCategory3Plus => alg.nist_category() >= 3,
            Self::HybridRequired => alg.is_hybrid(),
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
}
