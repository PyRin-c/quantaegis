//! Compliance policy evaluation engine for X.509 certificates, TLS endpoints, and static scans.
//!
//! Enforces strict per-standard key, digest, and role checks and never reports `PASS` on
//! incomplete, unlinked, ambiguous, or unrecognized cryptographic evidence.

use crate::cert::chain::{ResolvedChain, RootResolution};
use crate::cert::x509::{EcCurve, PublicKeyInfo, SignatureAlgInfo, SignatureDigest};
use crate::error::{MigrateError, Result};

/// Supported audit compliance policy profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditPolicy {
    /// Google Chrome Root Program / Microsoft Edge 2027-03-15 policy for publicly trusted `WebPKI`:
    /// distrusts ECDSA P-256 (`secp256r1`) CA keys (private/locally trusted roots are unaffected).
    Chrome20270315,
    /// NSA CNSA 1.0 (RFC 8603 §3): ECDSA P-384 or RSA-3072/4096 (odd exponent `2^16 < e < 2^256`)
    /// with strictly SHA-384 signatures (`RSASSA-PSS` requires SHA-384, MGF1-SHA-384, 48-byte salt,
    /// trailerField 1). Rejects P-256, P-521, other RSA sizes/exponents, SHA-256/SHA-512, and non-CNSA-1.0 keys.
    Cnsa1,
    /// NSA CNSA 2.0 PKIX profile (`draft-jenkins-cnsa2-pkix-profile`): CA certificates require
    /// `ML-DSA-87`, end-entity certificates allow `ML-DSA-87` or `ML-KEM-1024`, and all X.509
    /// certificate signatures must be `ML-DSA-87`.
    Cnsa2,
    /// NIST IR 8547 quantum-transition readiness subset: rejects quantum-vulnerable classical keys
    /// and signatures, accepts NIST-standardized PQC (FIPS 203/204/205) and PQ/classical hybrids.
    NistIr8547,
    /// Japan CRYPTREC Category 3+ PQC readiness subset: rejects classical-only keys/signatures and
    /// Category 1/2 PQC (`ML-KEM-512`, `ML-DSA-44`, `SLH-DSA-SHAKE-128s/f`).
    Cryptrec,
}

impl AuditPolicy {
    /// Parses a CLI policy profile name.
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "chrome-2027-03-15" | "chrome_2027_03_15" => Ok(Self::Chrome20270315),
            "cnsa-1.0" | "cnsa_1_0" | "cnsa1" => Ok(Self::Cnsa1),
            "cnsa-2.0" | "cnsa_2_0" | "cnsa2" => Ok(Self::Cnsa2),
            "nist-ir-8547" | "nist_ir_8547" => Ok(Self::NistIr8547),
            "cryptrec" | "cryptrec-pqc" => Ok(Self::Cryptrec),
            _ => Err(MigrateError::InvalidArgs(format!(
                "unknown policy '{s}'; expected one of: chrome-2027-03-15, cnsa-1.0, cnsa-2.0, nist-ir-8547, cryptrec"
            ))),
        }
    }

    /// Canonical CLI/JSON policy identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chrome20270315 => "chrome-2027-03-15",
            Self::Cnsa1 => "cnsa-1.0",
            Self::Cnsa2 => "cnsa-2.0",
            Self::NistIr8547 => "nist-ir-8547",
            Self::Cryptrec => "cryptrec",
        }
    }
}

/// Overall evaluation status of a target or chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuditStatus {
    /// All checks passed with complete evidence.
    Pass,
    /// Compliant with mandatory rules, but advisory migration warnings exist.
    Warn,
    /// Incomplete, ambiguous, or unsupported evidence; never reported as Pass.
    Unknown,
    /// Mandatory policy violation detected.
    Fail,
}

impl AuditStatus {
    /// Canonical uppercase status label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Unknown => "UNKNOWN",
            Self::Fail => "FAIL",
        }
    }

    /// Combines two statuses, keeping the more severe outcome.
    #[must_use]
    pub fn worst(self, other: Self) -> Self {
        if other > self { other } else { self }
    }
}

/// Typed location so SARIF never confuses `host:port` endpoints with `file:line` references.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FindingLocation {
    /// File path with optional 1-based line number.
    File { path: String, line: Option<u64> },
    /// Network endpoint (`host:port`).
    Endpoint(String),
}

impl FindingLocation {
    /// Human-readable display form.
    pub fn display_string(&self) -> String {
        match self {
            Self::File {
                path,
                line: Some(ln),
            } => format!("{path}:{ln}"),
            Self::File { path, line: None } => path.clone(),
            Self::Endpoint(ep) => ep.clone(),
        }
    }
}

/// A single structured policy finding attached to a target, file, or certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// Stable rule identifier (used in JSON and SARIF `ruleId`).
    pub rule_id: String,
    /// Severity / status of this finding.
    pub status: AuditStatus,
    /// Optional 0-based certificate depth in the chain.
    pub cert_depth: Option<usize>,
    /// Typed finding location (file+optional line or network endpoint).
    pub location: FindingLocation,
    /// Human-readable explanation.
    pub message: String,
    /// Actionable remediation guidance.
    pub remediation: String,
}

/// Complete policy evaluation result for a certificate chain.
#[derive(Clone, Debug)]
pub struct ChainEvaluation {
    /// Overall worst-case status.
    pub status: AuditStatus,
    /// All emitted findings.
    pub findings: Vec<Finding>,
}

/// Evaluates a standalone public key (e.g. SPKI PEM or OpenSSH `.pub`) uniformly under `policy`.
pub fn evaluate_standalone_public_key(
    location: &FindingLocation,
    pk: &PublicKeyInfo,
    policy: AuditPolicy,
) -> Option<Finding> {
    if pk.is_unknown() {
        return Some(Finding {
            rule_id: "UNSUPPORTED_PUBLIC_KEY_ALGORITHM".to_owned(),
            status: AuditStatus::Unknown,
            cert_depth: None,
            location: location.clone(),
            message: format!("Unrecognized public key algorithm '{}'.", pk.display_name()),
            remediation:
                "Inspect the OID manually; unrecognized algorithms cannot be marked compliant."
                    .to_owned(),
        });
    }

    match pk {
        PublicKeyInfo::Rsa { bits, .. } if *bits < 2048 => {
            return Some(Finding {
                rule_id: "SCAN_WEAK_RSA_KEY".to_owned(),
                status: AuditStatus::Fail,
                cert_depth: None,
                location: location.clone(),
                message: format!("Public key uses weak RSA-{bits} (< 2048 bits)."),
                remediation:
                    "Replace with RSA >= 3072, ECDSA P-384, or NIST PQC (ML-DSA / ML-KEM)."
                        .to_owned(),
            });
        }
        PublicKeyInfo::Dsa { .. } => {
            return Some(Finding {
                rule_id: "SCAN_DEPRECATED_DSA_KEY".to_owned(),
                status: AuditStatus::Fail,
                cert_depth: None,
                location: location.clone(),
                message: "Public key uses deprecated DSA.".to_owned(),
                remediation: "Replace with ECDSA P-384, Ed25519, or NIST PQC (ML-DSA / SLH-DSA)."
                    .to_owned(),
            });
        }
        PublicKeyInfo::Ecdsa {
            curve: EcCurve::P224 | EcCurve::ExplicitParameters,
        } => {
            return Some(Finding {
                rule_id: "WEAK_ECDSA_CURVE".to_owned(),
                status: AuditStatus::Fail,
                cert_depth: None,
                location: location.clone(),
                message: format!(
                    "Public key uses disallowed ECDSA parameter '{}'.",
                    pk.display_name()
                ),
                remediation: "Replace with ECDSA P-384, RSA >= 3072, or NIST PQC.".to_owned(),
            });
        }
        _ => {}
    }

    match policy {
        AuditPolicy::Chrome20270315 => {
            if pk.is_ecdsa_p256() {
                Some(Finding {
                    rule_id: "SCAN_P256_PUBLIC_KEY".to_owned(),
                    status: AuditStatus::Warn,
                    cert_depth: None,
                    location: location.clone(),
                    message: "Standalone public key uses ECDSA P-256 (secp256r1).".to_owned(),
                    remediation: "Migrate away from P-256 to P-384 or NIST PQC (ML-DSA / X-Wing)."
                        .to_owned(),
                })
            } else if matches!(pk, PublicKeyInfo::Rsa { bits, .. } if *bits < 3072) {
                Some(Finding {
                    rule_id: "SCAN_RSA_BELOW_3072".to_owned(),
                    status: AuditStatus::Warn,
                    cert_depth: None,
                    location: location.clone(),
                    message: format!(
                        "Standalone public key uses {} (< RSA-3072).",
                        pk.display_name()
                    ),
                    remediation: "Upgrade to RSA >= 3072, ECDSA P-384, or NIST PQC.".to_owned(),
                })
            } else {
                None
            }
        }
        AuditPolicy::Cnsa1 => {
            if is_cnsa1_key_allowed(pk) {
                None
            } else {
                Some(Finding {
                    rule_id: "CNSA1_KEY_NONCOMPLIANT".to_owned(),
                    status: AuditStatus::Fail,
                    cert_depth: None,
                    location: location.clone(),
                    message: format!(
                        "Public key '{}' does not satisfy CNSA 1.0 (RFC 8603 §3 requires ECDSA P-384 or RSA-3072/4096 with odd exponent 2^16 < e < 2^256).",
                        pk.display_name()
                    ),
                    remediation: "Migrate to ECDSA P-384 (SHA-384) or RSA-3072/4096 (odd exponent 2^16 < e < 2^256, SHA-384), or evaluate under cnsa-2.0 for PQC."
                        .to_owned(),
                })
            }
        }
        AuditPolicy::Cnsa2 => {
            if is_cnsa2_standalone_key_allowed(pk) {
                None
            } else {
                Some(Finding {
                    rule_id: "CNSA2_KEY_NONCOMPLIANT".to_owned(),
                    status: AuditStatus::Fail,
                    cert_depth: None,
                    location: location.clone(),
                    message: format!(
                        "Public key '{}' does not meet CNSA 2.0 PKIX requirements (ML-DSA-87 or ML-KEM-1024).",
                        pk.display_name()
                    ),
                    remediation:
                        "Migrate to ML-DSA-87 (signing) or ML-KEM-1024 (key establishment)."
                            .to_owned(),
                })
            }
        }
        AuditPolicy::NistIr8547 => {
            if pk.is_pqc_or_hybrid() {
                None
            } else {
                Some(Finding {
                    rule_id: "NIST_IR_8547_QUANTUM_VULNERABLE".to_owned(),
                    status: AuditStatus::Fail,
                    cert_depth: None,
                    location: location.clone(),
                    message: format!(
                        "Public key '{}' is quantum-vulnerable under NIST IR 8547 transition readiness.",
                        pk.display_name()
                    ),
                    remediation: "Migrate to NIST-standardized PQC (ML-KEM, ML-DSA, SLH-DSA) or PQ/classical hybrids."
                        .to_owned(),
                })
            }
        }
        AuditPolicy::Cryptrec => {
            if !pk.is_pqc_or_hybrid() {
                Some(Finding {
                    rule_id: "CRYPTREC_CLASSICAL_ONLY".to_owned(),
                    status: AuditStatus::Fail,
                    cert_depth: None,
                    location: location.clone(),
                    message: format!(
                        "Public key '{}' is classical-only (fails CRYPTREC Category 3+ PQC readiness subset).",
                        pk.display_name()
                    ),
                    remediation: "Migrate to Category 3+ PQC (ML-KEM-768/1024, X-Wing, ML-DSA-65/87, SLH-DSA-192/256, or MLDSA65-Ed25519-SHA512)."
                        .to_owned(),
                })
            } else if is_below_nist_category3(pk) {
                Some(Finding {
                    rule_id: "PQC_BELOW_CATEGORY3".to_owned(),
                    status: AuditStatus::Fail,
                    cert_depth: None,
                    location: location.clone(),
                    message: format!(
                        "Public key '{}' is NIST Category 1/2 (below CRYPTREC Category 3+ readiness baseline).",
                        pk.display_name()
                    ),
                    remediation: "Upgrade to ML-KEM-768/1024, X-Wing, ML-DSA-65/87, SLH-DSA-192/256, or MLDSA65-Ed25519-SHA512."
                        .to_owned(),
                })
            } else {
                None
            }
        }
    }
}

/// Evaluates a strictly linked X.509 certificate chain under `policy`.
pub fn evaluate_chain(
    location: &FindingLocation,
    chain: &ResolvedChain,
    policy: AuditPolicy,
) -> ChainEvaluation {
    let mut findings = Vec::new();
    let mut status = AuditStatus::Pass;

    if chain.entries.is_empty() {
        return ChainEvaluation {
            status: AuditStatus::Unknown,
            findings: vec![Finding {
                rule_id: "EMPTY_CHAIN".to_owned(),
                status: AuditStatus::Unknown,
                cert_depth: None,
                location: location.clone(),
                message: "No certificates were present to evaluate.".to_owned(),
                remediation: "Provide a valid PEM/DER certificate chain or reachable TLS endpoint."
                    .to_owned(),
            }],
        };
    }

    if chain.invalid_signature_detected {
        push_finding(
            &mut findings,
            &mut status,
            Finding {
                rule_id: "INVALID_CHAIN_SIGNATURE".to_owned(),
                status: AuditStatus::Fail,
                cert_depth: None,
                location: location.clone(),
                message: "A verifiable certificate signature failed cryptographic verification along the chain.".to_owned(),
                remediation: "Re-issue or inspect the corrupted/forged certificate chain.".to_owned(),
            },
        );
    }

    if chain.unlinked_extra_count > 0 {
        push_finding(
            &mut findings,
            &mut status,
            Finding {
                rule_id: "UNLINKED_EXTRA_CERTIFICATES".to_owned(),
                status: AuditStatus::Unknown,
                cert_depth: None,
                location: location.clone(),
                message: format!(
                    "{} certificate(s) in the bundle did not link via Issuer DN / AKI-SKI / CA eligibility to certificate [0] and were excluded from trust resolution.",
                    chain.unlinked_extra_count
                ),
                remediation: "Verify the server sends a properly linked certificate chain from leaf to issuer CA.".to_owned(),
            },
        );
    }

    if chain.ambiguous_trust_path {
        push_finding(
            &mut findings,
            &mut status,
            Finding {
                rule_id: "AMBIGUOUS_TRUST_PATH".to_owned(),
                status: AuditStatus::Unknown,
                cert_depth: None,
                location: location.clone(),
                message: "Multiple candidate issuer/root certificates matched without unique cryptographic disambiguation; all candidates were evaluated."
                    .to_owned(),
                remediation: "Inspect cross-signed or same-DN rollover roots and supply unambiguous AKI/SKI or pinned roots."
                    .to_owned(),
            },
        );
    }

    for entry in &chain.entries {
        let cert = &entry.cert;
        let is_ca = entry.role.is_ca_role() || cert.is_ca == Some(true);

        if cert.public_key.is_unknown() {
            push_finding(
                &mut findings,
                &mut status,
                Finding {
                    rule_id: "UNSUPPORTED_PUBLIC_KEY_ALGORITHM".to_owned(),
                    status: AuditStatus::Unknown,
                    cert_depth: Some(entry.depth),
                    location: location.clone(),
                    message: format!(
                        "Certificate [{}] ({}) uses unrecognized public key OID '{}'.",
                        entry.depth,
                        cert.subject.display,
                        cert.public_key.display_name()
                    ),
                    remediation:
                        "Manually inspect this OID; unknown algorithms cannot be marked compliant."
                            .to_owned(),
                },
            );
        }

        if cert.signature_algorithm.is_unknown {
            push_finding(
                &mut findings,
                &mut status,
                Finding {
                    rule_id: "UNSUPPORTED_SIGNATURE_ALGORITHM".to_owned(),
                    status: AuditStatus::Unknown,
                    cert_depth: Some(entry.depth),
                    location: location.clone(),
                    message: format!(
                        "Certificate [{}] ({}) uses unrecognized signature algorithm '{}'.",
                        entry.depth, cert.subject.display, cert.signature_algorithm.name
                    ),
                    remediation: "Manually verify this signature algorithm OID.".to_owned(),
                },
            );
        }

        // Universal broken legacy crypto checks
        if cert.signature_algorithm.is_weak_hash {
            push_finding(
                &mut findings,
                &mut status,
                Finding {
                    rule_id: "WEAK_LEGACY_HASH".to_owned(),
                    status: AuditStatus::Fail,
                    cert_depth: Some(entry.depth),
                    location: location.clone(),
                    message: format!(
                        "Certificate [{}] ({}) uses broken signature hash '{}'.",
                        entry.depth, cert.subject.display, cert.signature_algorithm.name
                    ),
                    remediation: "Replace the certificate chain with SHA-256/SHA-384 or PQC signatures immediately."
                        .to_owned(),
                },
            );
        }

        match &cert.public_key {
            PublicKeyInfo::Rsa { bits, .. } if *bits < 2048 => {
                push_finding(
                    &mut findings,
                    &mut status,
                    Finding {
                        rule_id: "WEAK_RSA_KEY".to_owned(),
                        status: AuditStatus::Fail,
                        cert_depth: Some(entry.depth),
                        location: location.clone(),
                        message: format!(
                            "Certificate [{}] ({}) uses RSA-{bits} (< 2048 bits).",
                            entry.depth, cert.subject.display
                        ),
                        remediation: "Re-issue with RSA >= 3072, ECDSA P-384, or ML-DSA."
                            .to_owned(),
                    },
                );
            }
            PublicKeyInfo::Dsa { .. } => {
                push_finding(
                    &mut findings,
                    &mut status,
                    Finding {
                        rule_id: "WEAK_DSA_KEY".to_owned(),
                        status: AuditStatus::Fail,
                        cert_depth: Some(entry.depth),
                        location: location.clone(),
                        message: format!(
                            "Certificate [{}] ({}) uses deprecated DSA public key.",
                            entry.depth, cert.subject.display
                        ),
                        remediation: "Replace with ECDSA P-384, RSA >= 3072, or ML-DSA.".to_owned(),
                    },
                );
            }
            PublicKeyInfo::Ecdsa {
                curve: EcCurve::P224 | EcCurve::ExplicitParameters,
            } => {
                push_finding(
                    &mut findings,
                    &mut status,
                    Finding {
                        rule_id: "WEAK_ECDSA_CURVE".to_owned(),
                        status: AuditStatus::Fail,
                        cert_depth: Some(entry.depth),
                        location: location.clone(),
                        message: format!(
                            "Certificate [{}] ({}) uses disallowed ECDSA parameter '{}'.",
                            entry.depth,
                            cert.subject.display,
                            cert.public_key.display_name()
                        ),
                        remediation: "Replace with ECDSA P-384, RSA >= 3072, or ML-DSA.".to_owned(),
                    },
                );
            }
            _ => {}
        }

        // Policy-specific checks
        match policy {
            AuditPolicy::Chrome20270315 => {
                if cert.public_key.is_ecdsa_p256() {
                    if is_ca {
                        push_finding(
                            &mut findings,
                            &mut status,
                            Finding {
                                rule_id: "CHROME_2027_CA_P256".to_owned(),
                                status: AuditStatus::Fail,
                                cert_depth: Some(entry.depth),
                                location: location.clone(),
                                message: format!(
                                    "CA certificate [{}] ({}, role={}) uses ECDSA P-256 (secp256r1). For publicly trusted Chrome/Edge chains, P-256 CA keys are distrusted starting 2027-03-15 (locally trusted private PKIs are excluded from the Chrome Root Program).",
                                    entry.depth,
                                    cert.subject.display,
                                    entry.role.as_str()
                                ),
                                remediation: "For public WebPKI sites, switch your CA/CDN/hosting certificate chain to a P-384 or RSA 3072+ CA hierarchy before 2027-03-15."
                                    .to_owned(),
                            },
                        );
                    } else {
                        push_finding(
                            &mut findings,
                            &mut status,
                            Finding {
                                rule_id: "LEAF_P256_ADVISORY".to_owned(),
                                status: AuditStatus::Warn,
                                cert_depth: Some(entry.depth),
                                location: location.clone(),
                                message: format!(
                                    "Leaf certificate [{}] ({}) uses ECDSA P-256. Not immediately blocked by the 2027-03-15 public CA-key rule, but migrating away from P-256 is strongly recommended.",
                                    entry.depth, cert.subject.display
                                ),
                                remediation: "Rotate server leaf keys to ECDSA P-384 or RSA 3072+ at the next renewal."
                                    .to_owned(),
                            },
                        );
                    }
                } else if let PublicKeyInfo::Rsa { bits, .. } = cert.public_key
                    && (2048..3072).contains(&bits)
                {
                    push_finding(
                        &mut findings,
                        &mut status,
                        Finding {
                            rule_id: "CNSA1_BELOW_BASELINE".to_owned(),
                            status: AuditStatus::Warn,
                            cert_depth: Some(entry.depth),
                            location: location.clone(),
                            message: format!(
                                "Certificate [{}] ({}, role={}) uses RSA-{bits}, below the CNSA 1.0 RSA-3072 baseline recommended alongside the Chrome 2027-03-15 transition.",
                                entry.depth,
                                cert.subject.display,
                                entry.role.as_str()
                            ),
                            remediation:
                                "Plan upgrade to ECDSA P-384 or RSA >= 3072 (and PQC readiness)."
                                    .to_owned(),
                        },
                    );
                }
            }
            AuditPolicy::Cnsa1 => {
                if !cert.public_key.is_unknown() && !is_cnsa1_key_allowed(&cert.public_key) {
                    push_finding(
                        &mut findings,
                        &mut status,
                        Finding {
                            rule_id: "CNSA1_KEY_NONCOMPLIANT".to_owned(),
                            status: AuditStatus::Fail,
                            cert_depth: Some(entry.depth),
                            location: location.clone(),
                            message: format!(
                                "Certificate [{}] ({}, role={}) uses {}, which does not meet CNSA 1.0 (RFC 8603 §3 requires ECDSA P-384 or RSA-3072/4096 with odd exponent 2^16 < e < 2^256).",
                                entry.depth,
                                cert.subject.display,
                                entry.role.as_str(),
                                cert.public_key.display_name()
                            ),
                            remediation:
                                "Migrate to ECDSA P-384 (SHA-384) or RSA-3072/4096 (odd exponent 2^16 < e < 2^256, SHA-384)."
                                    .to_owned(),
                        },
                    );
                }
                if !cert.signature_algorithm.is_unknown
                    && !is_cnsa1_sig_allowed(&cert.signature_algorithm)
                {
                    push_finding(
                        &mut findings,
                        &mut status,
                        Finding {
                            rule_id: "CNSA1_DIGEST_NONCOMPLIANT".to_owned(),
                            status: AuditStatus::Fail,
                            cert_depth: Some(entry.depth),
                            location: location.clone(),
                            message: format!(
                                "Certificate [{}] ({}) uses signature algorithm '{}' (CNSA 1.0 / RFC 8603 §3 strictly requires ecdsa-with-SHA384, sha384WithRSAEncryption, or RSASSA-PSS with SHA-384 / MGF1-SHA-384 / 48-byte salt / trailerField 1).",
                                entry.depth, cert.subject.display, cert.signature_algorithm.name
                            ),
                            remediation: "Re-issue with ecdsa-with-SHA384, sha384WithRSAEncryption, or RFC 8603 RSASSA-PSS(SHA-384, MGF1-SHA-384, salt=48)."
                                .to_owned(),
                        },
                    );
                }
            }
            AuditPolicy::Cnsa2 => {
                let key_ok = if is_ca {
                    is_cnsa2_ca_key_allowed(&cert.public_key)
                } else {
                    is_cnsa2_standalone_key_allowed(&cert.public_key)
                };
                if !cert.public_key.is_unknown() && !key_ok {
                    push_finding(
                        &mut findings,
                        &mut status,
                        Finding {
                            rule_id: "CNSA2_KEY_NONCOMPLIANT".to_owned(),
                            status: AuditStatus::Fail,
                            cert_depth: Some(entry.depth),
                            location: location.clone(),
                            message: format!(
                                "Certificate [{}] ({}, role={}) uses '{}'; CNSA 2.0 PKIX profile requires ML-DSA-87 for CAs and ML-DSA-87 or ML-KEM-1024 for end-entity certificates.",
                                entry.depth,
                                cert.subject.display,
                                entry.role.as_str(),
                                cert.public_key.display_name()
                            ),
                            remediation: if is_ca {
                                "Migrate CA key to ML-DSA-87.".to_owned()
                            } else {
                                "Migrate end-entity key to ML-DSA-87 or ML-KEM-1024.".to_owned()
                            },
                        },
                    );
                }
                if !cert.signature_algorithm.is_unknown
                    && !is_cnsa2_sig_allowed(&cert.signature_algorithm)
                {
                    push_finding(
                        &mut findings,
                        &mut status,
                        Finding {
                            rule_id: "CNSA2_SIGNATURE_NONCOMPLIANT".to_owned(),
                            status: AuditStatus::Fail,
                            cert_depth: Some(entry.depth),
                            location: location.clone(),
                            message: format!(
                                "Certificate [{}] ({}) is signed with '{}'; CNSA 2.0 PKIX profile requires ML-DSA-87 signatures.",
                                entry.depth, cert.subject.display, cert.signature_algorithm.name
                            ),
                            remediation: "Re-issue certificate under an ML-DSA-87 CA.".to_owned(),
                        },
                    );
                }
            }
            AuditPolicy::NistIr8547 => {
                if !cert.public_key.is_unknown() && !cert.public_key.is_pqc_or_hybrid() {
                    push_finding(
                        &mut findings,
                        &mut status,
                        Finding {
                            rule_id: "NIST_IR_8547_QUANTUM_VULNERABLE".to_owned(),
                            status: AuditStatus::Fail,
                            cert_depth: Some(entry.depth),
                            location: location.clone(),
                            message: format!(
                                "Certificate [{}] ({}, role={}) uses quantum-vulnerable classical key '{}' (NIST IR 8547 transition readiness subset).",
                                entry.depth,
                                cert.subject.display,
                                entry.role.as_str(),
                                cert.public_key.display_name()
                            ),
                            remediation: "Plan migration to NIST-standardized PQC (ML-DSA, SLH-DSA, ML-KEM) or PQ/classical hybrids."
                                .to_owned(),
                        },
                    );
                }
                if !cert.signature_algorithm.is_unknown
                    && !is_pqc_or_hybrid_sig(&cert.signature_algorithm)
                {
                    push_finding(
                        &mut findings,
                        &mut status,
                        Finding {
                            rule_id: "NIST_IR_8547_QUANTUM_VULNERABLE_SIG".to_owned(),
                            status: AuditStatus::Fail,
                            cert_depth: Some(entry.depth),
                            location: location.clone(),
                            message: format!(
                                "Certificate [{}] ({}) uses quantum-vulnerable classical signature '{}'.",
                                entry.depth, cert.subject.display, cert.signature_algorithm.name
                            ),
                            remediation: "Re-issue certificate using NIST-standardized PQC or PQ/classical hybrid signatures."
                                .to_owned(),
                        },
                    );
                }
            }
            AuditPolicy::Cryptrec => {
                if !cert.public_key.is_unknown() && !cert.public_key.is_pqc_or_hybrid() {
                    push_finding(
                        &mut findings,
                        &mut status,
                        Finding {
                            rule_id: "CRYPTREC_CLASSICAL_ONLY".to_owned(),
                            status: AuditStatus::Fail,
                            cert_depth: Some(entry.depth),
                            location: location.clone(),
                            message: format!(
                                "Certificate [{}] ({}, role={}) uses classical-only key '{}' (CRYPTREC Category 3+ PQC readiness subset).",
                                entry.depth,
                                cert.subject.display,
                                entry.role.as_str(),
                                cert.public_key.display_name()
                            ),
                            remediation: "Migrate to ML-DSA-65/87, SLH-DSA-192/256, or MLDSA65-Ed25519-SHA512."
                                .to_owned(),
                        },
                    );
                } else if is_below_nist_category3(&cert.public_key) {
                    push_finding(
                        &mut findings,
                        &mut status,
                        Finding {
                            rule_id: "PQC_BELOW_CATEGORY3".to_owned(),
                            status: AuditStatus::Fail,
                            cert_depth: Some(entry.depth),
                            location: location.clone(),
                            message: format!(
                                "Certificate [{}] ({}) uses '{}' (below NIST Category 3).",
                                entry.depth,
                                cert.subject.display,
                                cert.public_key.display_name()
                            ),
                            remediation: "Use ML-KEM-768/1024, ML-DSA-65/87, SLH-DSA-192/256, or MLDSA65-Ed25519-SHA512."
                                .to_owned(),
                        },
                    );
                }
                if !cert.signature_algorithm.is_unknown {
                    if !is_pqc_or_hybrid_sig(&cert.signature_algorithm) {
                        push_finding(
                            &mut findings,
                            &mut status,
                            Finding {
                                rule_id: "CRYPTREC_CLASSICAL_ONLY_SIG".to_owned(),
                                status: AuditStatus::Fail,
                                cert_depth: Some(entry.depth),
                                location: location.clone(),
                                message: format!(
                                    "Certificate [{}] ({}) uses classical-only signature '{}' (fails CRYPTREC Category 3+ PQC readiness subset).",
                                    entry.depth, cert.subject.display, cert.signature_algorithm.name
                                ),
                                remediation: "Re-issue under an ML-DSA-65/87, SLH-DSA-192/256, or MLDSA65-Ed25519-SHA512 CA."
                                    .to_owned(),
                            },
                        );
                    } else if is_sig_below_nist_category3(&cert.signature_algorithm) {
                        push_finding(
                            &mut findings,
                            &mut status,
                            Finding {
                                rule_id: "PQC_SIG_BELOW_CATEGORY3".to_owned(),
                                status: AuditStatus::Fail,
                                cert_depth: Some(entry.depth),
                                location: location.clone(),
                                message: format!(
                                    "Certificate [{}] ({}) uses signature '{}' (below NIST Category 3).",
                                    entry.depth, cert.subject.display, cert.signature_algorithm.name
                                ),
                                remediation: "Use ML-DSA-65/87, SLH-DSA-192/256, or MLDSA65-Ed25519-SHA512 signatures."
                                    .to_owned(),
                            },
                        );
                    }
                }
            }
        }
    }

    // Fail-closed checks: unresolved off-wire Root CA OR unverified classical self-issued root
    // (which could be an identifier-free same-DN rollover signed by an absent root) must never PASS.
    match chain.root_resolution {
        RootResolution::UnresolvedOffWire => {
            push_finding(
                &mut findings,
                &mut status,
                Finding {
                    rule_id: "INCOMPLETE_CHAIN_ROOT_UNRESOLVED".to_owned(),
                    status: AuditStatus::Unknown,
                    cert_depth: None,
                    location: location.clone(),
                    message: "Linked path did not terminate at a verified self-signed CA or matching --root-store anchor; off-wire Root CA key type is unverified."
                        .to_owned(),
                    remediation: "Supply --root-store <roots.pem> (e.g., Chrome Root Store snapshot) or include the linked Root CA certificate."
                        .to_owned(),
                },
            );
        }
        RootResolution::SelfIssuedUnverified => {
            push_finding(
                &mut findings,
                &mut status,
                Finding {
                    rule_id: "UNVERIFIED_SELF_ISSUED_ROOT".to_owned(),
                    status: AuditStatus::Unknown,
                    cert_depth: None,
                    location: location.clone(),
                    message: "Chain terminated at a self-issued classical certificate not present in --root-store; because classical RSA/ECDSA self-signatures are not cryptographically verified, a same-DN rollover signed by an absent root cannot be ruled out."
                        .to_owned(),
                    remediation: "Pin the expected trust anchor with --root-store <roots.pem> to prove termination at a known root."
                        .to_owned(),
                },
            );
        }
        RootResolution::SelfSignedVerified | RootResolution::ResolvedInRootStore { .. } => {}
    }

    ChainEvaluation { status, findings }
}

/// RFC 8603 §3 & §5.4.2 CNSA 1.0 permitted public keys: strictly ECDSA P-384 or RSA-3072/4096
/// (`rsaEncryption` with `NULL` parameters and odd public exponent strictly `2^16 < e < 2^256`).
const fn is_cnsa1_key_allowed(pk: &PublicKeyInfo) -> bool {
    match pk {
        PublicKeyInfo::Rsa {
            bits,
            exponent_cnsa1_ok,
            spki_rsa_encryption_null,
        } => (*bits == 3072 || *bits == 4096) && *exponent_cnsa1_ok && *spki_rsa_encryption_null,
        PublicKeyInfo::Ecdsa {
            curve: EcCurve::P384,
        } => true,
        _ => false,
    }
}

/// RFC 8603 §3 CNSA 1.0 permitted X.509 signatures: strictly `ecdsa-with-SHA384`,
/// `sha384WithRSAEncryption`, or `RSASSA-PSS` with SHA-384 + MGF1(SHA-384) + 48-byte salt + trailerField 1.
fn is_cnsa1_sig_allowed(sig: &SignatureAlgInfo) -> bool {
    match sig.oid.as_str() {
        "1.2.840.10045.4.3.3" | "1.2.840.113549.1.1.12" => true,
        "1.2.840.113549.1.1.10" => sig.pss_params.as_ref().is_some_and(|p| {
            p.hash_digest == SignatureDigest::Sha384
                && p.mgf_oid == "1.2.840.113549.1.1.8"
                && p.mgf_hash_digest == SignatureDigest::Sha384
                && p.salt_length == 48
                && p.trailer_field == 1
        }),
        _ => false,
    }
}

/// CNSA 2.0 PKIX CA public key (`draft-jenkins-cnsa2-pkix-profile`): strictly `ML-DSA-87`.
fn is_cnsa2_ca_key_allowed(pk: &PublicKeyInfo) -> bool {
    matches!(
        pk,
        PublicKeyInfo::MlDsa {
            variant: "ML-DSA-87"
        }
    )
}

/// CNSA 2.0 PKIX standalone / end-entity public key: `ML-DSA-87` or `ML-KEM-1024`.
fn is_cnsa2_standalone_key_allowed(pk: &PublicKeyInfo) -> bool {
    matches!(
        pk,
        PublicKeyInfo::MlDsa {
            variant: "ML-DSA-87"
        } | PublicKeyInfo::MlKem {
            variant: "ML-KEM-1024"
        }
    )
}

/// CNSA 2.0 PKIX certificate signature algorithm: strictly `ML-DSA-87`.
fn is_cnsa2_sig_allowed(sig: &SignatureAlgInfo) -> bool {
    sig.oid == "2.16.840.1.101.3.4.3.19"
}

fn is_pqc_or_hybrid_sig(sig: &SignatureAlgInfo) -> bool {
    matches!(
        sig.oid.as_str(),
        "2.16.840.1.101.3.4.3.17"
            | "2.16.840.1.101.3.4.3.18"
            | "2.16.840.1.101.3.4.3.19"
            | "2.16.840.1.101.3.4.3.26"
            | "2.16.840.1.101.3.4.3.27"
            | "2.16.840.1.101.3.4.3.28"
            | "2.16.840.1.101.3.4.3.29"
            | "2.16.840.1.101.3.4.3.30"
            | "2.16.840.1.101.3.4.3.31"
            | "1.3.6.1.5.5.7.6.48"
    )
}

fn is_sig_below_nist_category3(sig: &SignatureAlgInfo) -> bool {
    matches!(
        sig.oid.as_str(),
        "2.16.840.1.101.3.4.3.17" | "2.16.840.1.101.3.4.3.26" | "2.16.840.1.101.3.4.3.27"
    )
}

/// Returns `true` for NIST PQC Category 1/2 parameter sets disallowed by Category 3+ policies.
fn is_below_nist_category3(pk: &PublicKeyInfo) -> bool {
    matches!(
        pk,
        PublicKeyInfo::MlKem {
            variant: "ML-KEM-512"
        } | PublicKeyInfo::MlDsa {
            variant: "ML-DSA-44"
        } | PublicKeyInfo::SlhDsa {
            variant: "SLH-DSA-SHAKE-128s" | "SLH-DSA-SHAKE-128f"
        }
    )
}

/// Computes deterministic CLI exit code from an overall status and `--strict` flag.
pub const fn exit_code_for(status: AuditStatus, strict: bool) -> u8 {
    match status {
        AuditStatus::Pass => 0,
        AuditStatus::Warn => {
            if strict {
                2
            } else {
                0
            }
        }
        AuditStatus::Unknown => 2,
        AuditStatus::Fail => 1,
    }
}

fn push_finding(findings: &mut Vec<Finding>, status: &mut AuditStatus, finding: Finding) {
    *status = status.worst(finding.status);
    findings.push(finding);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::asn1::test_builder as der;
    use crate::cert::chain::{RootStore, resolve_chain};
    use crate::cert::x509::{parse_certificate_der, test_fixtures as fx};

    fn ep(s: &str) -> FindingLocation {
        FindingLocation::Endpoint(s.to_owned())
    }

    #[test]
    fn disconnected_unrelated_p384_root_does_not_turn_unknown_into_pass() -> Result<()> {
        let leaf = parse_certificate_der(&fx::make_cert(
            "orphan.example.com",
            "Missing Issuer",
            fx::spki_ecdsa_p384(),
            &[1, 2, 840, 10045, 4, 3, 3],
            false,
            None,
            Some(&[1; 8]),
        ))?;
        let unrelated_root = parse_certificate_der(&fx::make_cert(
            "Unrelated P384 Root",
            "Unrelated P384 Root",
            fx::spki_ecdsa_p384(),
            &[1, 2, 840, 10045, 4, 3, 3],
            true,
            Some(&[9; 8]),
            None,
        ))?;

        let resolved = resolve_chain(&[leaf, unrelated_root], &RootStore::empty());
        assert_eq!(resolved.unlinked_extra_count, 1);
        assert_eq!(resolved.root_resolution, RootResolution::UnresolvedOffWire);
        let eval = evaluate_chain(
            &ep("orphan.example.com"),
            &resolved,
            AuditPolicy::Chrome20270315,
        );
        assert_eq!(eval.status, AuditStatus::Unknown);
        assert_eq!(exit_code_for(eval.status, false), 2);
        Ok(())
    }

    #[test]
    fn same_dn_rollover_p384_signed_by_old_p256_root_fails() -> Result<()> {
        let leaf = parse_certificate_der(&fx::make_cert(
            "roll.example.com",
            "Shared CA",
            fx::spki_ecdsa_p384(),
            &[1, 2, 840, 10045, 4, 3, 3],
            false,
            None,
            Some(&[0x22; 8]),
        ))?;
        // Same-DN rollover: Subject == Issuer == "Shared CA", SKI = 0x22, AKI = 0x11 (old P-256 root!)
        let rollover = parse_certificate_der(&fx::make_cert(
            "Shared CA",
            "Shared CA",
            fx::spki_ecdsa_p384(),
            &[1, 2, 840, 10045, 4, 3, 2],
            true,
            Some(&[0x22; 8]),
            Some(&[0x11; 8]),
        ))?;
        let old_p256_root = parse_certificate_der(&fx::make_cert(
            "Shared CA",
            "Shared CA",
            fx::spki_ecdsa_p256(),
            &[1, 2, 840, 10045, 4, 3, 2],
            true,
            Some(&[0x11; 8]),
            None,
        ))?;

        // Without root store: rollover has AKI != SKI -> MUST be UNKNOWN, never PASS
        let unresolved = resolve_chain(&[leaf.clone(), rollover.clone()], &RootStore::empty());
        let eval_u = evaluate_chain(
            &ep("roll.example.com"),
            &unresolved,
            AuditPolicy::Chrome20270315,
        );
        assert_eq!(eval_u.status, AuditStatus::Unknown);

        // With root store: finds old P-256 root -> MUST FAIL
        let store = RootStore::from_certs(vec![old_p256_root]);
        let resolved = resolve_chain(&[leaf, rollover], &store);
        let eval_r = evaluate_chain(
            &ep("roll.example.com"),
            &resolved,
            AuditPolicy::Chrome20270315,
        );
        assert_eq!(eval_r.status, AuditStatus::Fail);
        assert!(
            eval_r
                .findings
                .iter()
                .any(|f| f.rule_id == "CHROME_2027_CA_P256")
        );
        Ok(())
    }

    #[test]
    fn cnsa1_rejects_p521_and_sha256_and_cnsa2_rejects_mldsa65() -> Result<()> {
        let p521_root = parse_certificate_der(&fx::make_cert(
            "P521 Root",
            "P521 Root",
            fx::spki_ecdsa_p521(),
            &[1, 2, 840, 10045, 4, 3, 3],
            true,
            None,
            None,
        ))?;
        let r1 = resolve_chain(&[p521_root], &RootStore::empty());
        let e1 = evaluate_chain(&ep("p521"), &r1, AuditPolicy::Cnsa1);
        assert_eq!(e1.status, AuditStatus::Fail);

        let p384_sha256_root = parse_certificate_der(&fx::make_cert(
            "P384 SHA256 Root",
            "P384 SHA256 Root",
            fx::spki_ecdsa_p384(),
            &[1, 2, 840, 10045, 4, 3, 2], // ecdsa-with-SHA256
            true,
            None,
            None,
        ))?;
        let r2 = resolve_chain(&[p384_sha256_root], &RootStore::empty());
        let e2 = evaluate_chain(&ep("p384-sha256"), &r2, AuditPolicy::Cnsa1);
        assert_eq!(e2.status, AuditStatus::Fail);
        assert!(
            e2.findings
                .iter()
                .any(|f| f.rule_id == "CNSA1_DIGEST_NONCOMPLIANT")
        );

        let mldsa65_root = parse_certificate_der(&fx::make_cert(
            "MLDSA65 Root",
            "MLDSA65 Root",
            fx::spki_ml_dsa_65(),
            &[2, 16, 840, 1, 101, 3, 4, 3, 18],
            true,
            None,
            None,
        ))?;
        let r3 = resolve_chain(&[mldsa65_root], &RootStore::empty());
        let e3 = evaluate_chain(&ep("mldsa65"), &r3, AuditPolicy::Cnsa2);
        assert_eq!(e3.status, AuditStatus::Fail);

        let mldsa87_root = parse_certificate_der(&fx::make_cert(
            "MLDSA87 Root",
            "MLDSA87 Root",
            fx::spki_ml_dsa_87(),
            &[2, 16, 840, 1, 101, 3, 4, 3, 19],
            true,
            None,
            None,
        ))?;
        let r4 = resolve_chain(&[mldsa87_root], &RootStore::empty());
        let e4 = evaluate_chain(&ep("mldsa87"), &r4, AuditPolicy::Cnsa2);
        // Synthetic signature fails real ML-DSA-87 verification -> INVALID_CHAIN_SIGNATURE!
        assert!(
            e4.findings
                .iter()
                .any(|f| f.rule_id == "INVALID_CHAIN_SIGNATURE")
        );

        // Standalone ML-KEM-512 rejected by CRYPTREC Category 3+
        let mlkem512_f = evaluate_standalone_public_key(
            &ep("kem"),
            &PublicKeyInfo::MlKem {
                variant: "ML-KEM-512",
            },
            AuditPolicy::Cryptrec,
        );
        assert!(mlkem512_f.is_some_and(|f| f.rule_id == "PQC_BELOW_CATEGORY3"));
        Ok(())
    }

    #[test]
    fn chrome_2027_warns_only_on_p256_leaf_under_p384_ca() -> Result<()> {
        let leaf = parse_certificate_der(&fx::make_cert(
            "leaf.example.com",
            "P384 Root",
            fx::spki_ecdsa_p256(),
            &[1, 2, 840, 10045, 4, 3, 3],
            false,
            None,
            Some(&[3; 8]),
        ))?;
        let root = parse_certificate_der(&fx::make_cert(
            "P384 Root",
            "P384 Root",
            fx::spki_ecdsa_p384(),
            &[1, 2, 840, 10045, 4, 3, 3],
            true,
            Some(&[3; 8]),
            None,
        ))?;

        let resolved = resolve_chain(&[leaf, root.clone()], &RootStore::from_certs(vec![root]));
        let eval = evaluate_chain(
            &ep("leaf.example.com"),
            &resolved,
            AuditPolicy::Chrome20270315,
        );
        assert_eq!(eval.status, AuditStatus::Warn);
        assert_eq!(exit_code_for(eval.status, false), 0);
        assert_eq!(exit_code_for(eval.status, true), 2);
        Ok(())
    }

    #[test]
    fn h1_rejects_incompatible_issuer_unverified_rollover_and_handles_ed25519_rollover()
    -> Result<()> {
        // 1. Ed25519-signed leaf paired with same-DN P-384 issuer must NOT pass.
        let ed_signer = ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]);
        let ed_leaf = parse_certificate_der(&fx::make_signed_ed25519_cert(
            "ed-leaf.example.com",
            "Same DN CA",
            fx::spki_ecdsa_p384(),
            &ed_signer,
            false,
            None,
            None,
        ))?;
        let incompatible_p384_ca = parse_certificate_der(&fx::make_cert(
            "Same DN CA",
            "Same DN CA",
            fx::spki_ecdsa_p384(),
            &[1, 2, 840, 10045, 4, 3, 3],
            true,
            None,
            None,
        ))?;
        let r_incompat = resolve_chain(
            &[ed_leaf, incompatible_p384_ca.clone()],
            &RootStore::from_certs(vec![incompatible_p384_ca]),
        );
        let e_incompat = evaluate_chain(&ep("ed-leaf"), &r_incompat, AuditPolicy::Chrome20270315);
        assert_eq!(e_incompat.status, AuditStatus::Unknown);

        // 2. Identifier-free P-384 self-issued cert without root-store stays UNKNOWN (never PASS).
        let unpinned_p384 = parse_certificate_der(&fx::make_cert(
            "Rollover Root",
            "Rollover Root",
            fx::spki_ecdsa_p384(),
            &[1, 2, 840, 10045, 4, 3, 3],
            true,
            None,
            None,
        ))?;
        let r_unpinned = resolve_chain(&[unpinned_p384], &RootStore::empty());
        assert_eq!(
            r_unpinned.root_resolution,
            RootResolution::SelfIssuedUnverified
        );
        let e_unpinned = evaluate_chain(&ep("roll"), &r_unpinned, AuditPolicy::Chrome20270315);
        assert_eq!(e_unpinned.status, AuditStatus::Unknown);
        assert!(
            e_unpinned
                .findings
                .iter()
                .any(|f| f.rule_id == "UNVERIFIED_SELF_ISSUED_ROOT")
        );

        // 3. Valid 3-cert Ed25519 rollover with AKI/SKI and unrelated same-DN candidate PASSES!
        let old_root_key = ed25519_dalek::SigningKey::from_bytes(&[0x22u8; 32]);
        let new_ca_key = ed25519_dalek::SigningKey::from_bytes(&[0x33u8; 32]);
        let leaf_key = ed25519_dalek::SigningKey::from_bytes(&[0x44u8; 32]);
        let old_root = parse_certificate_der(&fx::make_signed_ed25519_cert(
            "Shared Ed Root",
            "Shared Ed Root",
            fx::spki_ed25519(&old_root_key.verifying_key().to_bytes()),
            &old_root_key,
            true,
            Some(&[0xA1; 8]),
            None,
        ))?;
        let rollover_ca = parse_certificate_der(&fx::make_signed_ed25519_cert(
            "Shared Ed Root",
            "Shared Ed Root",
            fx::spki_ed25519(&new_ca_key.verifying_key().to_bytes()),
            &old_root_key,
            true,
            Some(&[0xB2; 8]),
            Some(&[0xA1; 8]),
        ))?;
        let leaf = parse_certificate_der(&fx::make_signed_ed25519_cert(
            "leaf.ed.example",
            "Shared Ed Root",
            fx::spki_ed25519(&leaf_key.verifying_key().to_bytes()),
            &new_ca_key,
            false,
            None,
            Some(&[0xB2; 8]),
        ))?;
        let r_ed = resolve_chain(&[leaf, rollover_ca, old_root], &RootStore::empty());
        assert!(!r_ed.invalid_signature_detected);
        assert_eq!(r_ed.root_resolution, RootResolution::SelfSignedVerified);
        let e_ed = evaluate_chain(&ep("ed-rollover"), &r_ed, AuditPolicy::Chrome20270315);
        assert_eq!(e_ed.status, AuditStatus::Pass);
        Ok(())
    }

    #[test]
    fn h4_strict_cnsa1_and_cnsa2_reject_invalid_combos() -> Result<()> {
        // CNSA 1.0 rejects SHA-512 signature on P-384 and rejects standalone ML-KEM-512
        let p384_sha512 = parse_certificate_der(&fx::make_cert(
            "P384 SHA512",
            "P384 SHA512",
            fx::spki_ecdsa_p384(),
            &[1, 2, 840, 10045, 4, 3, 4], // ecdsa-with-SHA512
            true,
            None,
            None,
        ))?;
        let store_sha512 = RootStore::from_certs(vec![p384_sha512.clone()]);
        let r_sha512 = resolve_chain(&[p384_sha512], &store_sha512);
        let e_sha512 = evaluate_chain(&ep("cnsa1-512"), &r_sha512, AuditPolicy::Cnsa1);
        assert_eq!(e_sha512.status, AuditStatus::Fail);
        assert!(
            e_sha512
                .findings
                .iter()
                .any(|f| f.rule_id == "CNSA1_DIGEST_NONCOMPLIANT")
        );
        assert!(
            evaluate_standalone_public_key(
                &ep("cnsa1-kem512"),
                &PublicKeyInfo::MlKem {
                    variant: "ML-KEM-512"
                },
                AuditPolicy::Cnsa1,
            )
            .is_some_and(|f| f.rule_id == "CNSA1_KEY_NONCOMPLIANT")
        );

        // CNSA 2.0 rejects ML-KEM-1024 CA with ECDSA signature AND rejects SLH-DSA-256
        let kem_ca_ecdsa = parse_certificate_der(&fx::make_cert(
            "KEM CA",
            "KEM CA",
            fx::spki_ml_kem_1024(),
            &[1, 2, 840, 10045, 4, 3, 3], // ecdsa-with-SHA384
            true,
            None,
            None,
        ))?;
        let store_kem_ca = RootStore::from_certs(vec![kem_ca_ecdsa.clone()]);
        let r_kem_ca = resolve_chain(&[kem_ca_ecdsa], &store_kem_ca);
        let e_kem_ca = evaluate_chain(&ep("cnsa2-kem-ca"), &r_kem_ca, AuditPolicy::Cnsa2);
        assert_eq!(e_kem_ca.status, AuditStatus::Fail);
        assert!(
            e_kem_ca
                .findings
                .iter()
                .any(|f| f.rule_id == "CNSA2_KEY_NONCOMPLIANT")
        );
        assert!(
            e_kem_ca
                .findings
                .iter()
                .any(|f| f.rule_id == "CNSA2_SIGNATURE_NONCOMPLIANT")
        );

        let slh_ca = parse_certificate_der(&fx::make_cert(
            "SLH CA",
            "SLH CA",
            fx::spki_slh_dsa_256s(),
            &[2, 16, 840, 1, 101, 3, 4, 3, 30],
            true,
            None,
            None,
        ))?;
        let store_slh = RootStore::from_certs(vec![slh_ca.clone()]);
        let r_slh = resolve_chain(&[slh_ca], &store_slh);
        let e_slh = evaluate_chain(&ep("cnsa2-slh"), &r_slh, AuditPolicy::Cnsa2);
        assert_eq!(e_slh.status, AuditStatus::Fail);
        assert!(
            e_slh
                .findings
                .iter()
                .any(|f| f.rule_id == "CNSA2_KEY_NONCOMPLIANT")
        );

        // Order-independent root candidate evaluation: swapping P-256 and P-384 candidate roots
        // with the same DN yields identical FAIL status regardless of store order!
        let leaf = parse_certificate_der(&fx::make_cert(
            "swap.example.com",
            "Ambiguous Root",
            fx::spki_ecdsa_p384(),
            &[1, 2, 840, 10045, 4, 3, 3],
            false,
            None,
            None,
        ))?;
        let root_a = parse_certificate_der(&fx::make_cert(
            "Ambiguous Root",
            "Ambiguous Root",
            fx::spki_ecdsa_p384(),
            &[1, 2, 840, 10045, 4, 3, 3],
            true,
            None,
            None,
        ))?;
        let root_b = parse_certificate_der(&fx::make_cert(
            "Ambiguous Root",
            "Ambiguous Root",
            fx::spki_ecdsa_p256(),
            &[1, 2, 840, 10045, 4, 3, 2],
            true,
            None,
            None,
        ))?;
        let eval_ab = evaluate_chain(
            &ep("swap"),
            &resolve_chain(
                std::slice::from_ref(&leaf),
                &RootStore::from_certs(vec![root_a.clone(), root_b.clone()]),
            ),
            AuditPolicy::Chrome20270315,
        );
        let eval_ba = evaluate_chain(
            &ep("swap"),
            &resolve_chain(&[leaf], &RootStore::from_certs(vec![root_b, root_a])),
            AuditPolicy::Chrome20270315,
        );
        assert_eq!(eval_ab.status, AuditStatus::Fail);
        assert_eq!(eval_ab.status, eval_ba.status);

        // H4 RFC 8603 §3 RSA regressions: reject RSA-3584, RSA-3072 e=3, PSS salt=20, PSS MGF1-SHA256;
        // accept conforming RSA-3072 e=65537 with PSS(SHA-384, MGF1-SHA-384, salt=48).
        let ca_rsa3072 = parse_certificate_der(&fx::make_cert(
            "CNSA1 RSA Root",
            "CNSA1 RSA Root",
            fx::spki_rsa(3072),
            &[1, 2, 840, 113_549, 1, 1, 12], // sha384WithRSAEncryption
            true,
            Some(&[0xC1; 8]),
            None,
        ))?;
        let rsa_store = RootStore::from_certs(vec![ca_rsa3072.clone()]);

        let rsa3584_leaf = parse_certificate_der(&fx::make_cert(
            "rsa3584.example",
            "CNSA1 RSA Root",
            fx::spki_rsa(3584),
            &[1, 2, 840, 113_549, 1, 1, 12],
            false,
            None,
            Some(&[0xC1; 8]),
        ))?;
        assert_eq!(
            evaluate_chain(
                &ep("rsa3584"),
                &resolve_chain(&[rsa3584_leaf], &rsa_store),
                AuditPolicy::Cnsa1
            )
            .status,
            AuditStatus::Fail
        );

        let rsa_e3_leaf = parse_certificate_der(&fx::make_cert(
            "rsae3.example",
            "CNSA1 RSA Root",
            fx::spki_rsa_with_exp(3072, 3),
            &[1, 2, 840, 113_549, 1, 1, 12],
            false,
            None,
            Some(&[0xC1; 8]),
        ))?;
        assert_eq!(
            evaluate_chain(
                &ep("rsae3"),
                &resolve_chain(&[rsa_e3_leaf], &rsa_store),
                AuditPolicy::Cnsa1
            )
            .status,
            AuditStatus::Fail
        );

        let make_pss = |hash_oid: &[u32], mgf_hash_oid: &[u32], salt: u64| {
            let h = der::sequence(&[der::oid(hash_oid)]);
            let mgf = der::sequence(&[
                der::oid(&[1, 2, 840, 113_549, 1, 1, 8]),
                der::sequence(&[der::oid(mgf_hash_oid)]),
            ]);
            let params = der::sequence(&[
                der::explicit(0, &h),
                der::explicit(1, &mgf),
                der::explicit(2, &der::integer_u64(salt)),
            ]);
            der::sequence(&[der::oid(&[1, 2, 840, 113_549, 1, 1, 10]), params])
        };

        let sha384_oid = [2, 16, 840, 1, 101, 3, 4, 2, 2];
        let sha256_oid = [2, 16, 840, 1, 101, 3, 4, 2, 1];

        let pss_salt20 = parse_certificate_der(&fx::make_cert_with_sig_alg(
            "pss20.example",
            "CNSA1 RSA Root",
            fx::spki_rsa(3072),
            make_pss(&sha384_oid, &sha384_oid, 20),
            false,
            None,
            Some(&[0xC1; 8]),
        ))?;
        assert_eq!(
            evaluate_chain(
                &ep("pss20"),
                &resolve_chain(&[pss_salt20], &rsa_store),
                AuditPolicy::Cnsa1
            )
            .status,
            AuditStatus::Fail
        );

        let pss_mgf256 = parse_certificate_der(&fx::make_cert_with_sig_alg(
            "pssmgf256.example",
            "CNSA1 RSA Root",
            fx::spki_rsa(3072),
            make_pss(&sha384_oid, &sha256_oid, 48),
            false,
            None,
            Some(&[0xC1; 8]),
        ))?;
        assert_eq!(
            evaluate_chain(
                &ep("pssmgf256"),
                &resolve_chain(&[pss_mgf256], &rsa_store),
                AuditPolicy::Cnsa1
            )
            .status,
            AuditStatus::Fail
        );

        let pss_ok = parse_certificate_der(&fx::make_cert_with_sig_alg(
            "pssok.example",
            "CNSA1 RSA Root",
            fx::spki_rsa(4096),
            make_pss(&sha384_oid, &sha384_oid, 48),
            false,
            None,
            Some(&[0xC1; 8]),
        ))?;
        assert_eq!(
            evaluate_chain(
                &ep("pssok"),
                &resolve_chain(&[pss_ok], &rsa_store),
                AuditPolicy::Cnsa1
            )
            .status,
            AuditStatus::Pass
        );

        // H4 RFC 8603 §5.4.2 regression: id-RSASSA-PSS as subject SPKI (and rsaEncryption missing NULL)
        // MUST FAIL CNSA 1.0 even with RSA-3072 e=65537 and SHA-384 signature.
        let make_rsa_spki_custom = |alg_seq: Vec<u8>| {
            let mut modulus = vec![0x81u8];
            modulus.resize(3072 / 8, 0xAB);
            let mut int_body = vec![0x00u8];
            int_body.extend_from_slice(&modulus);
            let rsa_pub_seq = der::sequence(&[
                der::tlv(crate::cert::asn1::tag::INTEGER, &int_body),
                der::integer_u64(65_537),
            ]);
            der::sequence(&[alg_seq, der::bit_string(&rsa_pub_seq)])
        };
        let pss_spki_leaf = parse_certificate_der(&fx::make_cert(
            "pss-spki.example",
            "CNSA1 RSA Root",
            make_rsa_spki_custom(der::sequence(&[der::oid(&[1, 2, 840, 113_549, 1, 1, 10])])),
            &[1, 2, 840, 113_549, 1, 1, 12],
            false,
            None,
            Some(&[0xC1; 8]),
        ))?;
        assert_eq!(
            evaluate_chain(
                &ep("pss-spki"),
                &resolve_chain(&[pss_spki_leaf], &rsa_store),
                AuditPolicy::Cnsa1
            )
            .status,
            AuditStatus::Fail
        );
        let rsa_no_null_leaf = parse_certificate_der(&fx::make_cert(
            "rsa-no-null.example",
            "CNSA1 RSA Root",
            make_rsa_spki_custom(der::sequence(&[der::oid(&[1, 2, 840, 113_549, 1, 1, 1])])),
            &[1, 2, 840, 113_549, 1, 1, 12],
            false,
            None,
            Some(&[0xC1; 8]),
        ))?;
        assert_eq!(
            evaluate_chain(
                &ep("rsa-no-null"),
                &resolve_chain(&[rsa_no_null_leaf], &rsa_store),
                AuditPolicy::Cnsa1
            )
            .status,
            AuditStatus::Fail
        );

        // H1 residual regression: valid self-signed Ed25519 CA with SKI and no AKI MUST PASS
        // even when an unrelated same-DN Ed25519 root is present in --root-store!
        let ed_k1 = ed25519_dalek::SigningKey::from_bytes(&[0x71u8; 32]);
        let ed_k2 = ed25519_dalek::SigningKey::from_bytes(&[0x72u8; 32]);
        let self_signed_ed = parse_certificate_der(&fx::make_signed_ed25519_cert(
            "Shared Ed CA",
            "Shared Ed CA",
            fx::spki_ed25519(&ed_k1.verifying_key().to_bytes()),
            &ed_k1,
            true,
            Some(&[0xE1; 8]),
            None,
        ))?;
        let unrelated_same_dn = parse_certificate_der(&fx::make_signed_ed25519_cert(
            "Shared Ed CA",
            "Shared Ed CA",
            fx::spki_ed25519(&ed_k2.verifying_key().to_bytes()),
            &ed_k2,
            true,
            Some(&[0xE2; 8]),
            None,
        ))?;
        let r_ed_self = resolve_chain(
            &[self_signed_ed],
            &RootStore::from_certs(vec![unrelated_same_dn]),
        );
        assert!(!r_ed_self.invalid_signature_detected);
        assert_eq!(
            r_ed_self.root_resolution,
            RootResolution::SelfSignedVerified
        );
        assert_eq!(
            evaluate_chain(&ep("ed-self"), &r_ed_self, AuditPolicy::Chrome20270315).status,
            AuditStatus::Pass
        );
        Ok(())
    }
}
