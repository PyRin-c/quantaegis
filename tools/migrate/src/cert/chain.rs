//! Bounded X.509 certificate path builder and offline root-store trust-anchor resolution.
//!
//! Enforces:
//! - Strict Issuer DN + AKI/SKI + CA eligibility + **signature/public-key algorithm compatibility**
//!   BEFORE attempting cryptographic signature verification (so unrelated same-DN candidates never
//!   poison a valid rollover path, and incompatible classical/PQ pairs never fall through to pass).
//! - Deterministic order-independent evaluation of multiple candidate trust anchors.
//! - Fail-closed handling of unverified self-issued classical CAs (requires either a verified
//!   self-signature or an explicit `--root-store` anchor match).

use crate::cert::x509::{CertInfo, PublicKeyInfo};
use ed25519_dalek::{Signature as Ed25519Sig, Verifier as _, VerifyingKey as Ed25519Vk};
use quantaegis_sdk::{AgileSignature, AgileVerifyingKey, SecurityPolicy, SignatureAlgorithm};
use std::collections::BTreeSet;

/// Maximum certificates accepted in a single chain.
pub const MAX_CHAIN_LENGTH: usize = 16;

/// Role of a certificate within an audited chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertRole {
    /// End-entity server / subscriber certificate.
    Leaf,
    /// Subordinate / Intermediate Certification Authority.
    IntermediateCa,
    /// Self-signed Root Certification Authority present in the provided chain.
    RootCaInChain,
    /// Root Certification Authority resolved from an external `--root-store`.
    RootCaResolved,
}

impl CertRole {
    /// Returns `true` if this certificate acts as a Certification Authority.
    pub const fn is_ca_role(self) -> bool {
        !matches!(self, Self::Leaf)
    }

    /// Canonical wire/report label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Leaf => "leaf",
            Self::IntermediateCa => "intermediate_ca",
            Self::RootCaInChain => "root_ca_in_chain",
            Self::RootCaResolved => "root_ca_resolved",
        }
    }
}

/// Cryptographic signature check status for a parent->child link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkSignatureCheck {
    /// Cryptographically verified using issuer SPKI (Ed25519, ML-DSA, SLH-DSA, Composite).
    Verified,
    /// Algorithm-compatible classical RSA/ECDSA/Ed448 link not cryptographically verified by this tool.
    UnverifiedClassical,
    /// Signature/public-key mismatch or cryptographic verification failure.
    Failed,
}

/// One certificate entry inside a resolved chain.
#[derive(Clone, Debug)]
pub struct ChainEntry {
    /// 0-based position from leaf toward root.
    pub depth: usize,
    /// Assigned role in the chain.
    pub role: CertRole,
    /// Parsed certificate metadata.
    pub cert: CertInfo,
}

/// How the top of the linked certificate path terminated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RootResolution {
    /// Terminated at a self-issued CA whose self-signature was cryptographically verified.
    SelfSignedVerified,
    /// Terminated at a self-issued CA whose classical self-signature could NOT be verified and
    /// which was NOT pinned in `--root-store` (cannot distinguish from an unseen rollover issuer).
    SelfIssuedUnverified,
    /// Matched one or more explicit trust anchors in `--root-store` (exact anchor or issuer match).
    ResolvedInRootStore { anchor_count: usize },
    /// Top certificate is not anchored and no matching trust anchor was resolved.
    UnresolvedOffWire,
}

impl RootResolution {
    /// Canonical string identifier for reports.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::SelfSignedVerified => "self_signed_verified",
            Self::SelfIssuedUnverified => "self_issued_unverified",
            Self::ResolvedInRootStore { .. } => "resolved_in_root_store",
            Self::UnresolvedOffWire => "unresolved_off_wire",
        }
    }
}

/// Offline collection of trusted root CA certificates used to resolve off-wire roots.
#[derive(Clone, Debug, Default)]
pub struct RootStore {
    anchors: Vec<CertInfo>,
}

impl RootStore {
    /// Creates an empty root store.
    pub const fn empty() -> Self {
        Self {
            anchors: Vec::new(),
        }
    }

    /// Creates a root store from parsed anchor certificates, sorted deterministically by fingerprint.
    pub fn from_certs(mut anchors: Vec<CertInfo>) -> Self {
        anchors.sort_by(|a, b| a.sha256_fingerprint.cmp(&b.sha256_fingerprint));
        Self { anchors }
    }

    /// Returns the number of loaded trust anchors.
    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    /// Returns `true` if no trust anchors are loaded.
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    /// Returns `true` if `cert` itself (exact SHA-256 fingerprint) is pinned as a CA-eligible trust anchor.
    pub fn contains_exact_anchor(&self, cert: &CertInfo) -> bool {
        self.anchors
            .iter()
            .any(|a| a.sha256_fingerprint == cert.sha256_fingerprint && is_ca_eligible(a, true))
    }

    /// Finds CA-eligible, algorithm-compatible root anchors that can issue `cert`.
    /// Filters DN + CA eligibility + algorithm compatibility + AKI/SKI BEFORE verifying signatures.
    pub fn find_issuers(&self, cert: &CertInfo) -> (Vec<CertInfo>, Vec<CertInfo>, bool) {
        let mut exact_pre = Vec::new();
        let mut dn_pre = Vec::new();
        for anchor in &self.anchors {
            if anchor.sha256_fingerprint == cert.sha256_fingerprint {
                continue;
            }
            if !is_ca_eligible(anchor, true) {
                continue;
            }
            if anchor.subject.raw_der != cert.issuer.raw_der {
                continue;
            }
            if !is_sig_compatible_with_key(&cert.signature_algorithm.oid, &anchor.public_key) {
                continue;
            }
            match (&cert.aki_key_id_hex, &anchor.ski_hex) {
                (Some(aki), Some(ski)) if aki == ski => exact_pre.push(anchor.clone()),
                (Some(_), Some(_)) => {}
                _ => dn_pre.push(anchor.clone()),
            }
        }

        let mut exact_ok = Vec::new();
        let mut exact_failed = false;
        for a in exact_pre {
            if verify_cert_signature(cert, &a) == LinkSignatureCheck::Failed {
                exact_failed = true;
            } else {
                exact_ok.push(a);
            }
        }
        if !exact_ok.is_empty() {
            return (exact_ok, Vec::new(), false);
        }

        let mut dn_ok = Vec::new();
        let mut dn_failed = false;
        for a in dn_pre {
            if verify_cert_signature(cert, &a) == LinkSignatureCheck::Failed {
                dn_failed = true;
            } else {
                dn_ok.push(a);
            }
        }
        let had_sig_failure = dn_ok.is_empty() && (exact_failed || dn_failed);
        (Vec::new(), dn_ok, had_sig_failure)
    }
}

/// Resolved certificate chain ready for policy evaluation.
#[derive(Clone, Debug)]
pub struct ResolvedChain {
    /// Linked path entries from index 0 toward the trust anchor(s).
    pub entries: Vec<ChainEntry>,
    /// Root resolution outcome.
    pub root_resolution: RootResolution,
    /// Number of certificates in the input bundle that were NOT linked to cert `[0]`.
    pub unlinked_extra_count: usize,
    /// `true` when multiple candidate trust anchors or ambiguous paths exist.
    pub ambiguous_trust_path: bool,
    /// `true` when every matching compatible candidate failed cryptographic signature verification.
    pub invalid_signature_detected: bool,
}

/// Builds a strictly linked certificate path starting at `certs[0]` and resolves trust anchors.
///
/// When multiple compatible in-bundle or `--root-store` candidates match without unique
/// cryptographic disambiguation, ALL matching candidates are evaluated deterministically
/// (fingerprint-sorted, bounded by `MAX_CHAIN_LENGTH`) while flagging `ambiguous_trust_path`.
pub fn resolve_chain(certs: &[CertInfo], root_store: &RootStore) -> ResolvedChain {
    let Some(first) = certs.first().cloned() else {
        return ResolvedChain {
            entries: Vec::new(),
            root_resolution: RootResolution::UnresolvedOffWire,
            unlinked_extra_count: 0,
            ambiguous_trust_path: false,
            invalid_signature_detected: false,
        };
    };

    let mut visited = BTreeSet::new();
    visited.insert(first.sha256_fingerprint.clone());

    // Sort remaining bundle certs deterministically so resolution never depends on input order.
    let mut pool: Vec<&CertInfo> = certs.iter().skip(1).collect();
    pool.sort_by(|a, b| a.sha256_fingerprint.cmp(&b.sha256_fingerprint));

    // Bounded BFS over linked in-bundle candidates so all ambiguous candidates are evaluated.
    let mut nodes: Vec<(usize, CertInfo)> = vec![(0, first)];
    let mut terminal_indices: Vec<usize> = Vec::new();
    let mut ambiguous_trust_path = false;
    let mut invalid_signature_detected = false;

    let mut q_idx = 0usize;
    while q_idx < nodes.len() {
        let (depth, cur) = (nodes[q_idx].0, nodes[q_idx].1.clone());
        q_idx += 1;

        // Terminal immediately if pinned in RootStore or cryptographically verified self-signed CA.
        if root_store.contains_exact_anchor(&cur) {
            terminal_indices.push(q_idx - 1);
            continue;
        }
        if cur.is_self_issued
            && !has_mismatched_aki_ski(&cur)
            && is_ca_eligible(&cur, false)
            && verify_cert_signature(&cur, &cur) == LinkSignatureCheck::Verified
        {
            terminal_indices.push(q_idx - 1);
            continue;
        }

        if nodes.len() >= MAX_CHAIN_LENGTH {
            terminal_indices.push(q_idx - 1);
            continue;
        }

        // Step 1: Filter candidates by DN + CA eligibility + algorithm compatibility + AKI/SKI FIRST.
        let mut exact_pre: Vec<&CertInfo> = Vec::new();
        let mut dn_pre: Vec<&CertInfo> = Vec::new();
        for &cand in &pool {
            if visited.contains(&cand.sha256_fingerprint) {
                continue;
            }
            if !is_ca_eligible(cand, false) {
                continue;
            }
            if cand.subject.raw_der != cur.issuer.raw_der {
                continue;
            }
            if !is_sig_compatible_with_key(&cur.signature_algorithm.oid, &cand.public_key) {
                continue;
            }
            match (&cur.aki_key_id_hex, &cand.ski_hex) {
                (Some(aki), Some(ski)) if aki == ski => exact_pre.push(cand),
                (Some(_), Some(_)) => {}
                _ => dn_pre.push(cand),
            }
        }

        // Step 2: Run signature verification ONLY on AKI-filtered candidates first, then DN-only.
        let mut verified_matches = Vec::new();
        let mut unverified_matches = Vec::new();
        let mut sig_failed_any = false;

        let active_set = if exact_pre.is_empty() {
            dn_pre
        } else {
            exact_pre
        };
        for cand in active_set {
            match verify_cert_signature(&cur, cand) {
                LinkSignatureCheck::Verified => verified_matches.push(cand),
                LinkSignatureCheck::UnverifiedClassical => unverified_matches.push(cand),
                LinkSignatureCheck::Failed => sig_failed_any = true,
            }
        }

        let chosen_list: Vec<&CertInfo> = if !verified_matches.is_empty() {
            verified_matches
        } else if !unverified_matches.is_empty() {
            unverified_matches
        } else {
            if sig_failed_any {
                invalid_signature_detected = true;
            }
            Vec::new()
        };

        if chosen_list.is_empty() {
            terminal_indices.push(q_idx - 1);
            continue;
        }

        if chosen_list.len() > 1 {
            ambiguous_trust_path = true;
        }
        let mut added_any = false;
        for parent in chosen_list {
            if nodes.len() >= MAX_CHAIN_LENGTH {
                break;
            }
            if visited.insert(parent.sha256_fingerprint.clone()) {
                nodes.push((depth + 1, parent.clone()));
                added_any = true;
            }
        }
        if !added_any {
            terminal_indices.push(q_idx - 1);
        }
    }

    let unlinked_extra_count = certs.len().saturating_sub(nodes.len());
    let terminal_set: BTreeSet<usize> = terminal_indices.iter().copied().collect();

    let mut entries = Vec::with_capacity(nodes.len() + 2);
    for (idx, (depth, cert)) in nodes.into_iter().enumerate() {
        let is_term = terminal_set.contains(&idx);
        let role = if idx == 0 {
            if cert.is_ca == Some(true) && cert.is_self_issued && !has_mismatched_aki_ski(&cert) {
                CertRole::RootCaInChain
            } else if cert.is_ca == Some(true) {
                CertRole::IntermediateCa
            } else {
                CertRole::Leaf
            }
        } else if is_term && cert.is_self_issued && !has_mismatched_aki_ski(&cert) {
            CertRole::RootCaInChain
        } else {
            CertRole::IntermediateCa
        };
        entries.push(ChainEntry { depth, role, cert });
    }

    // Resolve every terminal node in deterministic order; never let an unrelated RootStore anchor
    // trigger INVALID_CHAIN_SIGNATURE when the terminal cert is already self-signed verified!
    let mut resolved_fps: BTreeSet<String> = entries
        .iter()
        .map(|e| e.cert.sha256_fingerprint.clone())
        .collect();
    let mut appended_roots: Vec<ChainEntry> = Vec::new();
    let mut any_unresolved = false;
    let mut any_self_unverified = false;
    let mut total_root_store_anchors = 0usize;

    for &term_idx in &terminal_indices {
        let top = &entries[term_idx];
        let top_is_rollover = top.cert.is_self_issued && has_mismatched_aki_ski(&top.cert);

        // Case 1: Top cert itself is explicitly pinned in `--root-store` (exact fingerprint match).
        if root_store.contains_exact_anchor(&top.cert) {
            total_root_store_anchors = total_root_store_anchors.saturating_add(1);
            continue;
        }

        // Case 2: Check self-signed cryptographic verification FIRST before consulting RootStore!
        if top.cert.is_self_issued && !top_is_rollover && is_ca_eligible(&top.cert, false) {
            match verify_cert_signature(&top.cert, &top.cert) {
                LinkSignatureCheck::Verified => {
                    continue;
                }
                LinkSignatureCheck::UnverifiedClassical => {
                    // Classical self-issued cert NOT pinned in --root-store: inspect matching
                    // same-DN RootStore anchors (if any) and mark SelfIssuedUnverified (UNKNOWN).
                    let (exact_roots, dn_roots, _) = root_store.find_issuers(&top.cert);
                    let candidate_roots = if exact_roots.is_empty() {
                        dn_roots
                    } else {
                        exact_roots
                    };
                    if !candidate_roots.is_empty() {
                        ambiguous_trust_path = true;
                        for anchor in candidate_roots {
                            if resolved_fps.insert(anchor.sha256_fingerprint.clone()) {
                                appended_roots.push(ChainEntry {
                                    depth: top.depth + 1,
                                    role: CertRole::RootCaResolved,
                                    cert: anchor,
                                });
                            }
                        }
                    }
                    any_self_unverified = true;
                    continue;
                }
                LinkSignatureCheck::Failed => {
                    // Not validly self-signed -> fall through to RootStore lookup below.
                }
            }
        }

        // Case 3: Resolve via `--root-store` issuer anchors (evaluate ALL compatible candidates).
        let (exact_roots, dn_roots, root_sig_failed) = root_store.find_issuers(&top.cert);
        if root_sig_failed {
            invalid_signature_detected = true;
        }
        let candidate_roots = if exact_roots.is_empty() {
            dn_roots
        } else {
            exact_roots
        };

        if candidate_roots.is_empty() {
            // If self-issued verifiable cert failed self-sig and had no valid RootStore anchor:
            if top.cert.is_self_issued
                && !top_is_rollover
                && is_ca_eligible(&top.cert, false)
                && verify_cert_signature(&top.cert, &top.cert) == LinkSignatureCheck::Failed
            {
                invalid_signature_detected = true;
            }
            any_unresolved = true;
            continue;
        }

        if candidate_roots.len() > 1 {
            ambiguous_trust_path = true;
        }
        total_root_store_anchors = total_root_store_anchors.saturating_add(candidate_roots.len());
        for anchor in candidate_roots {
            if resolved_fps.insert(anchor.sha256_fingerprint.clone()) {
                appended_roots.push(ChainEntry {
                    depth: top.depth + 1,
                    role: CertRole::RootCaResolved,
                    cert: anchor,
                });
            }
        }
    }

    entries.extend(appended_roots);

    let root_resolution = if any_unresolved {
        RootResolution::UnresolvedOffWire
    } else if any_self_unverified {
        RootResolution::SelfIssuedUnverified
    } else if total_root_store_anchors > 0 {
        RootResolution::ResolvedInRootStore {
            anchor_count: total_root_store_anchors,
        }
    } else {
        RootResolution::SelfSignedVerified
    };

    ResolvedChain {
        entries,
        root_resolution,
        unlinked_extra_count,
        ambiguous_trust_path,
        invalid_signature_detected,
    }
}

fn has_mismatched_aki_ski(cert: &CertInfo) -> bool {
    match (&cert.aki_key_id_hex, &cert.ski_hex) {
        (Some(aki), Some(ski)) => aki != ski,
        _ => false,
    }
}

/// Checks RFC 5280 CA eligibility: v3 certs MUST have `BasicConstraints CA:TRUE` (v1/v2 trust
/// anchors loaded explicitly in `--root-store` are permitted if `BasicConstraints` is absent),
/// and if `KeyUsage` is present (`Some(flags)`) it MUST include `keyCertSign`.
fn is_ca_eligible(cert: &CertInfo, is_explicit_root_anchor: bool) -> bool {
    let bc_ok = match cert.is_ca {
        Some(true) => true,
        Some(false) => false,
        None => is_explicit_root_anchor && cert.version < 3,
    };
    if !bc_ok {
        return false;
    }
    if let Some(ku) = &cert.key_usage
        && !ku.iter().any(|u| u == "keyCertSign")
    {
        return false;
    }
    true
}

/// Checks whether a certificate's `signatureAlgorithm` OID is algorithmically compatible with
/// a candidate issuer's `SubjectPublicKeyInfo` key family.
pub fn is_sig_compatible_with_key(sig_oid: &str, issuer_pk: &PublicKeyInfo) -> bool {
    match sig_oid {
        // RSA PKCS#1 v1.5 and RSASSA-PSS
        "1.2.840.113549.1.1.4"
        | "1.2.840.113549.1.1.5"
        | "1.2.840.113549.1.1.10"
        | "1.2.840.113549.1.1.11"
        | "1.2.840.113549.1.1.12"
        | "1.2.840.113549.1.1.13" => matches!(issuer_pk, PublicKeyInfo::Rsa { .. }),
        // ECDSA
        "1.2.840.10045.4.1"
        | "1.2.840.10045.4.3.2"
        | "1.2.840.10045.4.3.3"
        | "1.2.840.10045.4.3.4" => matches!(issuer_pk, PublicKeyInfo::Ecdsa { .. }),
        "1.3.101.112" => matches!(issuer_pk, PublicKeyInfo::Ed25519),
        "1.3.101.113" => matches!(issuer_pk, PublicKeyInfo::Ed448),
        "2.16.840.1.101.3.4.3.17" => matches!(
            issuer_pk,
            PublicKeyInfo::MlDsa {
                variant: "ML-DSA-44"
            }
        ),
        "2.16.840.1.101.3.4.3.18" => matches!(
            issuer_pk,
            PublicKeyInfo::MlDsa {
                variant: "ML-DSA-65"
            }
        ),
        "2.16.840.1.101.3.4.3.19" => matches!(
            issuer_pk,
            PublicKeyInfo::MlDsa {
                variant: "ML-DSA-87"
            }
        ),
        "2.16.840.1.101.3.4.3.26" => matches!(
            issuer_pk,
            PublicKeyInfo::SlhDsa {
                variant: "SLH-DSA-SHAKE-128s"
            }
        ),
        "2.16.840.1.101.3.4.3.27" => matches!(
            issuer_pk,
            PublicKeyInfo::SlhDsa {
                variant: "SLH-DSA-SHAKE-128f"
            }
        ),
        "2.16.840.1.101.3.4.3.28" => matches!(
            issuer_pk,
            PublicKeyInfo::SlhDsa {
                variant: "SLH-DSA-SHAKE-192s"
            }
        ),
        "2.16.840.1.101.3.4.3.29" => matches!(
            issuer_pk,
            PublicKeyInfo::SlhDsa {
                variant: "SLH-DSA-SHAKE-192f"
            }
        ),
        "2.16.840.1.101.3.4.3.30" => matches!(
            issuer_pk,
            PublicKeyInfo::SlhDsa {
                variant: "SLH-DSA-SHAKE-256s"
            }
        ),
        "2.16.840.1.101.3.4.3.31" => matches!(
            issuer_pk,
            PublicKeyInfo::SlhDsa {
                variant: "SLH-DSA-SHAKE-256f"
            }
        ),
        "1.3.6.1.5.5.7.6.48" => matches!(issuer_pk, PublicKeyInfo::CompositeMlDsa65Ed25519),
        _ => false,
    }
}

/// Cryptographically verifies `child`'s signature using `issuer`'s SPKI when supported,
/// rejecting algorithm-incompatible pairs immediately as `Failed`.
pub fn verify_cert_signature(child: &CertInfo, issuer: &CertInfo) -> LinkSignatureCheck {
    if !is_sig_compatible_with_key(&child.signature_algorithm.oid, &issuer.public_key) {
        return LinkSignatureCheck::Failed;
    }

    match (child.signature_algorithm.oid.as_str(), &issuer.public_key) {
        ("1.3.101.112", PublicKeyInfo::Ed25519) => {
            let Ok(pk_bytes): std::result::Result<[u8; 32], _> =
                issuer.spki_key_bytes.as_slice().try_into()
            else {
                return LinkSignatureCheck::Failed;
            };
            let Ok(sig_bytes): std::result::Result<[u8; 64], _> =
                child.signature_raw.as_slice().try_into()
            else {
                return LinkSignatureCheck::Failed;
            };
            let Ok(vk) = Ed25519Vk::from_bytes(&pk_bytes) else {
                return LinkSignatureCheck::Failed;
            };
            let sig = Ed25519Sig::from_bytes(&sig_bytes);
            if vk.verify(&child.tbs_raw, &sig).is_ok() {
                LinkSignatureCheck::Verified
            } else {
                LinkSignatureCheck::Failed
            }
        }
        (oid, pk) => {
            let alg = match (oid, pk) {
                (
                    "2.16.840.1.101.3.4.3.17",
                    PublicKeyInfo::MlDsa {
                        variant: "ML-DSA-44",
                    },
                ) => Some(SignatureAlgorithm::MlDsa44),
                (
                    "2.16.840.1.101.3.4.3.18",
                    PublicKeyInfo::MlDsa {
                        variant: "ML-DSA-65",
                    },
                ) => Some(SignatureAlgorithm::MlDsa65),
                (
                    "2.16.840.1.101.3.4.3.19",
                    PublicKeyInfo::MlDsa {
                        variant: "ML-DSA-87",
                    },
                ) => Some(SignatureAlgorithm::MlDsa87),
                (
                    "2.16.840.1.101.3.4.3.26",
                    PublicKeyInfo::SlhDsa {
                        variant: "SLH-DSA-SHAKE-128s",
                    },
                ) => Some(SignatureAlgorithm::SlhDsaShake128s),
                (
                    "2.16.840.1.101.3.4.3.27",
                    PublicKeyInfo::SlhDsa {
                        variant: "SLH-DSA-SHAKE-128f",
                    },
                ) => Some(SignatureAlgorithm::SlhDsaShake128f),
                (
                    "2.16.840.1.101.3.4.3.28",
                    PublicKeyInfo::SlhDsa {
                        variant: "SLH-DSA-SHAKE-192s",
                    },
                ) => Some(SignatureAlgorithm::SlhDsaShake192s),
                (
                    "2.16.840.1.101.3.4.3.29",
                    PublicKeyInfo::SlhDsa {
                        variant: "SLH-DSA-SHAKE-192f",
                    },
                ) => Some(SignatureAlgorithm::SlhDsaShake192f),
                (
                    "2.16.840.1.101.3.4.3.30",
                    PublicKeyInfo::SlhDsa {
                        variant: "SLH-DSA-SHAKE-256s",
                    },
                ) => Some(SignatureAlgorithm::SlhDsaShake256s),
                (
                    "2.16.840.1.101.3.4.3.31",
                    PublicKeyInfo::SlhDsa {
                        variant: "SLH-DSA-SHAKE-256f",
                    },
                ) => Some(SignatureAlgorithm::SlhDsaShake256f),
                ("1.3.6.1.5.5.7.6.48", PublicKeyInfo::CompositeMlDsa65Ed25519) => {
                    Some(SignatureAlgorithm::MlDsa65Ed25519)
                }
                _ => None,
            };
            if let Some(sig_alg) = alg {
                let perm = SecurityPolicy::Permissive;
                let Ok(vk) = AgileVerifyingKey::from_raw(perm, sig_alg, &issuer.spki_key_bytes)
                else {
                    return LinkSignatureCheck::Failed;
                };
                let Ok(sig) = AgileSignature::from_raw(sig_alg, &child.signature_raw) else {
                    return LinkSignatureCheck::Failed;
                };
                if vk.verify(perm, &child.tbs_raw, b"", &sig).is_ok() {
                    LinkSignatureCheck::Verified
                } else {
                    LinkSignatureCheck::Failed
                }
            } else {
                LinkSignatureCheck::UnverifiedClassical
            }
        }
    }
}
