//! Deterministic `CycloneDX` 1.7 CBOM exporter for X.509 certificates, TLS endpoints, and static scans.
//!
//! Aligns with `tools/cbom/` and pinned `CycloneDX` 1.7.2 schemas: deterministic ordering,
//! non-deprecated 1.7 fields (`ellipticCurve`, `certificateFileExtension`), multi-target
//! provenance preservation on shared certificates, and distinct `certificate` / `protocol` /
//! `algorithm` asset types.

use crate::cert::x509::{CertInfo, EcCurve, PublicKeyInfo};
use crate::json::JsonValue;
use crate::policy::AuditPolicy;
use crate::probe::TargetAuditReport;
use crate::scan::ScanReport;
use std::collections::{BTreeMap, BTreeSet};

/// Exports `cert-check` / `tls-probe` results as a deterministic `CycloneDX` 1.7 CBOM JSON document.
pub fn export_audit_cbom(reports: &[TargetAuditReport], policy: AuditPolicy) -> JsonValue {
    let mut alg_components: BTreeMap<String, JsonValue> = BTreeMap::new();
    let mut cert_records: BTreeMap<String, (CertInfo, BTreeSet<String>, BTreeSet<String>)> =
        BTreeMap::new();
    let mut proto_components: BTreeMap<String, JsonValue> = BTreeMap::new();

    for r in reports {
        if let Some(chain) = &r.chain {
            for entry in &chain.entries {
                let cert = &entry.cert;
                let alg_ref = format!("alg:{}", canonical_alg_slug(&cert.public_key));
                alg_components
                    .entry(alg_ref.clone())
                    .or_insert_with(|| algorithm_component_from_pk(&alg_ref, &cert.public_key));

                let cert_entry = cert_records
                    .entry(cert.sha256_fingerprint.clone())
                    .or_insert_with(|| (cert.clone(), BTreeSet::new(), BTreeSet::new()));
                cert_entry.1.insert(entry.role.as_str().to_owned());
                cert_entry.2.insert(r.target.clone());
            }
        }

        if let Some(tls) = &r.tls {
            if let Some(ver) = &tls.negotiated_tls_version {
                let ver_num = ver.strip_prefix("TLS ").unwrap_or(ver);
                let proto_ref = format!("protocol:tls:{ver_num}:{}", r.target);
                let mut props = vec![
                    prop("quantaegis:tls:target", &r.target),
                    prop(
                        "quantaegis:tls:pqcKexNegotiated",
                        if tls.pqc_kex_negotiated {
                            "true"
                        } else {
                            "false"
                        },
                    ),
                    prop(
                        "quantaegis:tls:pqcKexSupported",
                        if tls.pqc_kex_supported {
                            "true"
                        } else {
                            "false"
                        },
                    ),
                ];
                if let Some(kex) = &tls.negotiated_key_exchange {
                    props.push(prop("quantaegis:tls:negotiatedKeyExchange", kex));
                }
                if let Some(cs) = &tls.negotiated_cipher_suite {
                    props.push(prop("quantaegis:tls:cipherSuite", cs));
                }
                proto_components
                    .entry(proto_ref.clone())
                    .or_insert_with(|| {
                        JsonValue::object([
                            ("type", JsonValue::from("cryptographic-asset")),
                            ("bom-ref", JsonValue::from(proto_ref)),
                            (
                                "name",
                                JsonValue::from(format!("TLS {ver_num} ({})", r.target)),
                            ),
                            (
                                "cryptoProperties",
                                JsonValue::object([
                                    ("assetType", JsonValue::from("protocol")),
                                    (
                                        "protocolProperties",
                                        JsonValue::object([
                                            ("type", JsonValue::from("tls")),
                                            ("version", JsonValue::from(ver_num)),
                                        ]),
                                    ),
                                ]),
                            ),
                            ("properties", JsonValue::Array(props)),
                        ])
                    });
            }
            for grp in &tls.pqc_groups {
                if grp.supported {
                    let kex_ref = format!("alg:tls-kex:{}", grp.group_name);
                    alg_components.entry(kex_ref.clone()).or_insert_with(|| {
                        JsonValue::object([
                            ("type", JsonValue::from("cryptographic-asset")),
                            ("bom-ref", JsonValue::from(kex_ref)),
                            ("name", JsonValue::from(grp.group_name.clone())),
                            (
                                "cryptoProperties",
                                JsonValue::object([
                                    ("assetType", JsonValue::from("algorithm")),
                                    (
                                        "algorithmProperties",
                                        JsonValue::object([("primitive", JsonValue::from("kem"))]),
                                    ),
                                ]),
                            ),
                            (
                                "properties",
                                JsonValue::Array(vec![
                                    prop("quantaegis:tls:evidence", grp.evidence),
                                    prop(
                                        "quantaegis:tls:namedGroup",
                                        &format!("0x{:04x}", grp.group_id),
                                    ),
                                ]),
                            ),
                        ])
                    });
                }
            }
        }
    }

    let mut output_components: Vec<JsonValue> = alg_components.into_values().collect();
    for (fp, (cert, roles, targets)) in cert_records {
        let cert_ref = format!("cert:sha256:{fp}");
        let mut props = vec![
            prop("quantaegis:cert:publicKey", &cert.public_key.display_name()),
            prop(
                "quantaegis:cert:signatureAlgorithm",
                &cert.signature_algorithm.name,
            ),
            prop("quantaegis:cert:sha256", &fp),
        ];
        for role in roles {
            props.push(prop("quantaegis:cert:role", &role));
        }
        for target in targets {
            props.push(prop("quantaegis:cert:target", &target));
        }
        output_components.push(cert_component(&cert_ref, &cert, props));
    }
    output_components.extend(proto_components.into_values());

    JsonValue::object([
        ("bomFormat", JsonValue::from("CycloneDX")),
        ("specVersion", JsonValue::from("1.7")),
        ("version", JsonValue::Uint(1)),
        (
            "metadata",
            JsonValue::object([(
                "properties",
                JsonValue::Array(vec![
                    prop("quantaegis:tool", "quantaegis-migrate"),
                    prop("quantaegis:audit:policy", policy.as_str()),
                ]),
            )]),
        ),
        ("components", JsonValue::Array(output_components)),
    ])
}

/// Exports `scan` repository findings as a deterministic `CycloneDX` 1.7 CBOM JSON document,
/// preserving `certificate`, `protocol`, and `algorithm` asset types with occurrence locations.
pub fn export_scan_cbom(report: &ScanReport) -> JsonValue {
    let mut components: Vec<JsonValue> = Vec::new();

    // 1. Preserve discovered X.509 certificates as `assetType: "certificate"`
    let mut certs_by_fp: BTreeMap<String, (CertInfo, BTreeSet<String>)> = BTreeMap::new();
    for (path, cert) in &report.discovered_certs {
        let entry = certs_by_fp
            .entry(cert.sha256_fingerprint.clone())
            .or_insert_with(|| (cert.clone(), BTreeSet::new()));
        entry.1.insert(path.clone());
    }
    for (fp, (cert, paths)) in certs_by_fp {
        let cert_ref = format!("scan:cert:sha256:{fp}");
        let mut props = vec![
            prop("quantaegis:cert:publicKey", &cert.public_key.display_name()),
            prop(
                "quantaegis:cert:signatureAlgorithm",
                &cert.signature_algorithm.name,
            ),
            prop("quantaegis:cert:sha256", &fp),
        ];
        for p in paths {
            props.push(prop("quantaegis:scan:location", &p));
        }
        components.push(cert_component(&cert_ref, &cert, props));
    }

    // 2. Preserve protocol findings (e.g. legacy TLS directives) as `assetType: "protocol"`
    let mut proto_locs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut alg_locs: BTreeMap<(String, &'static str, &'static str), BTreeSet<String>> =
        BTreeMap::new();
    for asset in &report.assets {
        if asset.category == "tls-protocol" {
            proto_locs
                .entry(asset.algorithm.clone())
                .or_default()
                .insert(asset.location.clone());
        } else {
            alg_locs
                .entry((asset.algorithm.clone(), asset.primitive, asset.category))
                .or_default()
                .insert(asset.location.clone());
        }
    }

    for (proto_name, locs) in proto_locs {
        let bom_ref = format!("scan:protocol:{proto_name}");
        let mut props = vec![prop("quantaegis:scan:occurrences", &locs.len().to_string())];
        for l in locs.iter().take(16) {
            props.push(prop("quantaegis:scan:location", l));
        }
        components.push(JsonValue::object([
            ("type", JsonValue::from("cryptographic-asset")),
            ("bom-ref", JsonValue::from(bom_ref)),
            ("name", JsonValue::from(proto_name)),
            (
                "cryptoProperties",
                JsonValue::object([
                    ("assetType", JsonValue::from("protocol")),
                    (
                        "protocolProperties",
                        JsonValue::object([("type", JsonValue::from("tls"))]),
                    ),
                ]),
            ),
            ("properties", JsonValue::Array(props)),
        ]));
    }

    // 3. Algorithm components with preserved occurrence locations
    for ((alg, primitive, category), locs) in alg_locs {
        let bom_ref = format!("scan:{category}:{alg}");
        let mut alg_props = vec![("primitive", JsonValue::from(primitive))];
        if let Some(bits) = extract_param_set(&alg) {
            alg_props.push(("parameterSetIdentifier", JsonValue::from(bits)));
        }
        let mut props = vec![
            prop("quantaegis:scan:category", category),
            prop("quantaegis:scan:occurrences", &locs.len().to_string()),
        ];
        for l in locs.iter().take(16) {
            props.push(prop("quantaegis:scan:location", l));
        }
        components.push(JsonValue::object([
            ("type", JsonValue::from("cryptographic-asset")),
            ("bom-ref", JsonValue::from(bom_ref)),
            ("name", JsonValue::from(alg)),
            (
                "cryptoProperties",
                JsonValue::object([
                    ("assetType", JsonValue::from("algorithm")),
                    ("algorithmProperties", JsonValue::object(alg_props)),
                ]),
            ),
            ("properties", JsonValue::Array(props)),
        ]));
    }

    JsonValue::object([
        ("bomFormat", JsonValue::from("CycloneDX")),
        ("specVersion", JsonValue::from("1.7")),
        ("version", JsonValue::Uint(1)),
        (
            "metadata",
            JsonValue::object([(
                "properties",
                JsonValue::Array(vec![
                    prop("quantaegis:tool", "quantaegis-migrate"),
                    prop("quantaegis:scan:policy", report.policy.as_str()),
                    prop(
                        "quantaegis:scan:filesScanned",
                        &report.files_scanned.to_string(),
                    ),
                ]),
            )]),
        ),
        ("components", JsonValue::Array(components)),
    ])
}

fn cert_component(bom_ref: &str, cert: &CertInfo, props: Vec<JsonValue>) -> JsonValue {
    JsonValue::object([
        ("type", JsonValue::from("cryptographic-asset")),
        ("bom-ref", JsonValue::from(bom_ref)),
        ("name", JsonValue::from(cert.subject.display.clone())),
        (
            "cryptoProperties",
            JsonValue::object([
                ("assetType", JsonValue::from("certificate")),
                (
                    "certificateProperties",
                    JsonValue::object([
                        ("subjectName", JsonValue::from(cert.subject.display.clone())),
                        ("issuerName", JsonValue::from(cert.issuer.display.clone())),
                        ("notValidBefore", JsonValue::from(cert.not_before.clone())),
                        ("notValidAfter", JsonValue::from(cert.not_after.clone())),
                        ("certificateFormat", JsonValue::from("X.509")),
                        ("certificateFileExtension", JsonValue::from("der")),
                    ]),
                ),
            ]),
        ),
        ("properties", JsonValue::Array(props)),
    ])
}

fn algorithm_component_from_pk(bom_ref: &str, pk: &PublicKeyInfo) -> JsonValue {
    let (primitive, param_set, curve) = match pk {
        PublicKeyInfo::Rsa { bits, .. } => ("pke", Some(bits.to_string()), None),
        PublicKeyInfo::Ecdsa { curve } => {
            let c = match curve {
                EcCurve::P256 => Some("nist/P-256"),
                EcCurve::P384 => Some("nist/P-384"),
                EcCurve::P521 => Some("nist/P-521"),
                EcCurve::P224 => Some("nist/P-224"),
                EcCurve::Secp256k1 => Some("secg/secp256k1"),
                EcCurve::OtherNamed(_) | EcCurve::ExplicitParameters => None,
            };
            ("signature", None, c)
        }
        PublicKeyInfo::Ed25519 => ("signature", None, Some("other/Ed25519")),
        PublicKeyInfo::Ed448 => ("signature", None, Some("other/Ed448")),
        PublicKeyInfo::Dsa { bits } => ("signature", bits.map(|b| b.to_string()), None),
        PublicKeyInfo::MlDsa { variant } => (
            "signature",
            variant.strip_prefix("ML-DSA-").map(str::to_owned),
            None,
        ),
        PublicKeyInfo::SlhDsa { variant } => (
            "signature",
            variant.strip_prefix("SLH-DSA-").map(str::to_owned),
            None,
        ),
        PublicKeyInfo::MlKem { variant } => (
            "kem",
            variant.strip_prefix("ML-KEM-").map(str::to_owned),
            None,
        ),
        PublicKeyInfo::CompositeMlDsa65Ed25519 => ("signature", None, None),
        PublicKeyInfo::Unknown { .. } => ("other", None, None),
    };

    let mut alg_props = vec![("primitive", JsonValue::from(primitive))];
    if let Some(p) = param_set {
        alg_props.push(("parameterSetIdentifier", JsonValue::from(p)));
    }
    if let Some(c) = curve {
        alg_props.push(("ellipticCurve", JsonValue::from(c)));
    }

    JsonValue::object([
        ("type", JsonValue::from("cryptographic-asset")),
        ("bom-ref", JsonValue::from(bom_ref)),
        ("name", JsonValue::from(pk.display_name())),
        (
            "cryptoProperties",
            JsonValue::object([
                ("assetType", JsonValue::from("algorithm")),
                ("algorithmProperties", JsonValue::object(alg_props)),
            ]),
        ),
        (
            "properties",
            JsonValue::Array(vec![prop(
                "quantaegis:quantumSafe",
                if pk.is_pqc_or_hybrid() {
                    "true"
                } else {
                    "false"
                },
            )]),
        ),
    ])
}

fn canonical_alg_slug(pk: &PublicKeyInfo) -> String {
    pk.display_name().replace(' ', "-")
}

fn extract_param_set(alg: &str) -> Option<String> {
    for prefix in ["RSA-", "ML-KEM-", "ML-DSA-", "AES-"] {
        if let Some(rest) = alg.strip_prefix(prefix) {
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            if !digits.is_empty() {
                return Some(digits);
            }
        }
    }
    None
}

fn prop(name: &str, value: &str) -> JsonValue {
    JsonValue::object([
        ("name", JsonValue::from(name)),
        ("value", JsonValue::from(value)),
    ])
}
