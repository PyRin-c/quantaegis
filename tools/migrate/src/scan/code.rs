//! Static scanner for classical/quantum-vulnerable cryptographic primitives in source code
//! (Python, Rust, Go, JS/TS) and dependency manifests (`Cargo.toml`, `pyproject.toml`, `package.json`, `go.mod`).

use crate::policy::{AuditPolicy, AuditStatus, Finding, FindingLocation};
use crate::scan::ScannedAsset;

struct PatternRule {
    rule_id: &'static str,
    algorithm: &'static str,
    primitive: &'static str,
    quantum_safe: bool,
    broken_classical: bool,
    needles: &'static [&'static str],
    remediation: &'static str,
}

const CODE_RULES: &[PatternRule] = &[
    PatternRule {
        rule_id: "SCAN_CODE_BROKEN_HASH_MD5_SHA1",
        algorithm: "SHA-1/MD5",
        primitive: "hash",
        quantum_safe: false,
        broken_classical: true,
        needles: &[
            "hashlib.md5(",
            "hashlib.sha1(",
            "crypto/md5",
            "crypto/sha1",
            "createHash('md5')",
            "createHash(\"md5\")",
            "createHash('sha1')",
            "createHash(\"sha1\")",
            "hashes.SHA1(",
            "hashes.MD5(",
        ],
        remediation: "Replace MD5/SHA-1 with SHA-256, SHA-384, or SHA3-256 (FIPS 202).",
    },
    PatternRule {
        rule_id: "SCAN_CODE_RSA_USAGE",
        algorithm: "RSA",
        primitive: "pke",
        quantum_safe: false,
        broken_classical: false,
        needles: &[
            "rsa.generate_private_key(",
            "RSA.generate(",
            "rsa.GenerateKey(",
            "RsaPrivateKey::new(",
            "generateKeyPairSync('rsa'",
            "generateKeyPairSync(\"rsa\"",
            "padding.OAEP(",
        ],
        remediation: "Plan migration of RSA key transport/signing to QuantAegis X-Wing (KEM) or ML-DSA-65 / MLDSA65-Ed25519-SHA512.",
    },
    PatternRule {
        rule_id: "SCAN_CODE_ECDSA_P256_USAGE",
        algorithm: "ECDSA-P256",
        primitive: "signature",
        quantum_safe: false,
        broken_classical: false,
        needles: &[
            "ec.SECP256R1(",
            "elliptic.P256(",
            "namedCurve: 'P-256'",
            "namedCurve: \"P-256\"",
            "p256::ecdsa",
            "prime256v1",
        ],
        remediation: "Migrate P-256 signing/key-agreement to P-384+ (short-term) or ML-DSA-65 / X-Wing (PQC).",
    },
    PatternRule {
        rule_id: "SCAN_CODE_QUANTAEGIS_PQC",
        algorithm: "X-Wing",
        primitive: "kem",
        quantum_safe: true,
        broken_classical: false,
        needles: &[
            "KemAlgorithm::XWing",
            "XWing.keygen",
            "XWing.encaps",
            "\"x-wing\"",
        ],
        remediation: "Already using quantum-resistant X-Wing hybrid KEM.",
    },
    PatternRule {
        rule_id: "SCAN_CODE_QUANTAEGIS_MLDSA",
        algorithm: "ML-DSA-65",
        primitive: "signature",
        quantum_safe: true,
        broken_classical: false,
        needles: &[
            "SignatureAlgorithm::MlDsa65",
            "MlDsa65.keygen",
            "MlDsa65Ed25519",
        ],
        remediation: "Already using FIPS 204 ML-DSA / composite signatures.",
    },
];

/// Scans source code text for classical and post-quantum cryptographic usage patterns.
pub fn scan_source_code(
    rel_path: &str,
    text: &str,
    policy: AuditPolicy,
    assets: &mut Vec<ScannedAsset>,
    findings: &mut Vec<Finding>,
) {
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with('*')
        {
            continue;
        }
        let loc = FindingLocation::File {
            path: rel_path.to_owned(),
            line: Some((idx + 1) as u64),
        };
        let loc_str = loc.display_string();
        for rule in CODE_RULES {
            if rule.needles.iter().any(|n| trimmed.contains(n)) {
                assets.push(ScannedAsset {
                    category: "source-code",
                    algorithm: rule.algorithm.to_owned(),
                    primitive: rule.primitive,
                    location: loc_str.clone(),
                    quantum_safe: rule.quantum_safe,
                });
                if !rule.quantum_safe {
                    let status = if rule.broken_classical {
                        AuditStatus::Fail
                    } else {
                        match policy {
                            AuditPolicy::Cnsa2
                            | AuditPolicy::NistIr8547
                            | AuditPolicy::Cryptrec => AuditStatus::Fail,
                            AuditPolicy::Chrome20270315 | AuditPolicy::Cnsa1 => AuditStatus::Warn,
                        }
                    };
                    findings.push(Finding {
                        rule_id: rule.rule_id.to_owned(),
                        status,
                        cert_depth: None,
                        location: loc.clone(),
                        message: format!(
                            "Detected '{}' cryptographic API usage in source code.",
                            rule.algorithm
                        ),
                        remediation: rule.remediation.to_owned(),
                    });
                }
            }
        }
    }
}

/// Scans dependency manifests using exact package token matching (avoids flagging `pycryptodome` as `pycrypto`).
pub fn scan_dependency_manifest(
    rel_path: &str,
    text: &str,
    assets: &mut Vec<ScannedAsset>,
    findings: &mut Vec<Finding>,
) {
    let tokens: Vec<String> = text
        .to_ascii_lowercase()
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect();

    let legacy_deps: &[(&str, &str)] = &[
        (
            "pycrypto",
            "Legacy unmaintained pycrypto detected; migrate to modern cryptography + quantaegis.",
        ),
        (
            "m2crypto",
            "OpenSSL wrapper M2Crypto detected; verify PQC/TLS 1.3 support.",
        ),
        (
            "openssl-sys",
            "Native OpenSSL C binding detected; verify PQC provider / pure-Rust PQC migration path.",
        ),
    ];
    let loc = FindingLocation::File {
        path: rel_path.to_owned(),
        line: None,
    };
    for &(dep, msg) in legacy_deps {
        if tokens.iter().any(|t| t == dep) {
            assets.push(ScannedAsset {
                category: "dependency",
                algorithm: dep.to_owned(),
                primitive: "other",
                location: rel_path.to_owned(),
                quantum_safe: false,
            });
            findings.push(Finding {
                rule_id: "SCAN_LEGACY_CRYPTO_DEPENDENCY".to_owned(),
                status: AuditStatus::Warn,
                cert_depth: None,
                location: loc.clone(),
                message: msg.to_owned(),
                remediation: "Evaluate replacing legacy crypto dependencies with QuantAegis or audited PQC-capable stacks."
                    .to_owned(),
            });
        }
    }
    if tokens
        .iter()
        .any(|t| t == "quantaegis" || t == "quantaegis-sdk")
    {
        assets.push(ScannedAsset {
            category: "dependency",
            algorithm: "QuantAegis-PQC".to_owned(),
            primitive: "kem",
            location: rel_path.to_owned(),
            quantum_safe: true,
        });
    }
}
