//! Static scanner for TLS and cryptographic directives in infrastructure & server configurations
//! (Nginx, Apache, Envoy, `HAProxy`, OpenSSL `.cnf`, Kubernetes/YAML).

use crate::policy::{AuditPolicy, AuditStatus, Finding, FindingLocation};
use crate::scan::ScannedAsset;

/// Scans configuration text line-by-line for legacy TLS protocols, P-256-only curves, or weak key sizes.
pub fn scan_config_text(
    rel_path: &str,
    text: &str,
    policy: AuditPolicy,
    assets: &mut Vec<ScannedAsset>,
    findings: &mut Vec<Finding>,
) {
    let mut in_private_key_yaml_block = false;
    for (idx, raw_line) in text.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let line_no = (idx + 1) as u64;
        let loc = FindingLocation::File {
            path: rel_path.to_owned(),
            line: Some(line_no),
        };
        let loc_str = loc.display_string();

        // Track cert-manager YAML `privateKey:` block so `size:` matches only crypto key sizes
        if lower == "privatekey:" || lower.starts_with("privatekey:") {
            in_private_key_yaml_block = true;
        } else if !raw_line.starts_with([' ', '\t']) && trimmed.ends_with(':') {
            in_private_key_yaml_block = false;
        }

        // 1. Deprecated TLS 1.0 (including Nginx `TLSv1`), TLS 1.1, SSLv2, SSLv3
        let tokens: Vec<&str> = lower
            .split(|c: char| c.is_whitespace() || matches!(c, ';' | ',' | '"' | '\'' | '[' | ']'))
            .filter(|t| !t.is_empty())
            .collect();
        let has_legacy_tls = tokens.iter().any(|&tok| {
            matches!(
                tok,
                "tlsv1"
                    | "tlsv1.0"
                    | "tlsv1.1"
                    | "sslv2"
                    | "sslv3"
                    | "tls_1_0"
                    | "tls_1_1"
                    | "+tlsv1"
                    | "+tlsv1.0"
                    | "+tlsv1.1"
                    | "+sslv3"
            )
        });
        if has_legacy_tls {
            assets.push(ScannedAsset {
                category: "tls-protocol",
                algorithm: "TLS-Legacy".to_owned(),
                primitive: "other",
                location: loc_str.clone(),
                quantum_safe: false,
            });
            findings.push(Finding {
                rule_id: "SCAN_LEGACY_TLS_PROTOCOL".to_owned(),
                status: AuditStatus::Fail,
                cert_depth: None,
                location: loc.clone(),
                message: "Configuration enables deprecated TLS/SSL protocol (< TLS 1.2)."
                    .to_owned(),
                remediation:
                    "Restrict server protocols to TLSv1.3 (and TLSv1.2 only if strictly required)."
                        .to_owned(),
            });
        }

        // 2. Hardcoded ECDSA P-256 / prime256v1 curve in OpenSSL/Nginx/Envoy/cert-manager configs
        if (lower.contains("ssl_ecdh_curve")
            || lower.contains("ecdh_curve")
            || lower.contains("ec_paramgen_curve")
            || lower.contains("named_curve")
            || lower.contains("algorithm:")
            || lower.contains("curves"))
            && (lower.contains("prime256v1")
                || lower.contains("secp256r1")
                || lower.contains("p-256"))
            && !lower.contains("mlkem")
            && !lower.contains("x25519mlkem768")
        {
            assets.push(ScannedAsset {
                category: "tls-config",
                algorithm: "ECDSA-P256".to_owned(),
                primitive: "key-agree",
                location: loc_str.clone(),
                quantum_safe: false,
            });
            let status = match policy {
                AuditPolicy::Chrome20270315 => AuditStatus::Warn,
                _ => AuditStatus::Fail,
            };
            findings.push(Finding {
                rule_id: "SCAN_CONFIG_P256_HARDCODED".to_owned(),
                status,
                cert_depth: None,
                location: loc.clone(),
                message: "Configuration hardcodes P-256 / prime256v1 without hybrid PQC group."
                    .to_owned(),
                remediation: "Upgrade curves/groups to X25519MLKEM768:X25519:secp384r1 (or P-384+ for CA/cert templates)."
                    .to_owned(),
            });
        }

        // 3. Explicit RSA 1024/2048 key generation sizes (directive-aware; avoids `buffer_size: 1024`)
        let key_size_directive = lower.starts_with("default_bits")
            || lower.starts_with("rsa_keygen_bits")
            || lower.starts_with("key_size")
            || lower.starts_with("keysize")
            || lower.starts_with("bit_size")
            || (in_private_key_yaml_block && lower.starts_with("size:"));
        if key_size_directive {
            let val_tok = tokens.last().copied().unwrap_or("");
            if matches!(val_tok, "1024" | "2048") {
                let is_1024 = val_tok == "1024";
                let alg = if is_1024 { "RSA-1024" } else { "RSA-2048" };
                assets.push(ScannedAsset {
                    category: "tls-config",
                    algorithm: alg.to_owned(),
                    primitive: "pke",
                    location: loc_str.clone(),
                    quantum_safe: false,
                });
                let status = if is_1024 || policy != AuditPolicy::Chrome20270315 {
                    AuditStatus::Fail
                } else {
                    AuditStatus::Warn
                };
                findings.push(Finding {
                    rule_id: if is_1024 {
                        "SCAN_CONFIG_WEAK_RSA_1024"
                    } else {
                        "SCAN_CONFIG_RSA_2048"
                    }
                    .to_owned(),
                    status,
                    cert_depth: None,
                    location: loc.clone(),
                    message: format!("Configuration specifies {alg} key generation size."),
                    remediation:
                        "Raise RSA key size to >= 3072 (CNSA 1.0) or migrate to P-384 / ML-DSA."
                            .to_owned(),
                });
            }
        }

        // 4. Positive detection of PQC hybrid TLS config
        if lower.contains("x25519mlkem768") {
            assets.push(ScannedAsset {
                category: "tls-config",
                algorithm: "X25519MLKEM768".to_owned(),
                primitive: "kem",
                location: loc_str,
                quantum_safe: true,
            });
        }
    }
}
