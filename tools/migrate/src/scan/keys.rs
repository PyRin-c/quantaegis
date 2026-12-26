//! Static scanner module for X.509 certificates, SPKI public keys, OpenSSH public keys,
//! and private-key boundary exposure detection (never echoes labels or bodies).

use crate::cert::chain::{MAX_CHAIN_LENGTH, RootStore, resolve_chain};
use crate::cert::pem::{decode_base64, find_private_key_header_lines, parse_pem_blocks};
use crate::cert::x509::{
    CertInfo, EcCurve, PublicKeyInfo, is_cnsa1_rsa_exponent, parse_certificate_der, parse_spki_der,
};
use crate::policy::{
    AuditPolicy, AuditStatus, Finding, FindingLocation, evaluate_chain,
    evaluate_standalone_public_key,
};
use crate::scan::ScannedAsset;

/// Scans PEM / DER certificate / public-key / SSH key content without leaking private keys.
pub fn scan_pem_or_key_file(
    rel_path: &str,
    bytes: &[u8],
    policy: AuditPolicy,
    root_store: &RootStore,
    assets: &mut Vec<ScannedAsset>,
    discovered_certs: &mut Vec<(String, CertInfo)>,
    findings: &mut Vec<Finding>,
) {
    let file_loc = FindingLocation::File {
        path: rel_path.to_owned(),
        line: None,
    };

    let Ok(text) = std::str::from_utf8(bytes) else {
        // Binary DER file: attempt X.509 certificate, then standalone SPKI; otherwise report UNKNOWN.
        if let Ok(cert) = parse_certificate_der(bytes) {
            record_cert_chain(
                rel_path,
                &[cert],
                policy,
                root_store,
                assets,
                discovered_certs,
                findings,
            );
        } else if let Ok(pk) = parse_spki_der(bytes) {
            record_public_key(&file_loc, "spki-key", &pk, policy, assets, findings);
        } else {
            findings.push(Finding {
                rule_id: "SCAN_UNPARSEABLE_ASSET".to_owned(),
                status: AuditStatus::Unknown,
                cert_depth: None,
                location: file_loc,
                message: "Binary certificate/key file could not be parsed as DER X.509 or SPKI."
                    .to_owned(),
                remediation: "Inspect the file format; unparseable key/cert files cannot be marked compliant."
                    .to_owned(),
            });
        }
        return;
    };

    // 1. PEM files: detect private-key headers safely (constant message, never echo body/label),
    //    AND still parse any public CERTIFICATE / PUBLIC KEY blocks in the same file!
    if text.contains("-----BEGIN ") || text.contains("-----END ") {
        let priv_lines = find_private_key_header_lines(text);
        for ln in &priv_lines {
            findings.push(Finding {
                rule_id: "SCAN_PRIVATE_KEY_IN_REPO".to_owned(),
                status: AuditStatus::Warn,
                cert_depth: None,
                location: FindingLocation::File {
                    path: rel_path.to_owned(),
                    line: Some(*ln as u64),
                },
                message: "Private key PEM boundary detected (contents not parsed or logged)."
                    .to_owned(),
                remediation: "Keep private keys out of source repositories and migrate key material to hardware/KMS or PQC-ready keyrings."
                    .to_owned(),
            });
        }

        match parse_pem_blocks(bytes, false) {
            Ok(blocks) => {
                let mut certs = Vec::new();
                let mut parsed_any = !priv_lines.is_empty();
                for block in blocks {
                    match block.label.as_str() {
                        "CERTIFICATE" | "X509 CERTIFICATE" | "TRUSTED CERTIFICATE" => {
                            if certs.len() >= MAX_CHAIN_LENGTH {
                                findings.push(Finding {
                                    rule_id: "SCAN_CHAIN_LIMIT_EXCEEDED".to_owned(),
                                    status: AuditStatus::Unknown,
                                    cert_depth: None,
                                    location: file_loc.clone(),
                                    message: format!(
                                        "PEM bundle contains more than {MAX_CHAIN_LENGTH} certificates; remaining certificates were not evaluated."
                                    ),
                                    remediation: "Split large bundles into individual chains (<= 16 certificates) or audit with cert-check."
                                        .to_owned(),
                                });
                                break;
                            }
                            match parse_certificate_der(&block.der) {
                                Ok(cert) => {
                                    parsed_any = true;
                                    certs.push(cert);
                                }
                                Err(_) => {
                                    findings.push(Finding {
                                        rule_id: "SCAN_UNPARSEABLE_ASSET".to_owned(),
                                        status: AuditStatus::Unknown,
                                        cert_depth: None,
                                        location: file_loc.clone(),
                                        message: "Malformed X.509 CERTIFICATE PEM block could not be parsed."
                                            .to_owned(),
                                        remediation: "Inspect the corrupted certificate block.".to_owned(),
                                    });
                                }
                            }
                        }
                        "PUBLIC KEY" => match parse_spki_der(&block.der) {
                            Ok(pk) => {
                                parsed_any = true;
                                record_public_key(
                                    &file_loc, "spki-key", &pk, policy, assets, findings,
                                );
                            }
                            Err(_) => {
                                findings.push(Finding {
                                    rule_id: "SCAN_UNPARSEABLE_ASSET".to_owned(),
                                    status: AuditStatus::Unknown,
                                    cert_depth: None,
                                    location: file_loc.clone(),
                                    message:
                                        "Malformed PUBLIC KEY (SPKI) PEM block could not be parsed."
                                            .to_owned(),
                                    remediation: "Inspect the corrupted SPKI block.".to_owned(),
                                });
                            }
                        },
                        _ => {}
                    }
                }
                if !certs.is_empty() {
                    record_cert_chain(
                        rel_path,
                        &certs,
                        policy,
                        root_store,
                        assets,
                        discovered_certs,
                        findings,
                    );
                } else if !parsed_any {
                    findings.push(Finding {
                        rule_id: "SCAN_UNPARSEABLE_ASSET".to_owned(),
                        status: AuditStatus::Unknown,
                        cert_depth: None,
                        location: file_loc,
                        message: "PEM file contained no recognized public CERTIFICATE or PUBLIC KEY blocks."
                            .to_owned(),
                        remediation: "Verify the file contents manually.".to_owned(),
                    });
                }
            }
            Err(_) => {
                // Report malformed PEM strictly as UNKNOWN (never silently PASS).
                findings.push(Finding {
                    rule_id: "SCAN_UNPARSEABLE_ASSET".to_owned(),
                    status: AuditStatus::Unknown,
                    cert_depth: None,
                    location: file_loc,
                    message:
                        "Malformed PEM framing or Base64 payload; file could not be fully parsed."
                            .to_owned(),
                    remediation: "Repair or remove the malformed PEM file.".to_owned(),
                });
            }
        }
        return;
    }

    // 2. OpenSSH public key lines (.pub / authorized_keys)
    let matched_ssh = scan_openssh_public_keys(rel_path, text, policy, assets, findings);
    if !matched_ssh {
        findings.push(Finding {
            rule_id: "SCAN_UNPARSEABLE_ASSET".to_owned(),
            status: AuditStatus::Unknown,
            cert_depth: None,
            location: file_loc,
            message: "Key/certificate file did not contain valid PEM, DER, or OpenSSH public key entries."
                .to_owned(),
            remediation: "Verify the file format manually.".to_owned(),
        });
    }
}

fn record_cert_chain(
    rel_path: &str,
    certs: &[CertInfo],
    policy: AuditPolicy,
    root_store: &RootStore,
    assets: &mut Vec<ScannedAsset>,
    discovered_certs: &mut Vec<(String, CertInfo)>,
    findings: &mut Vec<Finding>,
) {
    let loc = FindingLocation::File {
        path: rel_path.to_owned(),
        line: None,
    };
    for c in certs {
        discovered_certs.push((rel_path.to_owned(), c.clone()));
        assets.push(ScannedAsset {
            category: "certificate",
            algorithm: c.public_key.display_name(),
            primitive: pk_primitive(&c.public_key),
            location: rel_path.to_owned(),
            quantum_safe: c.public_key.is_pqc_or_hybrid(),
        });
    }
    let resolved = resolve_chain(certs, root_store);
    let eval = evaluate_chain(&loc, &resolved, policy);
    findings.extend(eval.findings);
}

fn record_public_key(
    location: &FindingLocation,
    category: &'static str,
    pk: &PublicKeyInfo,
    policy: AuditPolicy,
    assets: &mut Vec<ScannedAsset>,
    findings: &mut Vec<Finding>,
) {
    assets.push(ScannedAsset {
        category,
        algorithm: pk.display_name(),
        primitive: pk_primitive(pk),
        location: location.display_string(),
        quantum_safe: pk.is_pqc_or_hybrid(),
    });
    if let Some(finding) = evaluate_standalone_public_key(location, pk, policy) {
        findings.push(finding);
    }
}

fn scan_openssh_public_keys(
    rel_path: &str,
    text: &str,
    policy: AuditPolicy,
    assets: &mut Vec<ScannedAsset>,
    findings: &mut Vec<Finding>,
) -> bool {
    let mut found_any = false;
    let mut incomplete_lines: Vec<u64> = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let line_no = (idx + 1) as u64;
        let Some((key_type, b64_blob)) = extract_openssh_type_and_blob(trimmed) else {
            // Check if the line starts with a known SSH key type (e.g., bare `ssh-ed25519`)
            // or record as incomplete so mixed valid+invalid SSH files never silently pass.
            let mentions_ssh = next_unquoted_token(trimmed).is_some_and(|(t1, rest1)| {
                is_known_ssh_key_type(t1)
                    || next_unquoted_token(rest1).is_some_and(|(t2, _)| is_known_ssh_key_type(t2))
            });
            if mentions_ssh {
                found_any = true;
            }
            incomplete_lines.push(line_no);
            continue;
        };
        let loc = FindingLocation::File {
            path: rel_path.to_owned(),
            line: Some(line_no),
        };
        let parsed_pk = parse_openssh_public_key_blob(key_type, b64_blob);
        let Some(pk) = parsed_pk else {
            found_any = true;
            findings.push(Finding {
                rule_id: "SCAN_MALFORMED_SSH_KEY".to_owned(),
                status: AuditStatus::Unknown,
                cert_depth: None,
                location: loc,
                message: format!(
                    "Malformed OpenSSH '{key_type}' Base64 key blob; key parameters could not be validated."
                ),
                remediation: "Inspect or regenerate the SSH public key.".to_owned(),
            });
            continue;
        };
        found_any = true;
        record_public_key(&loc, "ssh-key", &pk, policy, assets, findings);
    }
    if found_any {
        for line_no in incomplete_lines {
            findings.push(Finding {
                rule_id: "SCAN_MALFORMED_SSH_KEY".to_owned(),
                status: AuditStatus::Unknown,
                cert_depth: None,
                location: FindingLocation::File {
                    path: rel_path.to_owned(),
                    line: Some(line_no),
                },
                message: "Incomplete or unrecognized non-comment entry in OpenSSH key file."
                    .to_owned(),
                remediation: "Inspect or remove malformed lines from the SSH key file.".to_owned(),
            });
        }
    }
    found_any
}

fn is_known_ssh_key_type(tok: &str) -> bool {
    matches!(
        tok,
        "ssh-rsa"
            | "ssh-dss"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "ssh-ed25519"
            | "sk-ecdsa-sha2-nistp256@openssh.com"
            | "sk-ssh-ed25519@openssh.com"
    )
}

/// Extracts `(key_type, base64_blob)` from standard `.pub` lines AND `authorized_keys` lines
/// with leading options (including quoted values containing spaces, e.g. `command="foo bar",no-pty`).
fn extract_openssh_type_and_blob(line: &str) -> Option<(&str, &str)> {
    let (tok1, rest1) = next_unquoted_token(line)?;
    if is_known_ssh_key_type(tok1) {
        let (blob, _) = next_unquoted_token(rest1)?;
        return Some((tok1, blob));
    }
    // Treat tok1 as authorized_keys options field; check tok2 for a known SSH key type.
    let (tok2, rest2) = next_unquoted_token(rest1)?;
    if is_known_ssh_key_type(tok2) {
        let (blob, _) = next_unquoted_token(rest2)?;
        return Some((tok2, blob));
    }
    None
}

/// Reads the next whitespace-delimited token while treating `"..."` (with `\"` escapes) as non-breaking.
fn next_unquoted_token(s: &str) -> Option<(&str, &str)> {
    let trimmed = s.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut end = bytes.len();
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
        } else if b == b'"' {
            in_quotes = true;
        } else if b.is_ascii_whitespace() {
            end = i;
            break;
        }
    }
    if in_quotes {
        return None;
    }
    Some((&trimmed[..end], &trimmed[end..]))
}

/// Validates RFC 4253 / RFC 5656 / RFC 8709 OpenSSH Base64 public key blobs strictly.
fn parse_openssh_public_key_blob(key_type: &str, b64: &str) -> Option<PublicKeyInfo> {
    let raw = decode_base64(b64).ok()?;
    let mut pos = 0usize;
    let alg = read_ssh_str(&raw, &mut pos)?;
    if alg != key_type.as_bytes() {
        return None;
    }
    let pk = match key_type {
        "ssh-rsa" => {
            let e = read_ssh_str(&raw, &mut pos)?;
            let mut n = read_ssh_str(&raw, &mut pos)?;
            if e.is_empty() || pos != raw.len() {
                return None;
            }
            while let Some((&0, rest)) = n.split_first() {
                n = rest;
            }
            let &first = n.first()?;
            let top = 8 - first.leading_zeros();
            let tail = u32::try_from(n.len().saturating_sub(1))
                .ok()?
                .checked_mul(8)?;
            let bits = tail.checked_add(top)?;
            if bits < 128 {
                return None;
            }
            PublicKeyInfo::Rsa {
                bits,
                exponent_cnsa1_ok: is_cnsa1_rsa_exponent(e),
                spki_rsa_encryption_null: true,
            }
        }
        "ssh-dss" => {
            let p = read_ssh_str(&raw, &mut pos)?;
            let q = read_ssh_str(&raw, &mut pos)?;
            let g = read_ssh_str(&raw, &mut pos)?;
            let y = read_ssh_str(&raw, &mut pos)?;
            if p.is_empty() || q.is_empty() || g.is_empty() || y.is_empty() || pos != raw.len() {
                return None;
            }
            PublicKeyInfo::Dsa { bits: None }
        }
        "ssh-ed25519" => {
            let pk_bytes = read_ssh_str(&raw, &mut pos)?;
            if pk_bytes.len() != 32 || pos != raw.len() {
                return None;
            }
            PublicKeyInfo::Ed25519
        }
        "sk-ssh-ed25519@openssh.com" => {
            let pk_bytes = read_ssh_str(&raw, &mut pos)?;
            let app = read_ssh_str(&raw, &mut pos)?;
            if pk_bytes.len() != 32 || app.is_empty() || pos != raw.len() {
                return None;
            }
            PublicKeyInfo::Ed25519
        }
        "ecdsa-sha2-nistp256" => {
            validate_ssh_ecdsa(&raw, &mut pos, b"nistp256", 33, 65, false)?;
            PublicKeyInfo::Ecdsa {
                curve: EcCurve::P256,
            }
        }
        "sk-ecdsa-sha2-nistp256@openssh.com" => {
            validate_ssh_ecdsa(&raw, &mut pos, b"nistp256", 33, 65, true)?;
            PublicKeyInfo::Ecdsa {
                curve: EcCurve::P256,
            }
        }
        "ecdsa-sha2-nistp384" => {
            validate_ssh_ecdsa(&raw, &mut pos, b"nistp384", 49, 97, false)?;
            PublicKeyInfo::Ecdsa {
                curve: EcCurve::P384,
            }
        }
        "ecdsa-sha2-nistp521" => {
            validate_ssh_ecdsa(&raw, &mut pos, b"nistp521", 67, 133, false)?;
            PublicKeyInfo::Ecdsa {
                curve: EcCurve::P521,
            }
        }
        _ => return None,
    };
    Some(pk)
}

fn validate_ssh_ecdsa(
    raw: &[u8],
    pos: &mut usize,
    expected_curve: &[u8],
    compressed_len: usize,
    uncompressed_len: usize,
    has_sk_app: bool,
) -> Option<()> {
    let curve = read_ssh_str(raw, pos)?;
    if curve != expected_curve {
        return None;
    }
    let pt = read_ssh_str(raw, pos)?;
    let pt_ok = (pt.len() == uncompressed_len && pt.first() == Some(&0x04))
        || (pt.len() == compressed_len && matches!(pt.first(), Some(0x02 | 0x03)));
    if !pt_ok {
        return None;
    }
    if has_sk_app {
        let app = read_ssh_str(raw, pos)?;
        if app.is_empty() {
            return None;
        }
    }
    if *pos != raw.len() {
        return None;
    }
    Some(())
}

fn read_ssh_str<'a>(buf: &'a [u8], p: &mut usize) -> Option<&'a [u8]> {
    let len_bytes: [u8; 4] = buf.get(*p..*p + 4)?.try_into().ok()?;
    let len = usize::try_from(u32::from_be_bytes(len_bytes)).ok()?;
    *p = p.checked_add(4)?;
    let slice = buf.get(*p..*p + len)?;
    *p = p.checked_add(len)?;
    Some(slice)
}

const fn pk_primitive(pk: &PublicKeyInfo) -> &'static str {
    match pk {
        PublicKeyInfo::Rsa { .. } => "pke",
        PublicKeyInfo::MlKem { .. } => "kem",
        PublicKeyInfo::Unknown { .. } => "other",
        _ => "signature",
    }
}
