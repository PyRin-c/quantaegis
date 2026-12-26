//! Unified output formatters: sanitized terminal tables, versioned JSON, SARIF 2.1.0, and `CycloneDX` 1.7 CBOM.

pub mod cbom;

use crate::error::{MigrateError, Result};
use crate::json::JsonValue;
use crate::policy::{AuditPolicy, AuditStatus, Finding, FindingLocation};
use crate::probe::TargetAuditReport;
use crate::scan::ScanReport;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Supported report output formats across `cert-check`, `tls-probe`, and `scan`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputFormat {
    /// Human-readable terminal summary (control characters escaped).
    Table,
    /// Structured schema-versioned JSON (`quantaegis-cert-audit-v1` / `quantaegis-scan-v1`).
    Json,
    /// OASIS SARIF 2.1.0 for GitHub Code Scanning & CI security gates.
    Sarif,
    /// OWASP `CycloneDX` 1.7 Cryptographic Bill of Materials (CBOM).
    Cbom,
}

impl OutputFormat {
    /// Parses `--format <value>`.
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "table" | "human" | "text" => Ok(Self::Table),
            "json" => Ok(Self::Json),
            "sarif" => Ok(Self::Sarif),
            "cbom" | "cyclonedx" => Ok(Self::Cbom),
            _ => Err(MigrateError::InvalidArgs(format!(
                "unknown output format '{s}'; expected one of: table, json, sarif, cbom"
            ))),
        }
    }
}

/// Escapes ASCII/C1 control characters (including ESC, CR, LF) so untrusted certificate names
/// or filenames cannot inject ANSI escape sequences or forged status lines into terminal output.
pub fn sanitize_terminal_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let code = ch as u32;
        if code < 0x20 || code == 0x7F || (0x80..=0x9F).contains(&code) {
            let _ = write!(out, "\\u{{{code:04x}}}");
        } else {
            out.push(ch);
        }
    }
    out
}

/// Renders `cert-check` / `tls-probe` results in the requested format.
pub fn render_audit_reports(
    reports: &[TargetAuditReport],
    policy: AuditPolicy,
    format: OutputFormat,
) -> String {
    match format {
        OutputFormat::Table => render_audit_table(reports, policy),
        OutputFormat::Json => render_audit_json(reports, policy).to_pretty_string(),
        OutputFormat::Sarif => {
            let findings: Vec<&Finding> = reports
                .iter()
                .flat_map(|r| r.evaluation.findings.iter())
                .collect();
            render_sarif(&findings, policy.as_str()).to_pretty_string()
        }
        OutputFormat::Cbom => cbom::export_audit_cbom(reports, policy).to_pretty_string(),
    }
}

/// Renders `scan` repository findings in the requested format.
pub fn render_scan_report(report: &ScanReport, format: OutputFormat) -> String {
    match format {
        OutputFormat::Table => render_scan_table(report),
        OutputFormat::Json => render_scan_json(report).to_pretty_string(),
        OutputFormat::Sarif => {
            let findings: Vec<&Finding> = report.findings.iter().collect();
            render_sarif(&findings, report.policy.as_str()).to_pretty_string()
        }
        OutputFormat::Cbom => cbom::export_scan_cbom(report).to_pretty_string(),
    }
}

fn render_audit_table(reports: &[TargetAuditReport], policy: AuditPolicy) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "QuantAegis Migrate Audit | policy={} | targets={}",
        policy.as_str(),
        reports.len()
    );
    let _ = writeln!(
        out,
        "Note: Audits cryptographic algorithms & linked chain structure only (classical RSA/ECDSA signatures are not cryptographically verified; does not replicate browser CT/OCSP/CRL)."
    );
    for r in reports {
        let _ = writeln!(
            out,
            "\n=== {} [{}] ===",
            sanitize_terminal_text(&r.target),
            r.evaluation.status.as_str()
        );
        if let Some(tls) = &r.tls {
            let _ = writeln!(
                out,
                "  TLS: version={} cipher={} kex={} pqc_negotiated={} pqc_supported={}",
                sanitize_terminal_text(tls.negotiated_tls_version.as_deref().unwrap_or("unknown")),
                sanitize_terminal_text(tls.negotiated_cipher_suite.as_deref().unwrap_or("unknown")),
                sanitize_terminal_text(tls.negotiated_key_exchange.as_deref().unwrap_or("unknown")),
                if tls.pqc_kex_negotiated { "YES" } else { "NO" },
                if tls.pqc_kex_supported { "YES" } else { "NO" }
            );
            if !tls.pqc_groups.is_empty() {
                let parts: Vec<String> = tls
                    .pqc_groups
                    .iter()
                    .map(|g| {
                        format!(
                            "{}={}({})",
                            g.group_name,
                            if g.supported { "yes" } else { "no" },
                            g.evidence
                        )
                    })
                    .collect();
                let _ = writeln!(out, "  PQC groups: {}", parts.join(", "));
            }
        }
        if let Some(chain) = &r.chain {
            let _ = writeln!(
                out,
                "  Chain (root_resolution={} unlinked_extra={}):",
                chain.root_resolution.as_str(),
                chain.unlinked_extra_count
            );
            for e in &chain.entries {
                let _ = writeln!(
                    out,
                    "    [{}] {:<17} key={:<16} sig={:<26} subject={}",
                    e.depth,
                    e.role.as_str(),
                    sanitize_terminal_text(&e.cert.public_key.display_name()),
                    sanitize_terminal_text(&e.cert.signature_algorithm.name),
                    sanitize_terminal_text(&e.cert.subject.display)
                );
            }
        }
        if r.evaluation.findings.is_empty() {
            let _ = writeln!(out, "  Findings: none");
        } else {
            let _ = writeln!(out, "  Findings:");
            for f in &r.evaluation.findings {
                let _ = writeln!(
                    out,
                    "    - [{}] {}: {}",
                    f.status.as_str(),
                    f.rule_id,
                    sanitize_terminal_text(&f.message)
                );
                let _ = writeln!(
                    out,
                    "      Remediation: {}",
                    sanitize_terminal_text(&f.remediation)
                );
            }
        }
    }
    out
}

fn render_audit_json(reports: &[TargetAuditReport], policy: AuditPolicy) -> JsonValue {
    let mut overall = AuditStatus::Pass;
    let items: Vec<JsonValue> = reports
        .iter()
        .map(|r| {
            overall = overall.worst(r.evaluation.status);
            let tls_json = match &r.tls {
                Some(tls) => JsonValue::object([
                    ("sni", JsonValue::from(tls.sni.clone())),
                    (
                        "negotiated_tls_version",
                        tls.negotiated_tls_version
                            .as_deref()
                            .map_or(JsonValue::Null, JsonValue::from),
                    ),
                    (
                        "negotiated_cipher_suite",
                        tls.negotiated_cipher_suite
                            .as_deref()
                            .map_or(JsonValue::Null, JsonValue::from),
                    ),
                    (
                        "negotiated_key_exchange",
                        tls.negotiated_key_exchange
                            .as_deref()
                            .map_or(JsonValue::Null, JsonValue::from),
                    ),
                    (
                        "pqc_kex_negotiated",
                        JsonValue::Bool(tls.pqc_kex_negotiated),
                    ),
                    ("pqc_kex_supported", JsonValue::Bool(tls.pqc_kex_supported)),
                    (
                        "tls13_probe_error",
                        tls.tls13_probe_error
                            .as_deref()
                            .map_or(JsonValue::Null, JsonValue::from),
                    ),
                    (
                        "pqc_groups",
                        JsonValue::Array(
                            tls.pqc_groups
                                .iter()
                                .map(|g| {
                                    JsonValue::object([
                                        (
                                            "group_id",
                                            JsonValue::from(format!("0x{:04x}", g.group_id)),
                                        ),
                                        ("group_name", JsonValue::from(g.group_name.clone())),
                                        ("supported", JsonValue::Bool(g.supported)),
                                        ("evidence", JsonValue::from(g.evidence)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ]),
                None => JsonValue::Null,
            };

            let chain_json = match &r.chain {
                Some(chain) => JsonValue::object([
                    (
                        "root_resolution",
                        JsonValue::from(chain.root_resolution.as_str()),
                    ),
                    (
                        "unlinked_extra_certs",
                        JsonValue::from(chain.unlinked_extra_count),
                    ),
                    (
                        "ambiguous_trust_path",
                        JsonValue::Bool(chain.ambiguous_trust_path),
                    ),
                    (
                        "certificates",
                        JsonValue::Array(
                            chain
                                .entries
                                .iter()
                                .map(|e| {
                                    JsonValue::object([
                                        ("depth", JsonValue::from(e.depth)),
                                        ("role", JsonValue::from(e.role.as_str())),
                                        (
                                            "subject",
                                            JsonValue::from(e.cert.subject.display.clone()),
                                        ),
                                        ("issuer", JsonValue::from(e.cert.issuer.display.clone())),
                                        (
                                            "public_key",
                                            JsonValue::from(e.cert.public_key.display_name()),
                                        ),
                                        (
                                            "signature_algorithm",
                                            JsonValue::from(
                                                e.cert.signature_algorithm.name.clone(),
                                            ),
                                        ),
                                        ("not_before", JsonValue::from(e.cert.not_before.clone())),
                                        ("not_after", JsonValue::from(e.cert.not_after.clone())),
                                        (
                                            "is_ca",
                                            e.cert.is_ca.map_or(JsonValue::Null, JsonValue::Bool),
                                        ),
                                        (
                                            "sha256_fingerprint",
                                            JsonValue::from(e.cert.sha256_fingerprint.clone()),
                                        ),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ]),
                None => JsonValue::Null,
            };

            JsonValue::object([
                ("target", JsonValue::from(r.target.clone())),
                ("status", JsonValue::from(r.evaluation.status.as_str())),
                ("tls", tls_json),
                ("chain", chain_json),
                (
                    "findings",
                    JsonValue::Array(r.evaluation.findings.iter().map(finding_to_json).collect()),
                ),
            ])
        })
        .collect();

    JsonValue::object([
        ("schema", JsonValue::from("quantaegis-cert-audit-v1")),
        ("policy", JsonValue::from(policy.as_str())),
        ("overall_status", JsonValue::from(overall.as_str())),
        ("targets", JsonValue::Array(items)),
    ])
}

fn render_scan_table(report: &ScanReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "QuantAegis Static Crypto Scan | root={} | policy={} | status={}",
        sanitize_terminal_text(&report.root),
        report.policy.as_str(),
        report.status.as_str()
    );
    let _ = writeln!(
        out,
        "  files_scanned={} files_skipped={} assets_found={} findings={}",
        report.files_scanned,
        report.files_skipped,
        report.assets.len(),
        report.findings.len()
    );
    if report.findings.is_empty() {
        let _ = writeln!(out, "  Findings: none");
    } else {
        for f in &report.findings {
            let _ = writeln!(
                out,
                "  - [{}] {} ({}): {}",
                f.status.as_str(),
                f.rule_id,
                sanitize_terminal_text(&f.location.display_string()),
                sanitize_terminal_text(&f.message)
            );
            let _ = writeln!(
                out,
                "    Remediation: {}",
                sanitize_terminal_text(&f.remediation)
            );
        }
    }
    out
}

fn render_scan_json(report: &ScanReport) -> JsonValue {
    JsonValue::object([
        ("schema", JsonValue::from("quantaegis-scan-v1")),
        ("root", JsonValue::from(report.root.clone())),
        ("policy", JsonValue::from(report.policy.as_str())),
        ("status", JsonValue::from(report.status.as_str())),
        ("files_scanned", JsonValue::from(report.files_scanned)),
        ("files_skipped", JsonValue::from(report.files_skipped)),
        (
            "assets",
            JsonValue::Array(
                report
                    .assets
                    .iter()
                    .map(|a| {
                        JsonValue::object([
                            ("category", JsonValue::from(a.category)),
                            ("algorithm", JsonValue::from(a.algorithm.clone())),
                            ("primitive", JsonValue::from(a.primitive)),
                            ("location", JsonValue::from(a.location.clone())),
                            ("quantum_safe", JsonValue::Bool(a.quantum_safe)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "findings",
            JsonValue::Array(report.findings.iter().map(finding_to_json).collect()),
        ),
    ])
}

fn finding_to_json(f: &Finding) -> JsonValue {
    JsonValue::object([
        ("rule_id", JsonValue::from(f.rule_id.clone())),
        ("status", JsonValue::from(f.status.as_str())),
        (
            "cert_depth",
            f.cert_depth.map_or(JsonValue::Null, JsonValue::from),
        ),
        ("location", JsonValue::from(f.location.display_string())),
        ("message", JsonValue::from(f.message.clone())),
        ("remediation", JsonValue::from(f.remediation.clone())),
    ])
}

/// Renders findings as OASIS SARIF 2.1.0 with typed file/endpoint locations and RFC 3986 encoded URIs.
pub fn render_sarif(findings: &[&Finding], policy_name: &str) -> JsonValue {
    let mut rules_map: BTreeMap<String, JsonValue> = BTreeMap::new();
    let mut results = Vec::with_capacity(findings.len());

    for f in findings {
        rules_map.entry(f.rule_id.clone()).or_insert_with(|| {
            JsonValue::object([
                ("id", JsonValue::from(f.rule_id.clone())),
                (
                    "shortDescription",
                    JsonValue::object([("text", JsonValue::from(f.rule_id.clone()))]),
                ),
                (
                    "help",
                    JsonValue::object([("text", JsonValue::from(f.remediation.clone()))]),
                ),
            ])
        });

        let level = match f.status {
            AuditStatus::Fail => "error",
            AuditStatus::Warn | AuditStatus::Unknown => "warning",
            AuditStatus::Pass => "note",
        };

        let location_obj = match &f.location {
            FindingLocation::File { path, line } => {
                let encoded_uri = encode_sarif_file_uri(path);
                let mut phys = vec![(
                    "artifactLocation",
                    JsonValue::object([("uri", JsonValue::from(encoded_uri))]),
                )];
                if let Some(ln) = line
                    && *ln >= 1
                {
                    phys.push((
                        "region",
                        JsonValue::object([("startLine", JsonValue::Uint(*ln))]),
                    ));
                }
                JsonValue::object([("physicalLocation", JsonValue::object(phys))])
            }
            FindingLocation::Endpoint(target) => {
                // Network endpoints use logicalLocations + tls:// URI, NEVER startLine = port!
                let uri = format!("tls://{}", encode_sarif_authority(target));
                JsonValue::object([
                    (
                        "physicalLocation",
                        JsonValue::object([(
                            "artifactLocation",
                            JsonValue::object([("uri", JsonValue::from(uri))]),
                        )]),
                    ),
                    (
                        "logicalLocations",
                        JsonValue::Array(vec![JsonValue::object([
                            ("name", JsonValue::from(target.clone())),
                            ("kind", JsonValue::from("endpoint")),
                        ])]),
                    ),
                ])
            }
        };

        results.push(JsonValue::object([
            ("ruleId", JsonValue::from(f.rule_id.clone())),
            ("level", JsonValue::from(level)),
            (
                "message",
                JsonValue::object([(
                    "text",
                    JsonValue::from(format!("{} Remediation: {}", f.message, f.remediation)),
                )]),
            ),
            ("locations", JsonValue::Array(vec![location_obj])),
        ]));
    }

    JsonValue::object([
        (
            "$schema",
            JsonValue::from("https://json.schemastore.org/sarif-2.1.0.json"),
        ),
        ("version", JsonValue::from("2.1.0")),
        (
            "runs",
            JsonValue::Array(vec![JsonValue::object([
                (
                    "tool",
                    JsonValue::object([(
                        "driver",
                        JsonValue::object([
                            ("name", JsonValue::from("quantaegis-migrate")),
                            ("version", JsonValue::from(env!("CARGO_PKG_VERSION"))),
                            (
                                "informationUri",
                                JsonValue::from("https://github.com/PyRin-c/quantaegis"),
                            ),
                            ("rules", JsonValue::Array(rules_map.into_values().collect())),
                        ]),
                    )]),
                ),
                (
                    "properties",
                    JsonValue::object([("policy", JsonValue::from(policy_name))]),
                ),
                ("results", JsonValue::Array(results)),
            ])]),
        ),
    ])
}

/// Percent-encodes spaces, brackets, and non-URI characters in file paths per RFC 3986.
fn encode_sarif_file_uri(raw: &str) -> String {
    let normalized = raw.replace('\\', "/");
    let mut out = String::with_capacity(normalized.len());
    for b in normalized.bytes() {
        let keep =
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/' | b':');
        if keep {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Percent-encodes a `tls://` authority while preserving IPv6 brackets `[`/`]` and port `:`.
fn encode_sarif_authority(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'.' | b'_' | b'~' | b':' | b'[' | b']');
        if keep {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_sanitizer_escapes_ansi_and_newlines() {
        let evil = "CN=ok\x1b[32m [PASS]\r\nFAKE";
        let clean = sanitize_terminal_text(evil);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\r'));
        assert!(clean.contains("\\u{001b}"));
    }

    #[test]
    fn sarif_endpoint_never_emits_port_as_start_line() {
        let f = Finding {
            rule_id: "TEST".to_owned(),
            status: AuditStatus::Fail,
            cert_depth: None,
            location: FindingLocation::Endpoint("127.0.0.1:443".to_owned()),
            message: "msg".to_owned(),
            remediation: "fix".to_owned(),
        };
        let sarif = render_sarif(&[&f], "chrome-2027-03-15").to_pretty_string();
        assert!(!sarif.contains("\"startLine\""));
        assert!(sarif.contains("tls://127.0.0.1:443"));

        let f_ipv6 = Finding {
            rule_id: "TEST".to_owned(),
            status: AuditStatus::Fail,
            cert_depth: None,
            location: FindingLocation::Endpoint("[2606:4700::1]:443".to_owned()),
            message: "msg".to_owned(),
            remediation: "fix".to_owned(),
        };
        let sarif_v6 = render_sarif(&[&f_ipv6], "chrome-2027-03-15").to_pretty_string();
        assert!(sarif_v6.contains("tls://[2606:4700::1]:443"));

        let f_file = Finding {
            rule_id: "TEST".to_owned(),
            status: AuditStatus::Fail,
            cert_depth: None,
            location: FindingLocation::File {
                path: "certs/[prod] chain.pem".to_owned(),
                line: None,
            },
            message: "msg".to_owned(),
            remediation: "fix".to_owned(),
        };
        let sarif_file = render_sarif(&[&f_file], "chrome-2027-03-15").to_pretty_string();
        assert!(sarif_file.contains("certs/%5Bprod%5D%20chain.pem"));
    }
}
