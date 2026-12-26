//! Phase 2 offline static cryptographic inventory scanner (`scan` subcommand).
//!
//! Enforces strict caps on file count, per-file size, total scanned bytes, and finding count;
//! reports unparseable/oversized key files honestly as `UNKNOWN` rather than silently skipping.

pub mod code;
pub mod configs;
pub mod keys;

use crate::cert::chain::RootStore;
use crate::cert::x509::CertInfo;
use crate::error::{MigrateError, Result};
use crate::policy::{AuditPolicy, AuditStatus, Finding, FindingLocation};
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};

/// Maximum files scanned in a single run.
pub const MAX_SCAN_FILES: usize = 5_000;
/// Maximum total bytes read across an entire scan (64 MiB).
pub const MAX_TOTAL_SCAN_BYTES: usize = 64 * 1024 * 1024;
/// Maximum findings collected before capping with `SCAN_LIMIT_REACHED`.
pub const MAX_SCAN_FINDINGS: usize = 10_000;
/// Maximum size per text/config/code file (512 KiB).
pub const MAX_TEXT_FILE_BYTES: usize = 512 * 1024;
/// Maximum size per certificate/key file (4 MiB).
pub const MAX_KEY_FILE_BYTES: usize = 4 * 1024 * 1024;

/// A discovered cryptographic asset recorded for CBOM export.
#[derive(Clone, Debug)]
pub struct ScannedAsset {
    /// Asset source category (`certificate`, `spki-key`, `ssh-key`, `tls-protocol`, `tls-config`, `source-code`, `dependency`).
    pub category: &'static str,
    /// Canonical algorithm name.
    pub algorithm: String,
    /// `CycloneDX` 1.7 algorithm primitive (`pke`, `signature`, `kem`, `hash`, `key-agree`, `other`).
    pub primitive: &'static str,
    /// Relative location (path or `path:line`).
    pub location: String,
    /// Whether the observed asset is post-quantum / PQ-hybrid.
    pub quantum_safe: bool,
}

/// Complete report emitted by the static scanner.
#[derive(Clone, Debug)]
pub struct ScanReport {
    /// Root path that was scanned.
    pub root: String,
    /// Active audit policy.
    pub policy: AuditPolicy,
    /// Aggregate worst-case status.
    pub status: AuditStatus,
    /// Number of files inspected.
    pub files_scanned: usize,
    /// Number of files skipped.
    pub files_skipped: usize,
    /// Discovered cryptographic assets (feeds `CycloneDX` 1.7 CBOM).
    pub assets: Vec<ScannedAsset>,
    /// Discovered parsed X.509 certificates `(path, CertInfo)` for `CycloneDX` 1.7 `certificate` assets.
    pub discovered_certs: Vec<(String, CertInfo)>,
    /// Emitted findings.
    pub findings: Vec<Finding>,
}

/// Runs an offline static cryptographic scan on `root_path` (file or directory).
pub fn scan_path(
    root_path: &Path,
    policy: AuditPolicy,
    root_store: &RootStore,
) -> Result<ScanReport> {
    if !root_path.exists() {
        return Err(MigrateError::Io(format!(
            "scan path '{}' does not exist",
            root_path.display()
        )));
    }

    let mut files = Vec::new();
    let mut files_skipped = 0usize;
    if root_path.is_file() {
        files.push(root_path.to_path_buf());
    } else {
        collect_files(root_path, &mut files, &mut files_skipped)?;
        files.sort();
    }

    let mut assets = Vec::new();
    let mut discovered_certs = Vec::new();
    let mut findings = Vec::new();
    let mut files_scanned = 0usize;
    let mut total_bytes = 0usize;
    let mut hit_limit = false;
    let mut worst_status = AuditStatus::Pass;

    for path in &files {
        let remaining_budget = MAX_TOTAL_SCAN_BYTES.saturating_sub(total_bytes);
        if findings.len() >= MAX_SCAN_FINDINGS || remaining_budget == 0 {
            hit_limit = true;
            break;
        }
        // Preserve full relative path from invocation root (normalized to forward slashes)
        let display_path = normalize_path(path);

        let kind = classify_file(path);
        match kind {
            FileKind::Skip => {
                files_skipped += 1;
            }
            FileKind::CertOrKey => {
                let (outcome, read_n) = read_capped(path, MAX_KEY_FILE_BYTES, remaining_budget);
                total_bytes = total_bytes.saturating_add(read_n);
                match outcome {
                    ReadOutcome::Data(bytes) => {
                        files_scanned += 1;
                        keys::scan_pem_or_key_file(
                            &display_path,
                            &bytes,
                            policy,
                            root_store,
                            &mut assets,
                            &mut discovered_certs,
                            &mut findings,
                        );
                    }
                    ReadOutcome::BudgetExceeded => {
                        files_skipped += 1;
                        hit_limit = true;
                        break;
                    }
                    ReadOutcome::Oversized => {
                        files_skipped += 1;
                        findings.push(Finding {
                            rule_id: "SCAN_FILE_TOO_LARGE".to_owned(),
                            status: AuditStatus::Unknown,
                            cert_depth: None,
                            location: FindingLocation::File {
                                path: display_path,
                                line: None,
                            },
                            message: format!(
                                "Certificate/key file exceeds {MAX_KEY_FILE_BYTES}-byte scan limit and was not audited."
                            ),
                            remediation:
                                "Inspect or split oversized certificate/key bundles manually."
                                    .to_owned(),
                        });
                    }
                    ReadOutcome::EmptyOrIoError => {
                        files_skipped += 1;
                        findings.push(Finding {
                            rule_id: "SCAN_UNREADABLE_ASSET".to_owned(),
                            status: AuditStatus::Unknown,
                            cert_depth: None,
                            location: FindingLocation::File {
                                path: display_path,
                                line: None,
                            },
                            message: "Certificate/key file was empty or unreadable.".to_owned(),
                            remediation: "Verify file permissions and contents.".to_owned(),
                        });
                    }
                }
            }
            FileKind::Config => {
                let (outcome, read_n) =
                    read_capped_utf8(path, MAX_TEXT_FILE_BYTES, remaining_budget);
                total_bytes = total_bytes.saturating_add(read_n);
                match outcome {
                    Utf8Outcome::Text(text) => {
                        files_scanned += 1;
                        configs::scan_config_text(
                            &display_path,
                            &text,
                            policy,
                            &mut assets,
                            &mut findings,
                        );
                    }
                    Utf8Outcome::BudgetExceeded => {
                        files_skipped += 1;
                        hit_limit = true;
                        break;
                    }
                    Utf8Outcome::Oversized => {
                        files_skipped += 1;
                        findings.push(Finding {
                            rule_id: "SCAN_FILE_TOO_LARGE".to_owned(),
                            status: AuditStatus::Unknown,
                            cert_depth: None,
                            location: FindingLocation::File {
                                path: display_path,
                                line: None,
                            },
                            message: format!(
                                "Configuration file exceeds {MAX_TEXT_FILE_BYTES}-byte scan limit."
                            ),
                            remediation: "Audit large configuration files separately.".to_owned(),
                        });
                    }
                    Utf8Outcome::Skip => files_skipped += 1,
                }
            }
            FileKind::SourceCode => {
                let (outcome, read_n) =
                    read_capped_utf8(path, MAX_TEXT_FILE_BYTES, remaining_budget);
                total_bytes = total_bytes.saturating_add(read_n);
                match outcome {
                    Utf8Outcome::Text(text) => {
                        files_scanned += 1;
                        code::scan_source_code(
                            &display_path,
                            &text,
                            policy,
                            &mut assets,
                            &mut findings,
                        );
                    }
                    Utf8Outcome::BudgetExceeded => {
                        files_skipped += 1;
                        hit_limit = true;
                        break;
                    }
                    Utf8Outcome::Oversized | Utf8Outcome::Skip => files_skipped += 1,
                }
            }
            FileKind::Manifest => {
                let (outcome, read_n) =
                    read_capped_utf8(path, MAX_TEXT_FILE_BYTES, remaining_budget);
                total_bytes = total_bytes.saturating_add(read_n);
                match outcome {
                    Utf8Outcome::Text(text) => {
                        files_scanned += 1;
                        code::scan_dependency_manifest(
                            &display_path,
                            &text,
                            &mut assets,
                            &mut findings,
                        );
                    }
                    Utf8Outcome::BudgetExceeded => {
                        files_skipped += 1;
                        hit_limit = true;
                        break;
                    }
                    Utf8Outcome::Oversized | Utf8Outcome::Skip => files_skipped += 1,
                }
            }
        }
        for f in &findings {
            worst_status = worst_status.worst(f.status);
        }
        if findings.len() >= MAX_SCAN_FINDINGS {
            cap_findings_preserving_severity(&mut findings, MAX_SCAN_FINDINGS.saturating_sub(1));
            hit_limit = true;
            break;
        }
    }

    if hit_limit {
        if findings.len() >= MAX_SCAN_FINDINGS {
            cap_findings_preserving_severity(&mut findings, MAX_SCAN_FINDINGS.saturating_sub(1));
        }
        findings.push(Finding {
            rule_id: "SCAN_LIMIT_REACHED".to_owned(),
            status: AuditStatus::Unknown,
            cert_depth: None,
            location: FindingLocation::File {
                path: normalize_path(root_path),
                line: None,
            },
            message: "Scan stopped early after reaching finding count or total byte budget; coverage is incomplete."
                .to_owned(),
            remediation: "Run scan on narrower subdirectories for complete coverage.".to_owned(),
        });
    }

    let mut status = worst_status;
    for f in &findings {
        status = status.worst(f.status);
    }

    Ok(ScanReport {
        root: normalize_path(root_path),
        policy,
        status,
        files_scanned,
        files_skipped,
        assets,
        discovered_certs,
        findings,
    })
}

fn normalize_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    raw.strip_prefix("./").unwrap_or(&raw).to_owned()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FileKind {
    CertOrKey,
    Config,
    SourceCode,
    Manifest,
    Skip,
}

fn classify_file(path: &Path) -> FileKind {
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(
        fname.as_str(),
        "cargo.toml" | "pyproject.toml" | "requirements.txt" | "package.json" | "go.mod"
    ) {
        return FileKind::Manifest;
    }
    if matches!(
        fname.as_str(),
        "authorized_keys" | "id_rsa" | "id_ecdsa" | "id_ed25519" | "id_dsa"
    ) || path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("pub"))
    {
        return FileKind::CertOrKey;
    }
    let ext = path
        .extension()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "pem" | "crt" | "cer" | "der" | "key" | "spki" => FileKind::CertOrKey,
        "conf" | "cnf" | "cfg" | "yaml" | "yml" | "nginx" | "haproxy" => FileKind::Config,
        "py" | "rs" | "go" | "js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" => FileKind::SourceCode,
        _ => FileKind::Skip,
    }
}

fn should_skip_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "target"
            | "node_modules"
            | ".venv"
            | "venv"
            | "__pycache__"
            | ".cache"
            | ".mypy_cache"
            | ".pytest_cache"
            | "dist"
            | "build"
    )
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>, skipped: &mut usize) -> Result<()> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            *skipped += 1;
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else {
                *skipped += 1;
                continue;
            };
            if ft.is_symlink() {
                *skipped += 1;
                continue;
            }
            if ft.is_dir() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if should_skip_dir(&name) {
                    *skipped += 1;
                    continue;
                }
                stack.push(path);
            } else if ft.is_file() {
                if out.len() >= MAX_SCAN_FILES {
                    return Err(MigrateError::InvalidInput(format!(
                        "scan exceeded maximum file count ({MAX_SCAN_FILES})"
                    )));
                }
                out.push(path);
            }
        }
    }
    Ok(())
}

/// Caps `findings` to `max_len` while always retaining the highest-severity findings first
/// (`Fail` > `Unknown` > `Warn` > `Pass`) so a flood of warnings can never drop a `Fail`.
fn cap_findings_preserving_severity(findings: &mut Vec<Finding>, max_len: usize) {
    if findings.len() <= max_len {
        return;
    }
    let mut kept = Vec::with_capacity(max_len);
    for target_sev in [
        AuditStatus::Fail,
        AuditStatus::Unknown,
        AuditStatus::Warn,
        AuditStatus::Pass,
    ] {
        for f in findings.iter() {
            if f.status == target_sev {
                if kept.len() >= max_len {
                    break;
                }
                kept.push(f.clone());
            }
        }
        if kept.len() >= max_len {
            break;
        }
    }
    *findings = kept;
}

enum ReadOutcome {
    Data(Vec<u8>),
    Oversized,
    BudgetExceeded,
    EmptyOrIoError,
}

fn read_capped(
    path: &Path,
    max_file_bytes: usize,
    remaining_budget: usize,
) -> (ReadOutcome, usize) {
    if remaining_budget == 0 {
        return (ReadOutcome::BudgetExceeded, 0);
    }
    let Ok(file) = File::open(path) else {
        return (ReadOutcome::EmptyOrIoError, 0);
    };
    let meta_len = file.metadata().ok().map(|m| m.len());
    // Never read more than `remaining_budget` bytes; only read +1 byte beyond `max_file_bytes`
    // when strictly permitted by `remaining_budget`.
    let read_limit = remaining_budget.min(max_file_bytes.saturating_add(1));
    let mut buf = Vec::new();
    let Ok(limit_u64) = u64::try_from(read_limit) else {
        return (ReadOutcome::EmptyOrIoError, 0);
    };
    let read_res = file.take(limit_u64).read_to_end(&mut buf);
    let read_n = buf.len();
    if read_res.is_err() || read_n == 0 {
        return (ReadOutcome::EmptyOrIoError, read_n);
    }
    if read_n > max_file_bytes {
        return (ReadOutcome::Oversized, read_n);
    }
    // If we hit the exact `remaining_budget`, prioritize `BudgetExceeded` whenever unread bytes
    // remain in the file (even if `remaining_budget == max_file_bytes` on a tie!).
    if read_n == remaining_budget {
        let read_u64 = u64::try_from(read_n).unwrap_or(u64::MAX);
        if meta_len.is_none_or(|fl| fl > read_u64) {
            return (ReadOutcome::BudgetExceeded, read_n);
        }
    }
    (ReadOutcome::Data(buf), read_n)
}

enum Utf8Outcome {
    Text(String),
    Oversized,
    BudgetExceeded,
    Skip,
}

fn read_capped_utf8(
    path: &Path,
    max_file_bytes: usize,
    remaining_budget: usize,
) -> (Utf8Outcome, usize) {
    let (outcome, read_n) = read_capped(path, max_file_bytes, remaining_budget);
    let mapped = match outcome {
        ReadOutcome::Data(bytes) => {
            String::from_utf8(bytes).map_or(Utf8Outcome::Skip, Utf8Outcome::Text)
        }
        ReadOutcome::Oversized => Utf8Outcome::Oversized,
        ReadOutcome::BudgetExceeded => Utf8Outcome::BudgetExceeded,
        ReadOutcome::EmptyOrIoError => Utf8Outcome::Skip,
    };
    (mapped, read_n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;

    fn temp_dir(label: &str) -> Result<PathBuf> {
        let mut rnd = [0u8; 8];
        let _ = getrandom::fill(&mut rnd);
        let mut hex = String::with_capacity(16);
        for b in rnd {
            let _ = write!(hex, "{b:02x}");
        }
        let dir = std::env::temp_dir().join(format!("quantaegis-scan-ut-{label}-{hex}"));
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn read_capped_never_exceeds_remaining_budget_and_prioritizes_budget_on_tie() -> Result<()> {
        let dir = temp_dir("budget-tie")?;
        // 1. 7-byte remaining balance on an 8-byte file reads at most 7 bytes -> BudgetExceeded
        let f8 = dir.join("eight.py");
        fs::write(&f8, b"12345678")?;
        let (out8, read8) = read_capped(&f8, MAX_TEXT_FILE_BYTES, 7);
        assert!(matches!(out8, ReadOutcome::BudgetExceeded));
        assert_eq!(read8, 7);

        // 2. Simultaneous tie: remaining_budget == MAX_TEXT_FILE_BYTES (512 KiB) on 512 KiB + 1 file
        let f_tie = dir.join("tie.py");
        fs::write(&f_tie, vec![b'a'; MAX_TEXT_FILE_BYTES + 1])?;
        let (out_tie, read_tie) = read_capped(&f_tie, MAX_TEXT_FILE_BYTES, MAX_TEXT_FILE_BYTES);
        assert!(matches!(out_tie, ReadOutcome::BudgetExceeded));
        assert_eq!(read_tie, MAX_TEXT_FILE_BYTES);

        // 3. Exact fit: remaining_budget == MAX_TEXT_FILE_BYTES on exact 512 KiB file -> Data
        let f_exact = dir.join("exact.py");
        fs::write(&f_exact, vec![b'b'; MAX_TEXT_FILE_BYTES])?;
        let (out_ex, read_ex) = read_capped(&f_exact, MAX_TEXT_FILE_BYTES, MAX_TEXT_FILE_BYTES);
        assert!(matches!(out_ex, ReadOutcome::Data(_)));
        assert_eq!(read_ex, MAX_TEXT_FILE_BYTES);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn scan_retains_fail_severity_after_9999_warnings_within_finding_cap() {
        let mut list = Vec::with_capacity(MAX_SCAN_FINDINGS + 5);
        for i in 0..9_999u64 {
            list.push(Finding {
                rule_id: "SCAN_PRIVATE_KEY_IN_REPO".to_owned(),
                status: AuditStatus::Warn,
                cert_depth: None,
                location: FindingLocation::File {
                    path: "keys.pem".to_owned(),
                    line: Some(i + 1),
                },
                message: "warn".to_owned(),
                remediation: "fix".to_owned(),
            });
        }
        list.push(Finding {
            rule_id: "CHROME_2027_CA_P256".to_owned(),
            status: AuditStatus::Fail,
            cert_depth: Some(0),
            location: FindingLocation::File {
                path: "ca.pem".to_owned(),
                line: None,
            },
            message: "fail".to_owned(),
            remediation: "fix".to_owned(),
        });
        cap_findings_preserving_severity(&mut list, MAX_SCAN_FINDINGS - 1);
        assert_eq!(list.len(), MAX_SCAN_FINDINGS - 1);
        assert!(list.iter().any(|f| f.rule_id == "CHROME_2027_CA_P256"));
    }
}
