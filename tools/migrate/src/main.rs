//! `quantaegis-migrate` — Pure-Rust Crypto Migration Toolkit CLI.
//!
//! Unifies Discover (`cert-check`, `tls-probe`, `scan`), Inventory (`CycloneDX 1.7 CBOM`,
//! `SARIF 2.1.0`), Rehearse (`rehearse` -> `quantaegis-usage-v1`), and Migrate (`migrate`).

#![forbid(unsafe_code)]

use quantaegis_migrate::cert::chain::{RootStore, resolve_chain};
use quantaegis_migrate::cert::{
    load_chain_from_file, load_root_store_from_file, read_bounded_file,
};
use quantaegis_migrate::error::{MigrateError, Result};
use quantaegis_migrate::migrate_ops::{
    ResealParams, inspect_envelope_file, parse_aead, parse_policy_flag, reseal_envelope,
    run_migration_demo, write_new_file,
};
use quantaegis_migrate::policy::{
    AuditPolicy, AuditStatus, FindingLocation, evaluate_chain, exit_code_for,
};
use quantaegis_migrate::probe::client::ProbeConfig;
use quantaegis_migrate::probe::{TargetAuditReport, probe_targets_batch};
use quantaegis_migrate::rehearse::{RehearsalKeys, parse_sdk_policy, run_batch_stream, run_demo};
use quantaegis_migrate::report::{
    OutputFormat, render_audit_reports, render_scan_report, sanitize_terminal_text,
};
use quantaegis_migrate::scan::scan_path;
use quantaegis_sdk::{AeadAlgorithm, SecurityPolicy};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

const MAIN_HELP: &str = "\
quantaegis-migrate — Pure-Rust Post-Quantum & Crypto Migration Toolkit

USAGE:
  quantaegis-migrate <SUBCOMMAND> [OPTIONS]

SUBCOMMANDS:
  cert-check   Offline X.509 PEM/DER chain audit (Chrome 2027-03-15 P-256 CA, CNSA 1.0/2.0, NIST IR 8547, CRYPTREC)
  tls-probe    Non-destructive TLS 1.3 PQC (X25519MLKEM768) & certificate chain endpoint probe
  scan         Offline repository/directory static crypto scanner (certs, SSH/SPKI keys, TLS configs, code, deps)
  rehearse     Offline SDK SecurityPolicy transition rehearsal (emits human report or quantaegis-usage-v1 JSON)
  migrate      Safe QAEN v1 envelope inspection & Keyring-backed re-encryption (no-clobber)

Run 'quantaegis-migrate <SUBCOMMAND> --help' for subcommand options.
Exit codes: 0=pass, 1=policy failure / lost reads, 2=unknown/incomplete or --strict warning, 3=input/setup/IO error.";

const CERT_CHECK_HELP: &str = "\
USAGE:
  quantaegis-migrate cert-check [OPTIONS] <CERT_FILE>...

OPTIONS:
  --policy <NAME>       chrome-2027-03-15 (default), cnsa-1.0, cnsa-2.0, nist-ir-8547, cryptrec
  --root-store <FILE>   PEM/DER root CA store to resolve off-wire Root CAs
  --format <FMT>        table (default), json, sarif, cbom
  --strict              Treat WARN as exit code 2
  --output <NEW_FILE>   Write UTF-8 report to a brand-new file (no clobber)";

const TLS_PROBE_HELP: &str = "\
USAGE:
  quantaegis-migrate tls-probe [OPTIONS] [HOST[:PORT]]...

OPTIONS:
  --targets-file <FILE> File containing host[:port] targets (one per line)
  --sni <HOSTNAME>      Override TLS SNI hostname
  --policy <NAME>       chrome-2027-03-15 (default), cnsa-1.0, cnsa-2.0, nist-ir-8547, cryptrec
  --root-store <FILE>   PEM/DER root CA store to resolve off-wire Root CAs
  --timeout-ms <MS>     Connect/read timeout in milliseconds (default: 10000)
  --concurrency <N>     Parallel worker threads for batches (default: 8, max: 32)
  --deny-private-ip     Refuse private/loopback/link-local IPs (SSRF guard)
  --skip-pqc-probe      Skip ALL TLS 1.3 PQC probing (offer classical X25519 only)
  --pqc-only            Probe PQC key exchange only (skip certificate evaluation)
  --format <FMT>        table (default), json, sarif, cbom
  --strict              Treat WARN as exit code 2
  --output <NEW_FILE>   Write UTF-8 report to a brand-new file (no clobber)";

const SCAN_HELP: &str = "\
USAGE:
  quantaegis-migrate scan [OPTIONS] <PATH>

OPTIONS:
  --policy <NAME>       chrome-2027-03-15 (default), cnsa-1.0, cnsa-2.0, nist-ir-8547, cryptrec
  --root-store <FILE>   PEM/DER root CA store for discovered certificate chains
  --format <FMT>        table (default), json, sarif, cbom
  --strict              Treat WARN as exit code 2
  --output <NEW_FILE>   Write UTF-8 report to a brand-new file (no clobber)";

const REHEARSE_HELP: &str = "\
USAGE:
  quantaegis-migrate rehearse <CURRENT> <CANDIDATE> demo [--usage] [--output <NEW_FILE>]
  quantaegis-migrate rehearse <CURRENT> <CANDIDATE> qaen|signed [--recipient FILE] [--trusted FILE] [--usage] [--output <NEW_FILE>]

POLICIES:
  permissive, nist_post_2030, cryptrec_category3_plus, hybrid_required

NOTE:
  --usage emits quantaegis-usage-v1 JSON directly compatible with tools/cbom/cbom.py.";

const MIGRATE_HELP: &str = "\
USAGE:
  quantaegis-migrate migrate demo
  quantaegis-migrate migrate inspect [--json] <ENVELOPE_FILE>
  quantaegis-migrate migrate reseal --input <FILE> --output <NEW_FILE> --keyring <QASK_FILE>... --recipient <QAPK_FILE> [OPTIONS]

RESEAL OPTIONS:
  --aad <TEXT>              Associated data string (default: empty)
  --source-policy <NAME>    Default: cryptrec_category3_plus
  --target-policy <NAME>    Default: hybrid_required
  --aead <NAME>             aes-256-gcm (default) or chacha20-poly1305";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match dispatch(&args) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            let _ = writeln!(
                io::stderr().lock(),
                "quantaegis-migrate: {}",
                sanitize_terminal_text(&err.to_string())
            );
            ExitCode::from(err.exit_code())
        }
    }
}

fn dispatch(args: &[String]) -> Result<u8> {
    let Some(first) = args.first() else {
        write_stdout(MAIN_HELP)?;
        return Ok(0);
    };
    match first.as_str() {
        "-h" | "--help" | "help" => {
            write_stdout(MAIN_HELP)?;
            Ok(0)
        }
        "-V" | "--version" => {
            write_stdout(&format!(
                "quantaegis-migrate {}\n",
                env!("CARGO_PKG_VERSION")
            ))?;
            Ok(0)
        }
        "cert-check" => cmd_cert_check(&args[1..]),
        "tls-probe" => cmd_tls_probe(&args[1..]),
        "scan" => cmd_scan(&args[1..]),
        "rehearse" => cmd_rehearse(&args[1..]),
        "migrate" => cmd_migrate(&args[1..]),
        other => Err(MigrateError::InvalidArgs(format!(
            "unknown subcommand '{other}' (run with --help)"
        ))),
    }
}

fn cmd_cert_check(args: &[String]) -> Result<u8> {
    let mut policy = AuditPolicy::Chrome20270315;
    let mut format = OutputFormat::Table;
    let mut strict = false;
    let mut root_store_path: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut files: Vec<PathBuf> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                write_stdout(CERT_CHECK_HELP)?;
                return Ok(0);
            }
            "--policy" => {
                policy = AuditPolicy::parse(next_val(args, &mut i, "--policy")?)?;
            }
            "--root-store" => {
                root_store_path = Some(PathBuf::from(next_val(args, &mut i, "--root-store")?));
            }
            "--format" => {
                format = OutputFormat::parse(next_val(args, &mut i, "--format")?)?;
            }
            "--strict" => strict = true,
            "--output" => {
                output_path = Some(PathBuf::from(next_val(args, &mut i, "--output")?));
            }
            flag if flag.starts_with('-') => {
                return Err(MigrateError::InvalidArgs(format!(
                    "unknown option '{flag}' for cert-check"
                )));
            }
            path => files.push(PathBuf::from(path)),
        }
        i += 1;
    }

    if files.is_empty() {
        return Err(MigrateError::InvalidArgs(
            "cert-check requires at least one certificate file".to_owned(),
        ));
    }

    let root_store = match &root_store_path {
        Some(p) => load_root_store_from_file(p)?,
        None => RootStore::empty(),
    };

    let mut reports = Vec::with_capacity(files.len());
    let mut overall = AuditStatus::Pass;
    for path in &files {
        let certs = load_chain_from_file(path)?;
        let resolved = resolve_chain(&certs, &root_store);
        let label = path.to_string_lossy().replace('\\', "/");
        let loc = FindingLocation::File {
            path: label.clone(),
            line: None,
        };
        let eval = evaluate_chain(&loc, &resolved, policy);
        overall = overall.worst(eval.status);
        reports.push(TargetAuditReport {
            target: label,
            tls: None,
            chain: Some(resolved),
            evaluation: eval,
        });
    }

    let rendered = render_audit_reports(&reports, policy, format);
    emit_output(&rendered, output_path.as_deref())?;
    Ok(exit_code_for(overall, strict))
}

fn cmd_tls_probe(args: &[String]) -> Result<u8> {
    let mut policy = AuditPolicy::Chrome20270315;
    let mut format = OutputFormat::Table;
    let mut strict = false;
    let mut concurrency = 8usize;
    let mut root_store_path: Option<PathBuf> = None;
    let mut targets_file: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut cfg = ProbeConfig::default();
    let mut targets: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                write_stdout(TLS_PROBE_HELP)?;
                return Ok(0);
            }
            "--policy" => {
                policy = AuditPolicy::parse(next_val(args, &mut i, "--policy")?)?;
            }
            "--root-store" => {
                root_store_path = Some(PathBuf::from(next_val(args, &mut i, "--root-store")?));
            }
            "--targets-file" => {
                targets_file = Some(PathBuf::from(next_val(args, &mut i, "--targets-file")?));
            }
            "--sni" => {
                cfg.sni_override = Some(next_val(args, &mut i, "--sni")?.to_owned());
            }
            "--timeout-ms" => {
                let ms: u64 = next_val(args, &mut i, "--timeout-ms")?
                    .parse()
                    .map_err(|_| MigrateError::InvalidArgs("invalid --timeout-ms".to_owned()))?;
                if !(100..=120_000).contains(&ms) {
                    return Err(MigrateError::InvalidArgs(
                        "--timeout-ms must be between 100 and 120000".to_owned(),
                    ));
                }
                cfg.timeout = Duration::from_millis(ms);
            }
            "--concurrency" => {
                concurrency = next_val(args, &mut i, "--concurrency")?
                    .parse()
                    .map_err(|_| MigrateError::InvalidArgs("invalid --concurrency".to_owned()))?;
            }
            "--deny-private-ip" => cfg.deny_private_ip = true,
            "--skip-pqc-probe" => cfg.skip_pqc_probe = true,
            "--pqc-only" => cfg.pqc_only = true,
            "--format" => {
                format = OutputFormat::parse(next_val(args, &mut i, "--format")?)?;
            }
            "--strict" => strict = true,
            "--output" => {
                output_path = Some(PathBuf::from(next_val(args, &mut i, "--output")?));
            }
            flag if flag.starts_with('-') => {
                return Err(MigrateError::InvalidArgs(format!(
                    "unknown option '{flag}' for tls-probe"
                )));
            }
            host => targets.push(host.to_owned()),
        }
        i += 1;
    }

    if let Some(tf) = &targets_file {
        let bytes = read_bounded_file(tf, 256 * 1024)?;
        let text = String::from_utf8(bytes)
            .map_err(|_| MigrateError::InvalidInput("targets file is not UTF-8".to_owned()))?;
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        for line in text.lines() {
            let t = line.trim();
            if !t.is_empty() && !t.starts_with('#') {
                targets.push(t.to_owned());
            }
        }
    }

    if targets.is_empty() {
        return Err(MigrateError::InvalidArgs(
            "tls-probe requires at least one host or --targets-file".to_owned(),
        ));
    }

    let root_store = match &root_store_path {
        Some(p) => load_root_store_from_file(p)?,
        None => RootStore::empty(),
    };

    let reports = probe_targets_batch(&targets, concurrency, &cfg, &root_store, policy)?;
    let mut overall = AuditStatus::Pass;
    for r in &reports {
        overall = overall.worst(r.evaluation.status);
    }

    let rendered = render_audit_reports(&reports, policy, format);
    emit_output(&rendered, output_path.as_deref())?;
    Ok(exit_code_for(overall, strict))
}

fn cmd_scan(args: &[String]) -> Result<u8> {
    let mut policy = AuditPolicy::Chrome20270315;
    let mut format = OutputFormat::Table;
    let mut strict = false;
    let mut root_store_path: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut target_path: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                write_stdout(SCAN_HELP)?;
                return Ok(0);
            }
            "--policy" => {
                policy = AuditPolicy::parse(next_val(args, &mut i, "--policy")?)?;
            }
            "--root-store" => {
                root_store_path = Some(PathBuf::from(next_val(args, &mut i, "--root-store")?));
            }
            "--format" => {
                format = OutputFormat::parse(next_val(args, &mut i, "--format")?)?;
            }
            "--strict" => strict = true,
            "--output" => {
                output_path = Some(PathBuf::from(next_val(args, &mut i, "--output")?));
            }
            flag if flag.starts_with('-') => {
                return Err(MigrateError::InvalidArgs(format!(
                    "unknown option '{flag}' for scan"
                )));
            }
            path => {
                if target_path.is_some() {
                    return Err(MigrateError::InvalidArgs(
                        "scan accepts a single target path".to_owned(),
                    ));
                }
                target_path = Some(PathBuf::from(path));
            }
        }
        i += 1;
    }

    let root = target_path.ok_or_else(|| {
        MigrateError::InvalidArgs("scan requires a target directory or file path".to_owned())
    })?;
    let root_store = match &root_store_path {
        Some(p) => load_root_store_from_file(p)?,
        None => RootStore::empty(),
    };

    let report = scan_path(&root, policy, &root_store)?;
    let rendered = render_scan_report(&report, format);
    emit_output(&rendered, output_path.as_deref())?;
    Ok(exit_code_for(report.status, strict))
}

fn cmd_rehearse(args: &[String]) -> Result<u8> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        write_stdout(REHEARSE_HELP)?;
        return Ok(0);
    }
    if args.len() < 3 {
        return Err(MigrateError::InvalidArgs(
            "rehearse requires <CURRENT> <CANDIDATE> <demo|qaen|signed>".to_owned(),
        ));
    }
    let policies = [parse_sdk_policy(&args[0])?, parse_sdk_policy(&args[1])?];
    let mode = args[2].as_str();

    let mut usage = false;
    let mut recipient: Option<PathBuf> = None;
    let mut trusted: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;

    let mut i = 3usize;
    while i < args.len() {
        match args[i].as_str() {
            "--usage" => usage = true,
            "--recipient" => {
                recipient = Some(PathBuf::from(next_val(args, &mut i, "--recipient")?));
            }
            "--trusted" => {
                trusted = Some(PathBuf::from(next_val(args, &mut i, "--trusted")?));
            }
            "--output" => {
                output_path = Some(PathBuf::from(next_val(args, &mut i, "--output")?));
            }
            flag => {
                return Err(MigrateError::InvalidArgs(format!(
                    "unknown option '{flag}' for rehearse"
                )));
            }
        }
        i += 1;
    }

    let report = match mode {
        "demo" => {
            if recipient.is_some() || trusted.is_some() {
                return Err(MigrateError::InvalidArgs(
                    "rehearse demo does not accept --recipient or --trusted".to_owned(),
                ));
            }
            run_demo(policies)?
        }
        "qaen" => {
            if trusted.is_some() {
                return Err(MigrateError::InvalidArgs(
                    "rehearse qaen does not accept --trusted".to_owned(),
                ));
            }
            let keys = RehearsalKeys::load(recipient.as_deref(), None)?;
            run_batch_stream(io::stdin().lock(), false, &keys, policies)?
        }
        "signed" => {
            let keys = RehearsalKeys::load(recipient.as_deref(), trusted.as_deref())?;
            run_batch_stream(io::stdin().lock(), true, &keys, policies)?
        }
        other => {
            return Err(MigrateError::InvalidArgs(format!(
                "unknown rehearse mode '{other}'; expected demo, qaen, or signed"
            )));
        }
    };

    let rendered = if usage {
        report.render_usage_v1_json()?
    } else {
        report.render_human(policies)
    };
    emit_output(&rendered, output_path.as_deref())?;
    Ok(report.exit_code())
}

fn cmd_migrate(args: &[String]) -> Result<u8> {
    let Some(sub) = args.first() else {
        write_stdout(MIGRATE_HELP)?;
        return Ok(0);
    };
    match sub.as_str() {
        "-h" | "--help" => {
            write_stdout(MIGRATE_HELP)?;
            Ok(0)
        }
        "demo" => {
            let out = run_migration_demo()?;
            write_stdout(&out)?;
            Ok(0)
        }
        "inspect" => {
            let mut json = false;
            let mut file: Option<PathBuf> = None;
            for arg in &args[1..] {
                match arg.as_str() {
                    "--json" => json = true,
                    "-h" | "--help" => {
                        write_stdout(MIGRATE_HELP)?;
                        return Ok(0);
                    }
                    f if f.starts_with('-') => {
                        return Err(MigrateError::InvalidArgs(format!(
                            "unknown option '{f}' for migrate inspect"
                        )));
                    }
                    p => file = Some(PathBuf::from(p)),
                }
            }
            let path = file.ok_or_else(|| {
                MigrateError::InvalidArgs("migrate inspect requires <ENVELOPE_FILE>".to_owned())
            })?;
            let out = inspect_envelope_file(&path, json)?;
            write_stdout(&out)?;
            Ok(0)
        }
        "reseal" => {
            let mut input: Option<PathBuf> = None;
            let mut output: Option<PathBuf> = None;
            let mut recipient: Option<PathBuf> = None;
            let mut keyrings: Vec<PathBuf> = Vec::new();
            let mut aad = String::new();
            let mut source_policy = SecurityPolicy::CryptrecCategory3Plus;
            let mut target_policy = SecurityPolicy::HybridRequired;
            let mut cipher = AeadAlgorithm::Aes256Gcm;

            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "-h" | "--help" => {
                        write_stdout(MIGRATE_HELP)?;
                        return Ok(0);
                    }
                    "--input" => input = Some(PathBuf::from(next_val(args, &mut i, "--input")?)),
                    "--output" => {
                        output = Some(PathBuf::from(next_val(args, &mut i, "--output")?));
                    }
                    "--recipient" => {
                        recipient = Some(PathBuf::from(next_val(args, &mut i, "--recipient")?));
                    }
                    "--keyring" => {
                        keyrings.push(PathBuf::from(next_val(args, &mut i, "--keyring")?));
                    }
                    "--aad" => next_val(args, &mut i, "--aad")?.clone_into(&mut aad),
                    "--source-policy" => {
                        source_policy =
                            parse_policy_flag(next_val(args, &mut i, "--source-policy")?)?;
                    }
                    "--target-policy" => {
                        target_policy =
                            parse_policy_flag(next_val(args, &mut i, "--target-policy")?)?;
                    }
                    "--aead" => cipher = parse_aead(next_val(args, &mut i, "--aead")?)?,
                    flag => {
                        return Err(MigrateError::InvalidArgs(format!(
                            "unknown option '{flag}' for migrate reseal"
                        )));
                    }
                }
                i += 1;
            }

            let input = input.ok_or_else(|| {
                MigrateError::InvalidArgs("migrate reseal requires --input <FILE>".to_owned())
            })?;
            let output = output.ok_or_else(|| {
                MigrateError::InvalidArgs("migrate reseal requires --output <NEW_FILE>".to_owned())
            })?;
            let recipient = recipient.ok_or_else(|| {
                MigrateError::InvalidArgs(
                    "migrate reseal requires --recipient <QAPK_FILE>".to_owned(),
                )
            })?;
            let kr_refs: Vec<&Path> = keyrings.iter().map(PathBuf::as_path).collect();
            let msg = reseal_envelope(&ResealParams {
                input: &input,
                output: &output,
                keyring_paths: &kr_refs,
                recipient_path: &recipient,
                aad: aad.as_bytes(),
                source_policy,
                target_policy,
                aead: cipher,
            })?;
            write_stdout(&msg)?;
            Ok(0)
        }
        other => Err(MigrateError::InvalidArgs(format!(
            "unknown migrate action '{other}' (expected demo, inspect, or reseal)"
        ))),
    }
}

fn next_val<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str> {
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| MigrateError::InvalidArgs(format!("missing value for {flag}")))
}

fn emit_output(text: &str, output_path: Option<&Path>) -> Result<()> {
    match output_path {
        Some(path) => write_new_file(path, text.as_bytes()),
        None => write_stdout(text),
    }
}

fn write_stdout(text: &str) -> Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()?;
    Ok(())
}
