//! Read-only migration rehearsal with disposable local fixtures.
#![forbid(unsafe_code)]

mod check;
mod input;
mod report;
#[cfg(test)]
mod tests;

// Use the original canonical vault parser, domain and composite verifier.
// Its signing entry point is only used to synthesize the in-memory demo.
#[path = "../../rust-vault-cli/src/frame.rs"]
mod frame;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const HYBRID: SecurityPolicy = SecurityPolicy::HybridRequired;

use quantaegis_sdk::SecurityPolicy;
use std::{
    env,
    ffi::OsStr,
    io::{self, Write},
    process::ExitCode,
};

const HELP: &str = "\
Disposable data only. Compare two SDK security policies offline.
migration-check CURRENT CANDIDATE demo [--usage]
migration-check CURRENT CANDIDATE vault|signed|qaen [--recipient FILE] [--trusted FILE] [--usage]
Policies: permissive nist_post_2030 cryptrec_category3_plus hybrid_required
stdin: AAD_HEX ENVELOPE_HEX [SIGNATURE_WIRE_HEX] per line. Use - for empty.
Use a trusted format and expected AAD. Only signed takes a detached signature.
--usage emits only quantaegis-usage-v1 JSON on stdout.
Exit 0 all required reads passed, 1 lost reads, 2 other incomplete, 3 input/run error.";

fn policy(s: &OsStr) -> Result<SecurityPolicy> {
    match s.to_str() {
        Some("permissive") => Ok(SecurityPolicy::Permissive),
        Some("nist_post_2030") => Ok(SecurityPolicy::NistPost2030),
        Some("cryptrec_category3_plus") => Ok(SecurityPolicy::CryptrecCategory3Plus),
        Some("hybrid_required") => Ok(HYBRID),
        _ => Err("invalid policy".into()),
    }
}

fn run() -> Result<u8> {
    let mut args = env::args_os().skip(1);
    let first = args.next().ok_or("missing command")?;
    if (first == "--help" || first == "-h") && args.next().is_none() {
        writeln!(io::stdout().lock(), "{HELP}")?;
        return Ok(0);
    }
    let policies = [
        policy(&first)?,
        policy(&args.next().ok_or("missing candidate")?)?,
    ];
    let mode = args.next().ok_or("missing mode")?;
    let mut usage = false;
    let mut recipient = None;
    let mut trusted = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--usage") if !usage => usage = true,
            Some("--recipient") if recipient.is_none() => {
                recipient = Some(args.next().ok_or("missing path")?)
            }
            Some("--trusted") if trusted.is_none() => {
                trusted = Some(args.next().ok_or("missing path")?)
            }
            _ => return Err("invalid option".into()),
        }
    }
    let mut report = report::Report::default();
    match mode.to_str() {
        Some("demo") if recipient.is_none() && trusted.is_none() => {
            input::demo(&mut report, policies)?
        }
        Some(kind @ ("vault" | "signed" | "qaen")) if kind != "qaen" || trusted.is_none() => {
            let keys = input::Keys::load(recipient, trusted)?;
            input::scan(io::stdin().lock(), kind, &keys, &mut report, policies)?;
        }
        _ => return Err("invalid arguments".into()),
    }
    let output = if usage {
        report.usage.json()?
    } else {
        report.human(policies)
    };
    let mut stdout = io::stdout().lock();
    stdout.write_all(output.as_bytes())?;
    stdout.flush()?;
    Ok(report.exit())
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(_) => {
            // Suppress all raw OS, argument and SDK errors.
            let _ = writeln!(
                io::stderr().lock(),
                "migration-check: invalid or empty input, limit, setup or I/O error (see --help)"
            );
            ExitCode::from(3)
        }
    }
}
