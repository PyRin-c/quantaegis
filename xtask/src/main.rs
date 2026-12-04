//! Verification & hardening automation CLI (`cargo run --release -p xtask -- <cmd>`).
//!
//! Subcommands:
//! - `asm-audit [--target <triple>]`: Audits release assembly of all Layer 1 primitives
//!   (`quantaegis-sha3`, `quantaegis-ml-kem`, `quantaegis-ml-dsa`, `quantaegis-slh-dsa`,
//!   `quantaegis-core`: zero hardware division instructions) and verifies that every
//!   `quantaegis-core` `zeroize_*` routine still stores zero to memory in its own release codegen.
//! - `interop [--strict]`: Runs live bidirectional ML-KEM-768/1024 and ML-DSA-44/65/87 interop tests
//!   against Go's official standard library (`crypto/mlkem` and `crypto/mldsa`). In strict mode
//!   (`--strict` or `QUANTAEGIS_INTEROP_STRICT=1`) every SKIP is a failure.
//! - `ct-check`: Executes `dudect`-style interleaved Welch's t-test statistical timing leakage
//!   checks on ML-KEM-768 decapsulation and constant-time primitives
//!   (`QUANTAEGIS_CT_SAMPLES` samples per class, default 100,000).
//! - `bench`: Measures release latency/throughput for ML-KEM-512/768/1024, ML-DSA-44/65/87,
//!   and SHA-3/SHAKE, alongside Go stdlib on the same machine when Go is available.
//! - `sbom`: Verifies Layer 1 zero-external-dependency & SPDX license/source supply-chain gates
//!   and emits a reproducible `CycloneDX` 1.5 JSON SBOM (`target/sbom/quantaegis-workspace.cdx.json`).
//! - `all [--strict]`: Runs `asm-audit` (host), `interop`, `ct-check`, `bench`, and `sbom`.
//!
//! Unknown subcommands and arguments exit with status 2 so that typos in CI fail loudly.

mod asm_audit;
mod bench;
mod ct_check;
mod ctgrind;
mod interop;
mod sbom;

use std::env;
use std::process::ExitCode;

const USAGE: &str = "\
Usage: cargo run --release -p xtask -- <command> [options]

Commands:
  asm-audit [--target <triple>]  Release assembly audit: no hardware division instructions in the
                                 Layer 1 crates and surviving zero stores in quantaegis-core
                                 zeroize_* routines (default target: host)
  interop [--strict]             Live ML-KEM / ML-DSA interop against Go's standard library
  ct-check                       dudect-style constant-time timing check (10 experiments)
  ctgrind                        Valgrind Memcheck taint-tracking CT check (run under valgrind)
  bench                          Release benchmarks (alongside Go when available)
  sbom [--release-dir <dir>]     Supply-chain gates, CycloneDX SBOM, THIRD_PARTY_NOTICES.txt
       [--release-out <dir>]     and (with --release-dir) per-artifact SBOMs & SHA-256/SHA3-256 sums
  all [--strict]                 asm-audit (host), interop, ct-check, bench and sbom
  help                           Print this message

Environment:
  QUANTAEGIS_CT_SAMPLES=<n>      ct-check timing samples per class (default 100000, minimum 100)
  QUANTAEGIS_INTEROP_STRICT=1    interop: treat every SKIP as a failure (same as --strict)";

/// Options accepted after the subcommand.
#[derive(Default)]
struct Options {
    target: Option<String>,
    strict: bool,
    release_dir: Option<String>,
    release_out: Option<String>,
}

fn parse_options(cmd: &str, args: &[String]) -> Result<Options, String> {
    let mut opts = Options::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match (cmd, arg.as_str()) {
            ("asm-audit", "--target") => {
                let triple = iter
                    .next()
                    .ok_or_else(|| String::from("`--target` requires a target triple"))?;
                opts.target = Some(triple.clone());
            }
            ("interop" | "all", "--strict") => opts.strict = true,
            ("asm-audit", flag) => {
                let triple = flag
                    .strip_prefix("--target=")
                    .ok_or_else(|| format!("unexpected argument `{arg}` for `{cmd}`"))?;
                opts.target = Some(triple.to_owned());
            }
            ("sbom", "--release-dir") => {
                let dir = iter
                    .next()
                    .ok_or_else(|| String::from("`--release-dir` requires a directory path"))?;
                opts.release_dir = Some(dir.clone());
            }
            ("sbom", "--release-out") => {
                let dir = iter
                    .next()
                    .ok_or_else(|| String::from("`--release-out` requires a directory path"))?;
                opts.release_out = Some(dir.clone());
            }
            ("sbom", flag) => {
                if let Some(dir) = flag.strip_prefix("--release-dir=") {
                    opts.release_dir = Some(dir.to_owned());
                } else if let Some(dir) = flag.strip_prefix("--release-out=") {
                    opts.release_out = Some(dir.to_owned());
                } else {
                    return Err(format!("unexpected argument `{arg}` for `{cmd}`"));
                }
            }
            _ => return Err(format!("unexpected argument `{arg}` for `{cmd}`")),
        }
    }
    if opts.target.as_deref() == Some("") {
        return Err(String::from("`--target` requires a target triple"));
    }
    if opts.release_dir.as_deref() == Some("") {
        return Err(String::from("`--release-dir` requires a directory path"));
    }
    if opts.release_out.as_deref() == Some("") {
        return Err(String::from("`--release-out` requires a directory path"));
    }
    if opts.release_out.is_some() && opts.release_dir.is_none() {
        return Err(String::from("`--release-out` requires `--release-dir`"));
    }
    Ok(opts)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("error: missing command\n\n{USAGE}");
        return ExitCode::from(2);
    };

    let cmd = cmd.as_str();
    if matches!(cmd, "help" | "-h" | "--help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if !matches!(
        cmd,
        "asm-audit" | "interop" | "ct-check" | "ctgrind" | "bench" | "sbom" | "all"
    ) {
        eprintln!("error: unknown command `{cmd}`\n\n{USAGE}");
        return ExitCode::from(2);
    }
    let opts = match parse_options(cmd, rest) {
        Ok(opts) => opts,
        Err(msg) => {
            eprintln!("error: {msg}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    let res = match cmd {
        "asm-audit" => asm_audit::run(opts.target.as_deref()),
        "interop" => interop::run(opts.strict),
        "ct-check" => ct_check::run(),
        "ctgrind" => ctgrind::run(),
        "bench" => bench::run(),
        "sbom" => sbom::run(opts.release_dir.as_deref(), opts.release_out.as_deref()),
        _ => asm_audit::run(None)
            .and_then(|()| interop::run(opts.strict))
            .and_then(|()| ct_check::run())
            .and_then(|()| bench::run())
            .and_then(|()| sbom::run(None, None)),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("\n[FAIL] {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_options;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn options_are_parsed_per_command() {
        let opts = parse_options("asm-audit", &args(&["--target", "wasm32-unknown-unknown"]))
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(opts.target.as_deref(), Some("wasm32-unknown-unknown"));
        let opts = parse_options("asm-audit", &args(&["--target=thumbv7em-none-eabihf"]))
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(opts.target.as_deref(), Some("thumbv7em-none-eabihf"));
        let opts =
            parse_options("interop", &args(&["--strict"])).unwrap_or_else(|e| unreachable!("{e}"));
        assert!(opts.strict);
    }

    #[test]
    fn unexpected_arguments_are_rejected() {
        assert!(parse_options("asm-audit", &args(&["--target"])).is_err());
        assert!(parse_options("asm-audit", &args(&["--target="])).is_err());
        assert!(parse_options("asm-audit", &args(&["--strict"])).is_err());
        assert!(parse_options("interop", &args(&["--target", "x"])).is_err());
        assert!(parse_options("sbom", &args(&["--verbose"])).is_err());
        assert!(parse_options("ct-check", &args(&["10"])).is_err());
    }
}
