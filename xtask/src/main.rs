//! Verification & hardening automation CLI (`cargo run --release -p xtask -- <cmd>`).
//!
//! Subcommands:
//! - `asm-audit [--target <triple>]`: Audits release assembly of all Layer 1 primitives
//!   (`quantaegis-sha3`, `quantaegis-ml-kem`, `quantaegis-ml-dsa`, `quantaegis-slh-dsa`,
//!   `quantaegis-core`: zero hardware division instructions), verifies that every `quantaegis-core`
//!   `zeroize_*` routine stores zero to non-stack memory, and verifies pre-link cross-crate Fat-LTO
//!   caller-side zeroization retention (`#![no_std]` normal/error-branch probes plus `quantaegis-ffi`
//!   `staticlib` / `quantaegis-wasm` `cdylib` assemblies).
//! - `interop [--strict]`: Runs live bidirectional ML-KEM-768/1024 and ML-DSA-44/65/87 interop tests
//!   against Go's official standard library (`crypto/mlkem` and `crypto/mldsa`). In strict mode
//!   (`--strict` or `QUANTAEGIS_INTEROP_STRICT=1`) every SKIP is a failure.
//! - `interop --backend openssl`: Exchanges DER/PEM keys with OpenSSL 3.5+ and tests
//!   bidirectional ML-KEM, ML-DSA, and SLH-DSA-SHAKE operations.
//! - `interop --backend bouncycastle`: Tests RFC 10073 composite signatures with Bouncy Castle.
//! - `ct-check`: Executes `dudect`-style interleaved Welch's t-test statistical timing leakage
//!   checks on ML-KEM-768 decapsulation and constant-time primitives
//!   (`QUANTAEGIS_CT_SAMPLES` samples per class, default 100,000).
//! - `bench`: Measures release latency/throughput for ML-KEM-512/768/1024, ML-DSA-44/65/87,
//!   workspace signing, SDK envelopes and SHA-3/SHAKE. Includes Go timings when available.
//! - `sbom`: Verifies Layer 1 zero-external-dependency & SPDX license/source supply-chain gates
//!   and emits a reproducible `CycloneDX` 1.5 JSON SBOM (`target/sbom/quantaegis-workspace.cdx.json`).
//! - `all [--strict]`: Runs `asm-audit` (host), `interop`, `ct-check`, `bench`, and `sbom`.
//!
//! Unknown subcommands and arguments exit with status 2 so that typos in CI fail loudly.

mod asm_audit;
mod bench;
mod ct_check;
mod ctgrind;
mod fips_seal;
mod interop;
mod sbom;

use std::env;
use std::process::ExitCode;

const USAGE: &str = "\
Usage: cargo run --release -p xtask -- <command> [options]

Commands:
  asm-audit [--target <triple>]  Release assembly audit: no hardware division instructions in the
                                 Layer 1 crates, surviving zero stores in quantaegis-core
                                 zeroize_* routines, and cross-crate Fat-LTO caller-side
                                 zeroization retention (default target: host)
  interop [--backend go|openssl|bouncycastle] [--strict]
                                 Live interop against Go (default), OpenSSL or Bouncy Castle
  ct-check                       dudect-style constant-time timing check (10 experiments)
  ctgrind                        Valgrind Memcheck taint-tracking CT check (run under valgrind)
  bench                          Release benchmarks (alongside Go when available)
  sbom [--release-dir <dir>]     Supply-chain gates, CycloneDX SBOM, THIRD_PARTY_NOTICES.txt
       [--release-out <dir>]     and (with --release-dir) per-artifact SBOMs & SHA-256/SHA3-256 sums
  fips-seal <path>               Seal or verify an x86_64 ELF libquantaegis_fips.so artifact
       [--out <path>]            Write sealed output to a separate path (default: atomic replace)
       [--verify-only]           Verify existing HMAC-SHA-256 seal without modifying the file
       [--require-production]    Reject dev-os-getrandom non-submission builds (flags != 0)
  fips-verify <path>             Verify sealed ELF layout, HMAC-SHA-256, 26-symbol .dynsym allowlist,
       [--production]            DT_NEEDED (0 OpenSSL), and Cargo --target all graph (0 external / 0 hazmat)
       [--skip-cargo-tree]       Skip `cargo tree` check (inspect only the ELF artifact)
  all [--strict]                 asm-audit (host), interop, ct-check, bench and sbom
  help                           Print this message

Environment:
  QUANTAEGIS_CT_SAMPLES=<n>      ct-check timing samples per class (default 100000, minimum 100)
  QUANTAEGIS_INTEROP_STRICT=1    interop: treat every SKIP as a failure (same as --strict)
  QUANTAEGIS_OPENSSL=<path>      interop: alternate OpenSSL executable (default: openssl on PATH)
  QUANTAEGIS_BCPROV_JAR=<path>   interop: required bcprov-jdk18on jar for the Bouncy Castle backend";

/// Options accepted after the subcommand.
#[allow(clippy::struct_excessive_bools)]
#[derive(Default)]
struct Options {
    target: Option<String>,
    strict: bool,
    interop_backend: interop::Backend,
    release_dir: Option<String>,
    release_out: Option<String>,
    fips_path: Option<String>,
    fips_out: Option<String>,
    verify_only: bool,
    require_production: bool,
    skip_cargo_tree: bool,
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
            ("interop", "--backend") => {
                opts.interop_backend = interop::Backend::parse(iter.next().map(String::as_str))?;
            }
            ("interop", flag) if flag.starts_with("--backend=") => {
                opts.interop_backend = interop::Backend::parse(flag.strip_prefix("--backend="))?;
            }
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
            ("fips-seal", "--out") => {
                let out = iter
                    .next()
                    .ok_or_else(|| String::from("`--out` requires an output path"))?;
                if out.starts_with('-') {
                    return Err(format!(
                        "`--out` requires an output path, got flag `{out}` (use `--out=<path>` for dash-prefixed names)"
                    ));
                }
                opts.fips_out = Some(out.clone());
            }
            ("fips-seal", "--verify-only") => opts.verify_only = true,
            ("fips-seal", "--require-production") | ("fips-verify", "--production") => {
                opts.require_production = true;
            }
            ("fips-verify", "--skip-cargo-tree") => opts.skip_cargo_tree = true,
            ("fips-seal" | "fips-verify", flag) => {
                if cmd == "fips-seal"
                    && let Some(out) = flag.strip_prefix("--out=")
                {
                    opts.fips_out = Some(out.to_owned());
                } else if !flag.starts_with('-') && opts.fips_path.is_none() {
                    opts.fips_path = Some(flag.to_owned());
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
    if opts.fips_out.as_deref() == Some("") {
        return Err(String::from("`--out` requires an output path"));
    }
    if opts.verify_only && opts.fips_out.is_some() {
        return Err(String::from(
            "`--verify-only` cannot be combined with `--out`",
        ));
    }
    if matches!(cmd, "fips-seal" | "fips-verify") && opts.fips_path.is_none() {
        return Err(format!(
            "`{cmd}` requires a path to `libquantaegis_fips.so`"
        ));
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
        "asm-audit"
            | "interop"
            | "ct-check"
            | "ctgrind"
            | "bench"
            | "sbom"
            | "fips-seal"
            | "fips-verify"
            | "all"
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
        "interop" => interop::run(opts.interop_backend, opts.strict),
        "ct-check" => ct_check::run(),
        "ctgrind" => ctgrind::run(),
        "bench" => bench::run(),
        "sbom" => sbom::run(opts.release_dir.as_deref(), opts.release_out.as_deref()),
        "fips-seal" => fips_seal::run_seal(
            opts.fips_path.as_deref().unwrap_or_default(),
            opts.fips_out.as_deref(),
            opts.verify_only,
            opts.require_production,
        ),
        "fips-verify" => fips_seal::run_verify(
            opts.fips_path.as_deref().unwrap_or_default(),
            opts.require_production,
            opts.skip_cargo_tree,
        ),
        _ => asm_audit::run(None)
            .and_then(|()| interop::run(interop::Backend::Go, opts.strict))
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
        let opts = parse_options("interop", &args(&["--backend", "openssl", "--strict"]))
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(opts.interop_backend, super::interop::Backend::OpenSsl);
        assert!(opts.strict);
        let opts = parse_options("interop", &args(&["--backend=bouncycastle"]))
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(opts.interop_backend, super::interop::Backend::BouncyCastle);
        let opts = parse_options(
            "fips-seal",
            &args(&[
                "libquantaegis_fips.so",
                "--out",
                "sealed.so",
                "--require-production",
            ]),
        )
        .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(opts.fips_path.as_deref(), Some("libquantaegis_fips.so"));
        assert_eq!(opts.fips_out.as_deref(), Some("sealed.so"));
        assert!(opts.require_production);
        let opts = parse_options(
            "fips-verify",
            &args(&["libquantaegis_fips.so", "--production", "--skip-cargo-tree"]),
        )
        .unwrap_or_else(|e| unreachable!("{e}"));
        assert!(opts.require_production);
        assert!(opts.skip_cargo_tree);
    }

    #[test]
    fn unexpected_arguments_are_rejected() {
        assert!(parse_options("asm-audit", &args(&["--target"])).is_err());
        assert!(parse_options("asm-audit", &args(&["--target="])).is_err());
        assert!(parse_options("asm-audit", &args(&["--strict"])).is_err());
        assert!(parse_options("interop", &args(&["--target", "x"])).is_err());
        assert!(parse_options("interop", &args(&["--backend"])).is_err());
        assert!(parse_options("interop", &args(&["--backend", "unknown"])).is_err());
        assert!(parse_options("interop", &args(&["--backend="])).is_err());
        assert!(parse_options("sbom", &args(&["--verbose"])).is_err());
        assert!(parse_options("ct-check", &args(&["10"])).is_err());
        assert!(parse_options("fips-seal", &args(&[])).is_err());
        assert!(
            parse_options(
                "fips-seal",
                &args(&["a.so", "--verify-only", "--out", "b.so"])
            )
            .is_err()
        );
        assert!(parse_options("fips-verify", &args(&[])).is_err());
    }
}
