//! Verification, hardening & Stage 3 pre-audit automation CLI (`cargo run --release -p xtask -- <cmd>`).
//!
//! Subcommands:
//! - `asm-audit`: Audits release assembly of all Layer 1 primitives (`quantaegis-sha3`, `quantaegis-ml-kem`,
//!   `quantaegis-ml-dsa`, `quantaegis-slh-dsa`: zero hardware division instructions) and `quantaegis-core`
//!   (verifies zeroization stores survive LLVM dead-store elimination).
//! - `interop`: Runs live bidirectional ML-KEM-768/1024 and ML-DSA-44/65/87 interop tests
//!   against Go's official standard library (`crypto/mlkem` and `crypto/mldsa`).
//! - `ct-check`: Executes `dudect`-style interleaved Welch's t-test statistical timing leakage
//!   checks on ML-KEM-768 decapsulation and constant-time primitives.
//! - `bench`: Measures release latency/throughput for ML-KEM-512/768/1024, ML-DSA-44/65/87,
//!   and SHA-3/SHAKE, alongside Go stdlib on the same machine when Go is available.
//! - `sbom`: Verifies Layer 1 zero-external-dependency & SPDX license/source supply-chain gates
//!   and emits a reproducible `CycloneDX` 1.5 JSON SBOM (`target/sbom/quantaegis-workspace.cdx.json`).
//! - `all`: Runs `asm-audit`, `interop`, `ct-check`, `bench`, and `sbom`.

mod asm_audit;
mod bench;
mod ct_check;
mod interop;
mod sbom;

use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let cmd = env::args().nth(1).unwrap_or_else(|| String::from("help"));

    let res = match cmd.as_str() {
        "asm-audit" => asm_audit::run(),
        "interop" => interop::run(),
        "ct-check" => ct_check::run(),
        "bench" => bench::run(),
        "sbom" => sbom::run(),
        "all" => asm_audit::run()
            .and_then(|()| interop::run())
            .and_then(|()| ct_check::run())
            .and_then(|()| bench::run())
            .and_then(|()| sbom::run()),
        _ => {
            println!(
                "Usage: cargo run --release -p xtask -- <asm-audit|interop|ct-check|bench|sbom|all>"
            );
            Ok(())
        }
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("\n[FAIL] {msg}");
            ExitCode::FAILURE
        }
    }
}
