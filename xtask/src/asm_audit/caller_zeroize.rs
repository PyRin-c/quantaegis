//! Cross-crate Fat-LTO caller-side zeroization audit.
//!
//! Complements the per-function `zeroize_*` audit in [`super::zero_store`] by compiling real
//! cross-crate Fat-LTO (`-C lto=fat -C codegen-units=1`, `opt-level = 3`) pre-link assembly
//! (`--emit=asm`) where LLVM observes both `quantaegis_core::zeroize::zeroize_*` and its callers
//! in the same module:
//!
//! 1. **Bare-metal `#![no_std]` Fat-LTO probe** (runs on all targets, including `thumbv7em` and
//!    `wasm32`, using zero external dependencies):
//!    - Verifies every surviving `quantaegis_core::zeroize::zeroize_*` callee in the merged LTO
//!      module still emits a real non-stack zero store.
//!    - Verifies `SecretBytes<32>` normal-exit drop calls `zeroize_bytes` with exact length `32`
//!      on an entry-reachable path.
//!    - Verifies every reachable non-trap return path (normal and early-return error paths) of
//!      `qa_probe_secret_drop_error_branch` and `qa_probe_ml_kem_768_decaps` executes an
//!      unconditional `zeroize_bytes` call with exact length `32`, failing closed on any
//!      unrecognized or indirect control-flow transfer.
//!    - Compiles a negative control using plain `buf.fill(0)` (without `zeroize_bytes`) and
//!      verifies our audit rejects it (0 `zeroize_*` calls).
//! 2. **Shipped-crate Fat-LTO assembly audit** (`quantaegis-ffi` compiled as `staticlib` on
//!    `x86_64` / `aarch64` so cross-targets need no C cross-linker, and `quantaegis-wasm`
//!    compiled as `cdylib` on `wasm32-unknown-unknown`):
//!    - Verifies every surviving `quantaegis_core::zeroize::zeroize_*` callee in the LTO module
//!      still stores zero to non-stack memory.
//!    - Builds the intra-module LTO call graph (restricting matches to symbols defined in the
//!      module) and checks that audited exported entry points reach a verified `zeroize_*`
//!      routine (plus direct non-stack zero-store verification for `quantaegis_zeroize`).
//!    - Verifies entry-reachable (non-unwind-only) `zeroize_bytes(len=32)` calls in exported
//!      ML-KEM (`512`/`768`/`1024`) and native `X-Wing` decapsulation entry points.
//!
//! # Scope and Limitations
//!
//! - This inspects pre-link Fat-LTO assembly (`-C lto=fat`), which is distinct from default
//!   ThinLTO-linked release distributions and downstream Cargo/sdist rebuilds on untested
//!   compilers.
//! - The scanner checks call retention, exact constant length arguments, and (on the two
//!   branching `no_std` probes) all-return-path CFG coverage. It does **not** prove pointer
//!   aliasing (that the destination address equals a specific secret buffer after its final use)
//!   or eliminate register/stack-move copies or skipped drops on `abort`/`mem::forget`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::{
    ARM_CONDITION_CODES, Arch, AsmFunction, Flavor, Instruction, ParsedAsm,
    decode_mangled_segments, parse_asm, split_operands, zero_store,
};

/// Exported C ABI functions audited in `quantaegis-ffi` (`--crate-type staticlib -C lto=fat`).
const FFI_EXPORTED_CALLERS: &[&str] = &[
    "quantaegis_ml_kem_512_keygen",
    "quantaegis_ml_kem_512_encaps",
    "quantaegis_ml_kem_512_decaps",
    "quantaegis_ml_kem_768_keygen",
    "quantaegis_ml_kem_768_encaps",
    "quantaegis_ml_kem_768_decaps",
    "quantaegis_ml_kem_1024_keygen",
    "quantaegis_ml_kem_1024_encaps",
    "quantaegis_ml_kem_1024_decaps",
    "quantaegis_xwing_keygen",
    "quantaegis_xwing_encaps",
    "quantaegis_xwing_decaps",
    "quantaegis_ml_dsa_44_keygen",
    "quantaegis_ml_dsa_44_sign",
    "quantaegis_ml_dsa_65_keygen",
    "quantaegis_ml_dsa_65_sign",
    "quantaegis_ml_dsa_87_keygen",
    "quantaegis_ml_dsa_87_sign",
    "quantaegis_mldsa65_ed25519_keygen",
    "quantaegis_mldsa65_ed25519_sign",
    "quantaegis_slh_dsa_shake_128f_keygen",
    "quantaegis_slh_dsa_shake_128f_sign",
    "quantaegis_sha3_256",
    "quantaegis_shake256",
];

/// Exported C ABI functions that perform direct non-stack zero stores rather than calling
/// `quantaegis_core::zeroize::*` (e.g., write-only uninitialized C pointer zeroization).
const FFI_DIRECT_ZERO_STORES: &[&str] = &["quantaegis_zeroize"];

/// Exported C ABI decapsulation symbols checked for an entry-reachable 32-byte `zeroize_bytes` call.
const FFI_EXACT_LEN_CHECKS: &[(&str, &str, u64)] = &[
    ("quantaegis_ml_kem_512_decaps", "zeroize_bytes", 32),
    ("quantaegis_ml_kem_768_decaps", "zeroize_bytes", 32),
    ("quantaegis_ml_kem_1024_decaps", "zeroize_bytes", 32),
    ("quantaegis_xwing_decaps", "zeroize_bytes", 32),
];

/// Exported WebAssembly functions audited in `quantaegis-wasm` (`--crate-type cdylib -C lto=fat`).
const WASM_EXPORTED_CALLERS: &[&str] = &[
    "quantaegis_wasm_ml_kem_512_keygen",
    "quantaegis_wasm_ml_kem_512_encaps",
    "quantaegis_wasm_ml_kem_512_decaps",
    "quantaegis_wasm_ml_kem_768_keygen",
    "quantaegis_wasm_ml_kem_768_encaps",
    "quantaegis_wasm_ml_kem_768_decaps",
    "quantaegis_wasm_ml_kem_1024_keygen",
    "quantaegis_wasm_ml_kem_1024_encaps",
    "quantaegis_wasm_ml_kem_1024_decaps",
    "quantaegis_wasm_xwing_keygen",
    "quantaegis_wasm_xwing_encaps",
    "quantaegis_wasm_xwing_decaps",
    "quantaegis_wasm_ml_dsa_44_keygen",
    "quantaegis_wasm_ml_dsa_44_sign",
    "quantaegis_wasm_ml_dsa_65_keygen",
    "quantaegis_wasm_ml_dsa_65_sign",
    "quantaegis_wasm_ml_dsa_87_keygen",
    "quantaegis_wasm_ml_dsa_87_sign",
    "quantaegis_wasm_mldsa65_ed25519_keygen",
    "quantaegis_wasm_mldsa65_ed25519_sign",
    "quantaegis_wasm_slh_dsa_shake_128f_keygen",
    "quantaegis_wasm_slh_dsa_shake_128f_sign",
    "quantaegis_wasm_envelope_seal",
    "quantaegis_wasm_envelope_open",
    "quantaegis_wasm_agile_kem_keygen",
    "quantaegis_wasm_agile_kem_encaps",
    "quantaegis_wasm_agile_kem_decaps",
    "quantaegis_wasm_sha3_256",
    "quantaegis_wasm_shake256",
    "quantaegis_wasm_scrub_stack",
    "quantaegis_wasm_zeroize_free",
];

/// Exported Wasm decapsulation symbols checked for an entry-reachable 32-byte `zeroize_bytes` call.
/// (`quantaegis_wasm_xwing_decaps` delegates its wipe through `XWing::decaps_bytes` and is covered
/// by call-graph reachability above rather than a direct length check.)
const WASM_EXACT_LEN_CHECKS: &[(&str, &str, u64)] = &[
    ("quantaegis_wasm_ml_kem_512_decaps", "zeroize_bytes", 32),
    ("quantaegis_wasm_ml_kem_768_decaps", "zeroize_bytes", 32),
    ("quantaegis_wasm_ml_kem_1024_decaps", "zeroize_bytes", 32),
];

/// Source template for the `#![no_std]` cross-crate Fat-LTO probe compiled in `target/asm-audit/`.
const LTO_PROBE_SOURCE: &str = r#"#![no_std]

use core::panic::PanicInfo;
use quantaegis_core::{SecretBytes, SharedSecret};
use quantaegis_ml_kem::ml_kem_768::{CT_LEN, DK_LEN, MlKem768};
use quantaegis_sha3::Sha3_256;

#[panic_handler]
fn panic_handler(_info: &PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn qa_probe_secret_drop_normal(seed: &[u8; 32], out: &mut [u8; 32]) {
    let mut secret = SecretBytes::new(*seed);
    secret.expose_secret_mut()[0] ^= 0x5A;
    *out = Sha3_256::digest(secret.expose_secret());
}

#[unsafe(no_mangle)]
pub extern "C" fn qa_probe_secret_drop_error_branch(
    seed: &[u8; 32],
    flag: u8,
    out: &mut [u8; 32],
) -> u8 {
    let mut secret = SecretBytes::new(*seed);
    secret.expose_secret_mut()[0] ^= 0xA5;
    if flag == 0 {
        return 1;
    }
    *out = Sha3_256::digest(secret.expose_secret());
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn qa_probe_ml_kem_768_decaps(
    dk: &[u8; DK_LEN],
    ct: &[u8; CT_LEN],
    out: &mut [u8; 32],
) -> u8 {
    let mut ss = SharedSecret::new([0u8; 32]);
    if MlKem768::decaps_bytes_into(dk, ct, &mut ss).is_err() {
        return 1;
    }
    *out = *ss.expose_secret();
    0
}

#[inline(never)]
fn qa_unprotected_fill_zero(buf: &mut [u8]) {
    buf.fill(0);
}

#[unsafe(no_mangle)]
pub extern "C" fn qa_probe_dse_control_plain_fill(seed: &[u8; 32], out: &mut [u8; 32]) {
    let mut buf = *seed;
    buf[0] ^= 0x5A;
    *out = Sha3_256::digest(&buf);
    qa_unprotected_fill_zero(&mut buf);
}
"#;

/// Runs both the `#![no_std]` cross-crate Fat-LTO probe (all targets) and the Fat-LTO assembly
/// audit of `quantaegis-ffi` (`staticlib` on `x86_64`/`aarch64`, avoiding cross-linker
/// dependencies) or `quantaegis-wasm` (`cdylib` on `wasm32`).
pub(super) fn run_all(
    flavor: Flavor,
    triple: &str,
    target: Option<&str>,
    target_dir: &Path,
) -> Result<(), String> {
    let mut errors = Vec::new();

    if let Err(e) = run_nostd_lto_probe(flavor, triple, target, target_dir) {
        println!("  [FAIL] {e}");
        errors.push(e);
    }

    match flavor.arch {
        Arch::X86_64 | Arch::AArch64 => {
            if let Err(e) = run_shipped_crate_audit(
                "quantaegis-ffi",
                "staticlib",
                FFI_EXPORTED_CALLERS,
                FFI_DIRECT_ZERO_STORES,
                FFI_EXACT_LEN_CHECKS,
                flavor,
                target,
                target_dir,
            ) {
                println!("  [FAIL] {e}");
                errors.push(e);
            }
        }
        Arch::Wasm => {
            if let Err(e) = run_shipped_crate_audit(
                "quantaegis-wasm",
                "cdylib",
                WASM_EXPORTED_CALLERS,
                &[],
                WASM_EXACT_LEN_CHECKS,
                flavor,
                target,
                target_dir,
            ) {
                println!("  [FAIL] {e}");
                errors.push(e);
            }
        }
        Arch::Arm | Arch::RiscV => {}
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "caller-side Fat-LTO zeroization audit ({triple}) failed with {} error(s)",
            errors.len()
        ))
    }
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

fn toml_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn write_nostd_probe(probe_dir: &Path) -> Result<PathBuf, String> {
    let src_dir = probe_dir.join("src");
    fs::create_dir_all(&src_dir)
        .map_err(|e| format!("failed to create {}: {e}", src_dir.display()))?;

    let root = workspace_root();
    let core_path = toml_path(&root.join("crates/quantaegis-core"));
    let sha3_path = toml_path(&root.join("crates/quantaegis-sha3"));
    let mlkem_path = toml_path(&root.join("crates/quantaegis-ml-kem"));

    let cargo_toml = format!(
        r#"[package]
name = "quantaegis-lto-probe"
version = "0.0.0"
edition = "2024"
publish = false

[workspace]

[lib]
crate-type = ["staticlib"]

[dependencies]
quantaegis-core = {{ path = "{core_path}", default-features = false }}
quantaegis-sha3 = {{ path = "{sha3_path}", default-features = false }}
quantaegis-ml-kem = {{ path = "{mlkem_path}", default-features = false }}

[profile.release]
opt-level = 3
lto = "fat"
codegen-units = 1
panic = "abort"
"#
    );

    let manifest_path = probe_dir.join("Cargo.toml");
    fs::write(&manifest_path, cargo_toml)
        .map_err(|e| format!("failed to write {}: {e}", manifest_path.display()))?;
    fs::write(src_dir.join("lib.rs"), LTO_PROBE_SOURCE)
        .map_err(|e| format!("failed to write probe src/lib.rs: {e}"))?;
    Ok(manifest_path)
}

#[derive(Clone, Copy)]
enum ManifestOrPkg<'a> {
    Manifest(&'a Path),
    WorkspacePkg(&'a str),
}

fn emit_fat_lto_asm(
    manifest_or_pkg: ManifestOrPkg<'_>,
    crate_type: &str,
    asm_path: &Path,
    target_dir: &Path,
    target: Option<&str>,
) -> Result<(), String> {
    fs::create_dir_all(target_dir)
        .map_err(|e| format!("failed to create {}: {e}", target_dir.display()))?;
    if asm_path.exists() {
        fs::remove_file(asm_path)
            .map_err(|e| format!("failed to remove stale {}: {e}", asm_path.display()))?;
    }

    let abs_asm_path = if asm_path.is_absolute() {
        asm_path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("failed to get current directory: {e}"))?
            .join(asm_path)
    };
    let emit_arg = format!("--emit=asm={}", abs_asm_path.display());

    let mut cmd = Command::new("cargo");
    cmd.args(["rustc", "--release"]);
    match manifest_or_pkg {
        ManifestOrPkg::Manifest(manifest) => {
            cmd.arg("--offline")
                .arg("--manifest-path")
                .arg(manifest)
                .args(["--lib", "--crate-type", crate_type]);
        }
        ManifestOrPkg::WorkspacePkg(pkg) => {
            cmd.args(["--locked", "-p", pkg, "--lib", "--crate-type", crate_type]);
        }
    }
    if let Some(triple) = target {
        cmd.args(["--target", triple]);
    }
    let status = cmd
        .args(["--", "-C", "lto=fat", "-C", "codegen-units=1", &emit_arg])
        .env("CARGO_TARGET_DIR", target_dir)
        .status()
        .map_err(|e| format!("failed to spawn cargo rustc for Fat-LTO audit: {e}"))?;

    if !status.success() {
        return Err(format!(
            "Fat-LTO assembly emission failed for {}",
            asm_path.display()
        ));
    }
    if !asm_path.is_file() {
        return Err(format!(
            "expected Fat-LTO assembly {} was not produced",
            asm_path.display()
        ));
    }
    Ok(())
}

fn run_nostd_lto_probe(
    flavor: Flavor,
    triple: &str,
    target: Option<&str>,
    target_dir: &Path,
) -> Result<(), String> {
    let probe_dir = target_dir.join("lto-probe");
    let manifest = write_nostd_probe(&probe_dir)?;
    let asm_path = target_dir.join("quantaegis_lto_probe_fat.s");
    let probe_target_dir = target_dir.join("lto-probe-target");
    emit_fat_lto_asm(
        ManifestOrPkg::Manifest(&manifest),
        "staticlib",
        &asm_path,
        &probe_target_dir,
        target,
    )?;

    let text = fs::read_to_string(&asm_path)
        .map_err(|e| format!("failed to read {}: {e}", asm_path.display()))?;
    let asm = parse_asm(&text, flavor)?;

    let report = audit_probe_assembly(&text, &asm, flavor)?;
    println!(
        "  [PASS] no_std Fat-LTO pre-link probe ({triple}): {}/{} LTO zeroize_* callees store zero; normal drop (len=32), error-branch drop ({} verified exit site(s), len=32), and ML-KEM-768 decaps ({} verified exit site(s), len=32 + transitive bytes/u16s/u64s) survived; plain-fill control has 0 zeroize_* calls ({})",
        report.verified_callees.len(),
        report.verified_callees.len(),
        report.error_branch_exits,
        report.ml_kem_exits,
        if report.control_helper_absent {
            "unprotected helper absent/not called"
        } else {
            "unprotected helper retained"
        },
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_shipped_crate_audit(
    pkg: &str,
    crate_type: &str,
    required_exports: &[&str],
    direct_zero_stores: &[&str],
    exact_len_checks: &[(&str, &str, u64)],
    flavor: Flavor,
    target: Option<&str>,
    target_dir: &Path,
) -> Result<(), String> {
    let prefix = pkg.replace('-', "_");
    let asm_path = target_dir.join(format!("{prefix}_fat_lto.s"));
    let lto_target_dir = target_dir.join(format!("{prefix}-lto-target"));
    emit_fat_lto_asm(
        ManifestOrPkg::WorkspacePkg(pkg),
        crate_type,
        &asm_path,
        &lto_target_dir,
        target,
    )?;

    let text = fs::read_to_string(&asm_path)
        .map_err(|e| format!("failed to read {}: {e}", asm_path.display()))?;
    let asm = parse_asm(&text, flavor)?;

    let report = audit_shipped_assembly(
        &text,
        &asm,
        flavor,
        required_exports,
        direct_zero_stores,
        exact_len_checks,
    )?;
    println!(
        "  [PASS] {pkg} Fat-LTO {crate_type} pre-link .s ({}): {}/{} LTO zeroize_* callees store zero; {}/{} exported callers reach verified zeroize_* (+{}/{} direct zero-store exports); {}/{} entry-reachable decaps call-length arguments verified",
        asm_path.display(),
        report.callees.len(),
        report.callees.len(),
        report.callers,
        required_exports.len(),
        report.direct_stores,
        direct_zero_stores.len(),
        report.exact_lens,
        exact_len_checks.len(),
    );
    Ok(())
}

#[derive(Debug)]
struct ProbeReport {
    verified_callees: BTreeSet<String>,
    error_branch_exits: usize,
    ml_kem_exits: usize,
    control_helper_absent: bool,
}

#[derive(Debug)]
struct ShippedReport {
    callees: BTreeSet<String>,
    callers: usize,
    direct_stores: usize,
    exact_lens: usize,
}

/// Checks the Fat-LTO `#![no_std]` probe assembly (pure function for unit testing).
fn audit_probe_assembly(
    text: &str,
    asm: &ParsedAsm,
    flavor: Flavor,
) -> Result<ProbeReport, String> {
    let verified = verify_zeroize_callees(
        asm,
        flavor,
        &["zeroize_bytes", "zeroize_u16s", "zeroize_u64s"],
    )?;
    let graph = build_call_graph(asm, flavor);

    // 1. Normal SecretBytes<32> drop must execute an entry-reachable zeroize_bytes(len=32).
    verify_entry_reachable_zeroize_len(
        text,
        flavor,
        "qa_probe_secret_drop_normal",
        "zeroize_bytes",
        32,
    )?;

    // 2. Branching SecretBytes<32> drop must wipe len=32 on EVERY reachable non-trap return path.
    let error_branch_exits = verify_all_return_paths_zeroize_len(
        text,
        flavor,
        "qa_probe_secret_drop_error_branch",
        "zeroize_bytes",
        32,
    )?;

    // 3. ML-KEM-768 decaps must wipe SharedSecret(len=32) on EVERY reachable non-trap return path
    // AND transitively reach verified zeroize_bytes, zeroize_u16s, and zeroize_u64s in the module.
    let ml_kem_exits = verify_all_return_paths_zeroize_len(
        text,
        flavor,
        "qa_probe_ml_kem_768_decaps",
        "zeroize_bytes",
        32,
    )?;
    let ml_kem_fn = find_exported_fn(asm, flavor, "qa_probe_ml_kem_768_decaps")
        .ok_or_else(|| String::from("missing `qa_probe_ml_kem_768_decaps` in Fat-LTO probe"))?;
    let reached = reachable_zeroize_routines(&ml_kem_fn.name, &graph, &verified);
    for required in ["zeroize_bytes", "zeroize_u16s", "zeroize_u64s"] {
        if !reached.contains(required) {
            return Err(format!(
                "`qa_probe_ml_kem_768_decaps` does not transitively reach verified `{required}` in Fat-LTO module (reached: {reached:?})"
            ));
        }
    }

    // 4. Negative control: plain `buf.fill(0)` must NOT call any `quantaegis_core::zeroize::*`.
    let control_fn =
        find_exported_fn(asm, flavor, "qa_probe_dse_control_plain_fill").ok_or_else(|| {
            String::from("missing `qa_probe_dse_control_plain_fill` in Fat-LTO probe")
        })?;
    let control_zeroize = direct_zeroize_calls(control_fn, flavor);
    if !control_zeroize.is_empty() {
        return Err(format!(
            "negative control `qa_probe_dse_control_plain_fill` unexpectedly called zeroize_* routines: {control_zeroize:?}"
        ));
    }
    let control_helper_absent = !asm
        .functions
        .iter()
        .any(|f| f.name.contains("qa_unprotected_fill_zero"))
        || !direct_call_targets(control_fn, flavor)
            .iter()
            .any(|t| t.contains("qa_unprotected_fill_zero"));

    Ok(ProbeReport {
        verified_callees: verified.values().cloned().collect(),
        error_branch_exits,
        ml_kem_exits,
        control_helper_absent,
    })
}

/// Audits a Fat-LTO `quantaegis-ffi` (`staticlib`) or `quantaegis-wasm` (`cdylib`) assembly.
fn audit_shipped_assembly(
    text: &str,
    asm: &ParsedAsm,
    flavor: Flavor,
    required_exports: &[&str],
    direct_zero_stores: &[&str],
    exact_len_checks: &[(&str, &str, u64)],
) -> Result<ShippedReport, String> {
    // Every `quantaegis_core::zeroize::zeroize_*` symbol present in the LTO module is checked;
    // require at least bytes, u16s, u32s, and u64s here (all 6 routines are also verified in
    // `quantaegis-core`).
    let verified = verify_zeroize_callees(
        asm,
        flavor,
        &[
            "zeroize_bytes",
            "zeroize_u16s",
            "zeroize_u32s",
            "zeroize_u64s",
        ],
    )?;
    let graph = build_call_graph(asm, flavor);

    let mut problems = Vec::new();
    let mut exported_ok = 0usize;
    for &export in required_exports {
        let Some(func) = find_exported_fn(asm, flavor, export) else {
            problems.push(format!("missing exported symbol `{export}`"));
            continue;
        };
        let reached = reachable_zeroize_routines(&func.name, &graph, &verified);
        if reached.is_empty() {
            problems.push(format!(
                "exported `{export}` (`{}`) does not reach any verified `zeroize_*` routine in Fat-LTO module",
                func.name
            ));
        } else {
            exported_ok += 1;
        }
    }

    let mut direct_stores = 0usize;
    for &export in direct_zero_stores {
        let Some(func) = find_exported_fn(asm, flavor, export) else {
            problems.push(format!(
                "missing exported direct zero-store symbol `{export}`"
            ));
            continue;
        };
        if zero_store::find_zero_store(func, flavor).is_some() {
            direct_stores += 1;
        } else {
            problems.push(format!(
                "exported `{export}` (`{}`) contains no surviving non-stack zero store in Fat-LTO module",
                func.name
            ));
        }
    }

    let mut exact_lens = 0usize;
    for &(export, routine, expected_len) in exact_len_checks {
        match verify_entry_reachable_zeroize_len(text, flavor, export, routine, expected_len) {
            Ok(()) => exact_lens += 1,
            Err(e) => problems.push(e),
        }
    }

    if problems.is_empty() {
        Ok(ShippedReport {
            callees: verified.values().cloned().collect(),
            callers: exported_ok,
            direct_stores,
            exact_lens,
        })
    } else {
        Err(problems.join("\n    "))
    }
}

/// Verifies every `quantaegis_core::zeroize::zeroize_*` symbol defined in `asm` still stores zero
/// to non-stack memory, returning a map from exact mangled symbol name -> routine short name.
fn verify_zeroize_callees(
    asm: &ParsedAsm,
    flavor: Flavor,
    required: &[&str],
) -> Result<BTreeMap<String, String>, String> {
    let mut verified: BTreeMap<String, String> = BTreeMap::new();
    for func in &asm.functions {
        let Some(routine) = zeroize_routine_name(&func.name) else {
            continue;
        };
        if zero_store::find_zero_store(func, flavor).is_none() {
            return Err(format!(
                "LTO callee `{routine}` (`{}`) has no surviving non-stack zero store (eliminated under LTO)",
                func.name
            ));
        }
        verified.insert(func.name.clone(), routine);
    }
    for &req in required {
        if !verified.values().any(|r| r == req) {
            return Err(format!(
                "required LTO zeroization callee `{req}` is missing from the Fat-LTO assembly"
            ));
        }
    }
    Ok(verified)
}

/// Returns `"zeroize_bytes"` etc. ONLY when `symbol` decodes to
/// `...::quantaegis_core::zeroize::zeroize_*`.
fn zeroize_routine_name(symbol: &str) -> Option<String> {
    let segs = decode_mangled_segments(symbol)?;
    let len = segs.len();
    if len >= 3
        && segs[len - 3] == "quantaegis_core"
        && segs[len - 2] == "zeroize"
        && segs[len - 1].starts_with("zeroize_")
    {
        return Some(segs[len - 1].to_owned());
    }
    None
}

fn normalize_symbol_operand(operand: &str) -> &str {
    operand
        .trim()
        .trim_start_matches('*')
        .trim_matches('"')
        .split(['@', '(', '+', ' '])
        .next()
        .unwrap_or_default()
        .trim_matches('"')
}

fn export_name_matches(symbol: &str, export: &str, flavor: Flavor) -> bool {
    let clean = symbol.trim_matches('"');
    clean == export || (flavor.macho && clean.strip_prefix('_') == Some(export))
}

fn find_exported_fn<'a>(
    asm: &'a ParsedAsm,
    flavor: Flavor,
    export: &str,
) -> Option<&'a AsmFunction> {
    asm.functions
        .iter()
        .find(|f| export_name_matches(&f.name, export, flavor))
}

fn is_unconditional_arm_call_or_tail(stem: &str) -> bool {
    matches!(stem, "bl" | "blx" | "b")
}

fn is_any_arm_call_or_tail(stem: &str) -> bool {
    is_unconditional_arm_call_or_tail(stem)
        || stem
            .strip_prefix("blx")
            .or_else(|| stem.strip_prefix("bl"))
            .or_else(|| stem.strip_prefix('b'))
            .is_some_and(|cond| ARM_CONDITION_CODES.contains(&cond))
}

#[derive(Debug, Clone)]
struct CallSiteTarget {
    symbol: String,
    conditional: bool,
}

/// Extracts a direct call or tail-call target from `insn`, flagging conditional calls (such as
/// Thumb `blne`) so path-coverage checks never treat conditional calls as unconditional wipes.
fn direct_call_info(insn: &Instruction, flavor: Flavor) -> Option<CallSiteTarget> {
    let m = insn.mnemonic.as_str();
    let ops = insn.operands.as_slice();
    let (raw_target, conditional) = match flavor.arch {
        Arch::X86_64 => {
            if matches!(m, "call" | "callq" | "jmp" | "jmpq") {
                (ops.first().map(String::as_str)?, false)
            } else {
                return None;
            }
        }
        Arch::AArch64 => {
            if matches!(m, "bl" | "b") {
                (ops.first().map(String::as_str)?, false)
            } else {
                return None;
            }
        }
        Arch::Arm => {
            let stem = m.split('.').next().unwrap_or_default();
            if is_unconditional_arm_call_or_tail(stem) {
                (ops.first().map(String::as_str)?, false)
            } else if is_any_arm_call_or_tail(stem) {
                (ops.first().map(String::as_str)?, true)
            } else {
                return None;
            }
        }
        Arch::RiscV => {
            if matches!(m, "call" | "tail" | "jal" | "j") {
                (ops.last().map(String::as_str)?, false)
            } else {
                return None;
            }
        }
        Arch::Wasm => {
            if matches!(m, "call" | "return_call") {
                (ops.first().map(String::as_str)?, false)
            } else {
                return None;
            }
        }
    };

    if raw_target.starts_with('*') || raw_target.starts_with('%') {
        return None;
    }
    let sym = normalize_symbol_operand(raw_target);
    if sym.is_empty() || flavor.is_local_label(sym) {
        return None;
    }
    Some(CallSiteTarget {
        symbol: sym.to_owned(),
        conditional,
    })
}

fn direct_call_targets(func: &AsmFunction, flavor: Flavor) -> Vec<String> {
    func.instructions
        .iter()
        .filter_map(|insn| direct_call_info(insn, flavor).map(|info| info.symbol))
        .collect()
}

fn build_call_graph(asm: &ParsedAsm, flavor: Flavor) -> BTreeMap<String, Vec<String>> {
    let defined: BTreeSet<&str> = asm.functions.iter().map(|f| f.name.as_str()).collect();
    let mut graph: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for func in &asm.functions {
        let targets: Vec<String> = direct_call_targets(func, flavor)
            .into_iter()
            .filter(|t| defined.contains(t.as_str()))
            .collect();
        graph.entry(func.name.clone()).or_default().extend(targets);
    }
    graph
}

fn reachable_zeroize_routines(
    root: &str,
    graph: &BTreeMap<String, Vec<String>>,
    verified_callees: &BTreeMap<String, String>,
) -> BTreeSet<String> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    let mut found = BTreeSet::new();
    visited.insert(root.to_owned());
    queue.push_back(root.to_owned());

    while let Some(node) = queue.pop_front() {
        if let Some(targets) = graph.get(&node) {
            for target in targets {
                if let Some(routine) = verified_callees.get(target) {
                    found.insert(routine.clone());
                }
                if visited.insert(target.clone()) {
                    queue.push_back(target.clone());
                }
            }
        }
    }
    found
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ZeroizeCallSite {
    line: usize,
    routine: String,
    length: Option<u64>,
    conditional: bool,
}

fn parse_imm(token: &str) -> Option<u64> {
    let s = token
        .trim()
        .trim_start_matches('$')
        .trim_start_matches('#')
        .trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

/// Returns `(register_family, writes_full_32_or_64_bits)` for `x86_64` general-purpose registers.
/// Sub-32-bit writes (`%si`, `%sil`, `%dx`, `%dl`, `%dh`) do NOT zero-extend the upper bits and
/// must invalidate any previously known constant in that register family.
fn x86_reg_info(operand: &str) -> Option<(String, bool)> {
    let name = operand.trim().strip_prefix('%')?.to_ascii_lowercase();
    if name.contains(':') {
        return None;
    }
    let (family, wide) = match name.as_str() {
        "rax" | "eax" => ("a", true),
        "ax" | "al" | "ah" => ("a", false),
        "rbx" | "ebx" => ("b", true),
        "bx" | "bl" | "bh" => ("b", false),
        "rcx" | "ecx" => ("c", true),
        "cx" | "cl" | "ch" => ("c", false),
        "rdx" | "edx" => ("d", true),
        "dx" | "dl" | "dh" => ("d", false),
        "rsi" | "esi" => ("si", true),
        "si" | "sil" => ("si", false),
        "rdi" | "edi" => ("di", true),
        "di" | "dil" => ("di", false),
        "rbp" | "ebp" => ("bp", true),
        "bp" | "bpl" => ("bp", false),
        "rsp" | "esp" => ("sp", true),
        "sp" | "spl" => ("sp", false),
        _ => {
            if let Some(rest) = name.strip_prefix('r') {
                let (digits, wide) = if let Some(d) = rest.strip_suffix('d') {
                    (d, true)
                } else if let Some(d) = rest.strip_suffix(['w', 'b']) {
                    (d, false)
                } else {
                    (rest, true)
                };
                if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                    return Some((format!("r{digits}"), wide));
                }
            }
            return None;
        }
    };
    Some((family.to_owned(), wide))
}

fn aarch64_reg_family(operand: &str) -> Option<String> {
    let name = operand.trim().to_ascii_lowercase();
    let base = name.split(['.', '[']).next().unwrap_or_default();
    if matches!(base, "xzr" | "wzr") {
        return Some(String::from("zr"));
    }
    let mut chars = base.chars();
    let kind = chars.next()?;
    let num = chars.as_str();
    if matches!(kind, 'x' | 'w') && !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) {
        Some(format!("r{num}"))
    } else {
        None
    }
}

fn arm_reg_family(operand: &str) -> Option<String> {
    let name = operand.trim().trim_end_matches('!').to_ascii_lowercase();
    match name.as_str() {
        "r0" | "r1" | "r2" | "r3" | "r4" | "r5" | "r6" | "r7" | "r8" | "r9" | "r10" | "r11"
        | "r12" => Some(name),
        "sb" => Some(String::from("r9")),
        "sl" => Some(String::from("r10")),
        "fp" => Some(String::from("r11")),
        "ip" => Some(String::from("r12")),
        _ => None,
    }
}

fn riscv_reg_family(operand: &str) -> Option<String> {
    let name = operand.trim().to_ascii_lowercase();
    if matches!(name.as_str(), "zero" | "x0") {
        Some(String::from("zero"))
    } else if name.starts_with(['a', 't', 's', 'x']) {
        Some(name)
    } else {
        None
    }
}

fn arg1_register(flavor: Flavor) -> &'static str {
    match flavor.arch {
        Arch::X86_64 if flavor.windows => "d",
        Arch::X86_64 => "si",
        Arch::AArch64 | Arch::Arm => "r1",
        Arch::RiscV => "a1",
        Arch::Wasm => "",
    }
}

/// `x86_64` mnemonics that implicitly modify registers beyond (or other than) their last operand.
const X86_IMPLICIT_WRITERS: &[&str] = &[
    "mul", "imul", "div", "idiv", "cqto", "cltd", "cltq", "cwtl", "cwtd", "cbtw", "cpuid", "rdtsc",
    "rdrand", "rdseed", "rep", "stos", "lods", "movs", "scas", "cmps", "xchg", "xadd", "cmpxchg",
    "lahf", "syscall", "xgetbv", "pop", "call", "loop",
];

fn step_consts_x86(m: &str, ops: &[String], consts: &mut BTreeMap<String, u64>) {
    if matches!(m, "movl" | "movq" | "movabsq")
        && let [src, dst] = ops
        && let Some((dst_r, true)) = x86_reg_info(dst)
    {
        if let Some(imm) = src.starts_with('$').then(|| parse_imm(src)).flatten() {
            consts.insert(dst_r, imm);
        } else if let Some((src_r, true)) = x86_reg_info(src)
            && let Some(&val) = consts.get(&src_r)
        {
            consts.insert(dst_r, val);
        } else {
            consts.remove(&dst_r);
        }
        return;
    }
    if matches!(m, "xorl" | "xorq" | "subl" | "subq")
        && let [a, b] = ops
        && a == b
        && let Some((dst_r, true)) = x86_reg_info(b)
    {
        consts.insert(dst_r, 0);
        return;
    }
    if matches!(
        m,
        "cmp"
            | "cmpb"
            | "cmpw"
            | "cmpl"
            | "cmpq"
            | "test"
            | "testb"
            | "testw"
            | "testl"
            | "testq"
            | "nop"
            | "ret"
            | "retq"
            | "push"
            | "pushq"
    ) || m.starts_with('j')
    {
        return;
    }
    // Pure stores (`mov* %reg, mem`) do not overwrite any register.
    if (m.starts_with("mov") || m.starts_with("vmov"))
        && let [_, dst] = ops
        && dst.contains('(')
    {
        return;
    }
    if X86_IMPLICIT_WRITERS.iter().any(|p| m.starts_with(p)) {
        consts.clear();
        return;
    }
    // Conservatively invalidate every bare register operand (catches multi-output and partial-reg writes).
    for op in ops {
        if let Some((r, _)) = x86_reg_info(op) {
            consts.remove(&r);
        }
    }
}

fn step_consts_aarch64(m: &str, ops: &[String], consts: &mut BTreeMap<String, u64>) {
    if matches!(m, "mov" | "movz")
        && let [dst, src] = ops
        && let Some(dst_r) = aarch64_reg_family(dst)
    {
        if let Some(imm) = src.starts_with('#').then(|| parse_imm(src)).flatten() {
            consts.insert(dst_r, imm);
        } else if aarch64_reg_family(src).as_deref() == Some("zr") {
            consts.insert(dst_r, 0);
        } else if let Some(val) = aarch64_reg_family(src).and_then(|r| consts.get(&r)) {
            consts.insert(dst_r, *val);
        } else {
            consts.remove(&dst_r);
        }
        return;
    }
    if m == "orr"
        && let [dst, src1, imm_op] = ops
        && aarch64_reg_family(src1).as_deref() == Some("zr")
        && let Some(dst_r) = aarch64_reg_family(dst)
        && let Some(imm) = imm_op.starts_with('#').then(|| parse_imm(imm_op)).flatten()
    {
        consts.insert(dst_r, imm);
        return;
    }
    if m.starts_with("bl") {
        consts.clear();
        return;
    }
    if matches!(
        m,
        "str"
            | "strb"
            | "strh"
            | "stur"
            | "stp"
            | "stnp"
            | "stlr"
            | "cmp"
            | "cmn"
            | "tst"
            | "cbz"
            | "cbnz"
            | "tbz"
            | "tbnz"
            | "ret"
            | "nop"
    ) || m.starts_with("b.")
    {
        return;
    }
    // Conservatively invalidate every register operand (catches `ldp`, `ldadd`, `swp`, `cas`, etc.).
    for op in ops {
        if !op.starts_with('[')
            && let Some(dst_r) = aarch64_reg_family(op)
        {
            consts.remove(&dst_r);
        }
    }
}

fn step_consts_arm(m: &str, ops: &[String], consts: &mut BTreeMap<String, u64>) {
    let stem = m.split('.').next().unwrap_or_default();
    if matches!(stem, "mov" | "movs" | "movw")
        && let [dst, src] = ops
        && let Some(dst_r) = arm_reg_family(dst)
    {
        if let Some(imm) = src.starts_with('#').then(|| parse_imm(src)).flatten() {
            consts.insert(dst_r, imm);
        } else if let Some(val) = arm_reg_family(src).and_then(|r| consts.get(&r)) {
            consts.insert(dst_r, *val);
        } else {
            consts.remove(&dst_r);
        }
        return;
    }
    if stem.starts_with("bl")
        || stem.starts_with("strex")
        || matches!(stem, "pop" | "vpop")
        || stem.starts_with("ldm")
    {
        consts.clear();
        return;
    }
    if stem.starts_with("str")
        || stem.starts_with("stm")
        || matches!(
            stem,
            "cmp" | "cmn" | "tst" | "push" | "cbz" | "cbnz" | "nop"
        )
        || stem.starts_with("it")
    {
        return;
    }
    // Conservatively invalidate every register operand (catches `umull`/`smlal`/`ldrd`, etc.).
    for op in ops {
        if !op.starts_with('[')
            && let Some(dst_r) = arm_reg_family(op)
        {
            consts.remove(&dst_r);
        }
    }
}

fn step_consts_riscv(m: &str, ops: &[String], consts: &mut BTreeMap<String, u64>) {
    if m == "li"
        && let [dst, imm_op] = ops
        && let Some(dst_r) = riscv_reg_family(dst)
        && let Some(imm) = parse_imm(imm_op)
    {
        consts.insert(dst_r, imm);
        return;
    }
    if m == "mv"
        && let [dst, src] = ops
        && let Some(dst_r) = riscv_reg_family(dst)
    {
        if let Some(val) = riscv_reg_family(src).and_then(|r| consts.get(&r)) {
            consts.insert(dst_r, *val);
        } else {
            consts.remove(&dst_r);
        }
        return;
    }
    if m == "addi"
        && let [dst, src, imm_op] = ops
        && riscv_reg_family(src).as_deref() == Some("zero")
        && let Some(dst_r) = riscv_reg_family(dst)
        && let Some(imm) = parse_imm(imm_op)
    {
        consts.insert(dst_r, imm);
        return;
    }
    if matches!(m, "call" | "jal" | "jalr") {
        consts.clear();
        return;
    }
    if matches!(m, "sb" | "sh" | "sw" | "sd" | "nop" | "ret") || m.starts_with('b') {
        return;
    }
    for op in ops {
        if !op.contains('(')
            && let Some(dst_r) = riscv_reg_family(op)
        {
            consts.remove(&dst_r);
        }
    }
}

/// Steps constant tracking for a single non-Wasm instruction, returning a [`ZeroizeCallSite`]
/// when the instruction is a direct call/tail-call to `quantaegis_core::zeroize::zeroize_*`.
fn step_native_insn(
    insn: &Instruction,
    flavor: Flavor,
    consts: &mut BTreeMap<String, u64>,
) -> Option<ZeroizeCallSite> {
    let len_reg = arg1_register(flavor);
    if let Some(info) = direct_call_info(insn, flavor) {
        let site = zeroize_routine_name(&info.symbol).map(|routine| ZeroizeCallSite {
            line: insn.line,
            routine,
            length: consts.get(len_reg).copied(),
            conditional: info.conditional,
        });
        consts.clear();
        return site;
    }

    let m = insn.mnemonic.as_str();
    let ops = insn.operands.as_slice();
    match flavor.arch {
        Arch::X86_64 => step_consts_x86(m, ops, consts),
        Arch::AArch64 => step_consts_aarch64(m, ops, consts),
        Arch::Arm => step_consts_arm(m, ops, consts),
        Arch::RiscV => step_consts_riscv(m, ops, consts),
        Arch::Wasm => {}
    }
    None
}

/// Scans a single straight-line sequence of instructions tracking immediate constants to record
/// every direct call to `quantaegis_core::zeroize::zeroize_*` along with its length argument.
fn scan_zeroize_calls(instructions: &[Instruction], flavor: Flavor) -> Vec<ZeroizeCallSite> {
    if flavor.arch == Arch::Wasm {
        return scan_zeroize_calls_wasm(instructions);
    }

    let mut consts: BTreeMap<String, u64> = BTreeMap::new();
    let mut calls = Vec::new();
    for insn in instructions {
        if let Some(site) = step_native_insn(insn, flavor, &mut consts) {
            calls.push(site);
        }
    }
    calls
}

/// Scans WebAssembly instructions for `quantaegis_core::zeroize::zeroize_*` calls.
/// Clears BOTH the operand stack and tracked `locals` at every control-flow boundary so constants
/// written in one branch can never leak across a merge into another path.
fn scan_zeroize_calls_wasm(instructions: &[Instruction]) -> Vec<ZeroizeCallSite> {
    let mut stack: Vec<Option<u64>> = Vec::new();
    let mut locals: BTreeMap<String, Option<u64>> = BTreeMap::new();
    let mut calls = Vec::new();

    for insn in instructions {
        let m = insn.mnemonic.as_str();
        let arg = insn.operands.first().map_or("", String::as_str);

        if m == "i32.const" || m == "i64.const" {
            stack.push(parse_imm(arg));
            continue;
        }
        match m {
            "local.get" => stack.push(locals.get(arg).copied().flatten()),
            "local.set" => {
                let v = stack.pop().flatten();
                locals.insert(arg.to_owned(), v);
            }
            "local.tee" => {
                let v = stack.last().copied().flatten();
                locals.insert(arg.to_owned(), v);
                if stack.is_empty() {
                    stack.push(None);
                }
            }
            "global.get" => stack.push(None),
            "global.set" | "drop" => {
                let _ = stack.pop();
            }
            "call" | "return_call" => {
                let sym = normalize_symbol_operand(arg);
                if let Some(routine) = zeroize_routine_name(sym) {
                    // `zeroize_*(&mut [T])` takes `(ptr: i32, len: i32)` on the Wasm stack.
                    let length = stack.last().copied().flatten();
                    calls.push(ZeroizeCallSite {
                        line: insn.line,
                        routine,
                        length,
                        conditional: false,
                    });
                }
                stack.clear();
            }
            _ if matches!(
                m,
                "block"
                    | "loop"
                    | "if"
                    | "else"
                    | "end"
                    | "end_block"
                    | "end_loop"
                    | "end_if"
                    | "br"
                    | "br_if"
                    | "br_table"
                    | "return"
                    | "call_indirect"
            ) =>
            {
                stack.clear();
                locals.clear();
            }
            _ if m.contains(".add")
                || m.contains(".sub")
                || m.contains(".mul")
                || m.contains(".and")
                || m.contains(".or")
                || m.contains(".xor")
                || m.contains(".shl")
                || m.contains(".shr") =>
            {
                let _ = stack.pop();
                let _ = stack.pop();
                stack.push(None);
            }
            _ if m.contains(".load") => {
                let _ = stack.pop();
                stack.push(None);
            }
            _ if m.contains(".store") => {
                let _ = stack.pop();
                let _ = stack.pop();
            }
            _ => {
                stack.clear();
            }
        }
    }
    calls
}

fn direct_zeroize_calls(func: &AsmFunction, flavor: Flavor) -> Vec<ZeroizeCallSite> {
    scan_zeroize_calls(&func.instructions, flavor)
}

/// One assembly line inside a single extracted function (retaining local labels for CFG checks).
enum FnItem {
    Label(String),
    Insn(Instruction),
}

fn extract_function_items(text: &str, flavor: Flavor, export: &str) -> Result<Vec<FnItem>, String> {
    let marker = flavor.comment_marker();
    let mut in_fn = false;
    let mut items = Vec::new();

    for (idx, raw) in text.lines().enumerate() {
        let code = raw.find(marker).map_or(raw, |pos| &raw[..pos]).trim();
        if code.is_empty() {
            continue;
        }
        if let Some(label_raw) = code.strip_suffix(':') {
            let label = label_raw.trim().trim_matches('"');
            if !in_fn {
                if export_name_matches(label, export, flavor) {
                    in_fn = true;
                }
                continue;
            }
            if flavor.is_function_end(label) {
                break;
            }
            if flavor.is_local_label(label) {
                items.push(FnItem::Label(label.to_owned()));
            } else {
                break;
            }
            continue;
        }
        if !in_fn || code.starts_with('.') {
            continue;
        }
        let (mnemonic, rest) = code.split_once(char::is_whitespace).unwrap_or((code, ""));
        let lower = mnemonic.to_ascii_lowercase();
        let insn = Instruction {
            line: idx + 1,
            text: code.to_owned(),
            mnemonic: lower.clone(),
            operands: split_operands(rest),
        };
        items.push(FnItem::Insn(insn));
        if flavor.arch == Arch::Wasm && lower == "end_function" {
            break;
        }
    }

    if !in_fn {
        return Err(format!(
            "exported function `{export}` not found in Fat-LTO assembly"
        ));
    }
    Ok(items)
}

#[derive(Debug)]
struct BasicBlock {
    insns: Vec<Instruction>,
}

fn build_basic_blocks(items: Vec<FnItem>) -> (Vec<BasicBlock>, BTreeMap<String, usize>) {
    let mut blocks = vec![BasicBlock { insns: Vec::new() }];
    let mut label_to_block = BTreeMap::new();

    for item in items {
        match item {
            FnItem::Label(label) => {
                if !blocks.last().is_some_and(|b| b.insns.is_empty()) {
                    blocks.push(BasicBlock { insns: Vec::new() });
                }
                label_to_block.insert(label, blocks.len() - 1);
            }
            FnItem::Insn(insn) => {
                if let Some(last) = blocks.last_mut() {
                    last.insns.push(insn);
                }
            }
        }
    }
    (blocks, label_to_block)
}

enum BranchEffect {
    Fallthrough,
    UncondJump(String),
    CondJump(String),
    Return,
    /// Conditional return (e.g., Thumb `bxeq lr` or `popeq {r4, pc}`): returns on one side and
    /// falls through on the other.
    CondReturn,
    TailCall(String),
    Trap,
    /// Indirect jump, non-local conditional jump, or jump table: must fail closed in CFG proofs.
    UnsupportedControlFlow(String),
}

fn jump_or_tail(operand: Option<&String>, flavor: Flavor, text: &str) -> BranchEffect {
    let Some(raw) = operand else {
        return BranchEffect::UnsupportedControlFlow(text.to_owned());
    };
    if raw.starts_with('*') || raw.starts_with('%') {
        return BranchEffect::UnsupportedControlFlow(text.to_owned());
    }
    let target = normalize_symbol_operand(raw);
    if target.is_empty() {
        return BranchEffect::UnsupportedControlFlow(text.to_owned());
    }
    if flavor.is_local_label(target) {
        BranchEffect::UncondJump(target.to_owned())
    } else {
        BranchEffect::TailCall(target.to_owned())
    }
}

fn cond_local_jump(operand: Option<&String>, flavor: Flavor, text: &str) -> BranchEffect {
    let Some(raw) = operand else {
        return BranchEffect::UnsupportedControlFlow(text.to_owned());
    };
    let target = normalize_symbol_operand(raw);
    if flavor.is_local_label(target) {
        BranchEffect::CondJump(target.to_owned())
    } else {
        BranchEffect::UnsupportedControlFlow(text.to_owned())
    }
}

fn arm_writes_pc(stem: &str, ops: &[String]) -> bool {
    if (stem.starts_with("str") && !stem.starts_with("strex"))
        || stem.starts_with("stm")
        || stem.starts_with("push")
        || matches!(stem, "cmp" | "cmn" | "tst" | "teq")
    {
        return false;
    }
    let is_pc = |tok: &str| {
        let t = tok.trim().trim_end_matches('!');
        t.eq_ignore_ascii_case("pc") || t.eq_ignore_ascii_case("r15")
    };
    if ops.first().is_some_and(|o| is_pc(o)) {
        return true;
    }
    if stem.starts_with("ldrd") && ops.get(1).is_some_and(|o| is_pc(o)) {
        return true;
    }
    if stem.starts_with("ldm") || stem.starts_with("pop") {
        return ops.iter().any(|op| {
            op.split(|c: char| !c.is_ascii_alphanumeric())
                .any(|tok| tok.eq_ignore_ascii_case("pc") || tok.eq_ignore_ascii_case("r15"))
        });
    }
    false
}

fn classify_arm_terminator(m: &str, ops: &[String], flavor: Flavor, text: &str) -> BranchEffect {
    let stem = m.split('.').next().unwrap_or_default();
    if stem == "bx" {
        return if ops.first().is_some_and(|r| r.eq_ignore_ascii_case("lr")) {
            BranchEffect::Return
        } else {
            BranchEffect::UnsupportedControlFlow(text.to_owned())
        };
    }
    if let Some(cond) = stem.strip_prefix("bx")
        && ARM_CONDITION_CODES.contains(&cond)
    {
        return if ops.first().is_some_and(|r| r.eq_ignore_ascii_case("lr")) {
            BranchEffect::CondReturn
        } else {
            BranchEffect::UnsupportedControlFlow(text.to_owned())
        };
    }
    if stem == "pop" && ops.iter().any(|o| o.to_ascii_lowercase().contains("pc")) {
        return BranchEffect::Return;
    }
    if let Some(cond) = stem.strip_prefix("pop")
        && ARM_CONDITION_CODES.contains(&cond)
        && ops.iter().any(|o| o.to_ascii_lowercase().contains("pc"))
    {
        return BranchEffect::CondReturn;
    }
    if matches!(stem, "udf" | "bkpt") {
        return BranchEffect::Trap;
    }
    if matches!(stem, "tbb" | "tbh") {
        return BranchEffect::UnsupportedControlFlow(text.to_owned());
    }
    if stem == "b" {
        return jump_or_tail(ops.first(), flavor, text);
    }
    if matches!(stem, "cbz" | "cbnz")
        || stem
            .strip_prefix('b')
            .is_some_and(|c| ARM_CONDITION_CODES.contains(&c))
    {
        return cond_local_jump(ops.last(), flavor, text);
    }
    if arm_writes_pc(stem, ops) {
        return BranchEffect::UnsupportedControlFlow(text.to_owned());
    }
    BranchEffect::Fallthrough
}

fn classify_terminator(insn: &Instruction, flavor: Flavor) -> BranchEffect {
    let m = insn.mnemonic.as_str();
    let ops = insn.operands.as_slice();
    let text = insn.text.as_str();
    match flavor.arch {
        Arch::X86_64 => match m {
            "ret" | "retq" => BranchEffect::Return,
            "ud2" => BranchEffect::Trap,
            "jmp" | "jmpq" => jump_or_tail(ops.first(), flavor, text),
            _ if m.starts_with('j') || m.starts_with("loop") => {
                cond_local_jump(ops.first(), flavor, text)
            }
            _ => BranchEffect::Fallthrough,
        },
        Arch::AArch64 => match m {
            "ret" => BranchEffect::Return,
            "brk" | "udf" => BranchEffect::Trap,
            "br" => BranchEffect::UnsupportedControlFlow(text.to_owned()),
            "b" => jump_or_tail(ops.first(), flavor, text),
            _ if m.starts_with("b.") || matches!(m, "cbz" | "cbnz" | "tbz" | "tbnz") => {
                cond_local_jump(ops.last(), flavor, text)
            }
            _ => BranchEffect::Fallthrough,
        },
        Arch::Arm => classify_arm_terminator(m, ops, flavor, text),
        Arch::RiscV => match m {
            "ret" => BranchEffect::Return,
            "ebreak" | "unimp" => BranchEffect::Trap,
            "jr" => BranchEffect::UnsupportedControlFlow(text.to_owned()),
            "j" | "tail" => jump_or_tail(ops.last(), flavor, text),
            _ if m.starts_with('b') => cond_local_jump(ops.last(), flavor, text),
            _ => BranchEffect::Fallthrough,
        },
        Arch::Wasm => BranchEffect::Fallthrough,
    }
}

/// Verifies that at least one **instruction-level entry-reachable** (excluding unwind landing
/// pads and dead code after `ret`/`br`/`return`/`unreachable`) unconditional call to `routine`
/// with exact length argument `expected_len` survives inside `export`.
fn verify_entry_reachable_zeroize_len(
    text: &str,
    flavor: Flavor,
    export: &str,
    routine: &str,
    expected_len: u64,
) -> Result<(), String> {
    let items = extract_function_items(text, flavor, export)?;
    if flavor.arch == Arch::Wasm {
        return verify_wasm_entry_reachable_zeroize_len(&items, export, routine, expected_len);
    }

    let (blocks, label_to_block) = build_basic_blocks(items);
    let mut visited: BTreeSet<usize> = BTreeSet::new();
    let mut queue: VecDeque<usize> = VecDeque::new();
    visited.insert(0);
    queue.push_back(0);

    let mut observed: Vec<ZeroizeCallSite> = Vec::new();
    while let Some(block_id) = queue.pop_front() {
        let block = &blocks[block_id];
        let mut consts: BTreeMap<String, u64> = BTreeMap::new();
        let mut terminated = false;

        for insn in &block.insns {
            if let Some(call) = step_native_insn(insn, flavor, &mut consts)
                && call.routine == routine
                && !call.conditional
            {
                if call.length == Some(expected_len) {
                    return Ok(());
                }
                observed.push(call);
            }
            match classify_terminator(insn, flavor) {
                BranchEffect::Fallthrough | BranchEffect::CondReturn => {}
                BranchEffect::Trap
                | BranchEffect::Return
                | BranchEffect::TailCall(_)
                | BranchEffect::UnsupportedControlFlow(_) => {
                    terminated = true;
                    break;
                }
                BranchEffect::UncondJump(label) => {
                    if let Some(&next) = label_to_block.get(&label)
                        && visited.insert(next)
                    {
                        queue.push_back(next);
                    }
                    terminated = true;
                    break;
                }
                BranchEffect::CondJump(label) => {
                    if let Some(&next) = label_to_block.get(&label)
                        && visited.insert(next)
                    {
                        queue.push_back(next);
                    }
                }
            }
        }
        if !terminated && block_id + 1 < blocks.len() && visited.insert(block_id + 1) {
            queue.push_back(block_id + 1);
        }
    }

    let refs: Vec<&ZeroizeCallSite> = observed.iter().collect();
    Err(format_len_mismatch(export, routine, expected_len, &refs))
}

fn step_wasm_frame_boundary(
    m: &str,
    frames: &mut Vec<WasmFrame>,
    reachable: &mut bool,
    stack: &mut Vec<Option<u64>>,
    locals: &mut BTreeMap<String, Option<u64>>,
) -> bool {
    match m {
        "block" => frames.push(WasmFrame::new(WasmFrameKind::Block, false, *reachable)),
        "loop" => frames.push(WasmFrame::new(WasmFrameKind::Loop, false, *reachable)),
        "if" => frames.push(WasmFrame::new(WasmFrameKind::If, false, *reachable)),
        "else" => {
            if let Some(top) = frames.last_mut() {
                top.then_exit = Some((*reachable, false));
                *reachable = top.entry_reachable;
            }
        }
        "end_block" | "end_loop" | "end_if" | "end" => {
            if let Some(top) = frames.pop() {
                (_, *reachable) = top.finish(false, *reachable);
            }
        }
        _ => return false,
    }
    stack.clear();
    locals.clear();
    true
}

fn verify_wasm_entry_reachable_zeroize_len(
    items: &[FnItem],
    export: &str,
    routine: &str,
    expected_len: u64,
) -> Result<(), String> {
    let owned = extract_owned_insns(items);
    let mut stack: Vec<Option<u64>> = Vec::new();
    let mut locals: BTreeMap<String, Option<u64>> = BTreeMap::new();
    let mut frames: Vec<WasmFrame> = Vec::new();
    let mut reachable = true;
    let mut observed: Vec<ZeroizeCallSite> = Vec::new();

    for insn in &owned {
        let m = insn.mnemonic.as_str();
        let arg = insn.operands.first().map_or("", String::as_str);

        if step_wasm_frame_boundary(m, &mut frames, &mut reachable, &mut stack, &mut locals) {
            continue;
        }
        if !reachable {
            continue;
        }

        if m == "i32.const" || m == "i64.const" {
            stack.push(parse_imm(arg));
            continue;
        }
        match m {
            "local.get" => stack.push(locals.get(arg).copied().flatten()),
            "local.set" => {
                let v = stack.pop().flatten();
                locals.insert(arg.to_owned(), v);
            }
            "local.tee" => {
                let v = stack.last().copied().flatten();
                locals.insert(arg.to_owned(), v);
                if stack.is_empty() {
                    stack.push(None);
                }
            }
            "global.get" => stack.push(None),
            "global.set" | "drop" => {
                let _ = stack.pop();
            }
            "call" | "return_call" => {
                let sym = normalize_symbol_operand(arg);
                if let Some(name) = zeroize_routine_name(sym)
                    && name == routine
                {
                    let length = stack.last().copied().flatten();
                    if length == Some(expected_len) {
                        return Ok(());
                    }
                    observed.push(ZeroizeCallSite {
                        line: insn.line,
                        routine: name,
                        length,
                        conditional: false,
                    });
                }
                stack.clear();
                if m == "return_call" {
                    reachable = false;
                }
            }
            "br" | "br_if" => {
                if let Ok(depth) = arg.parse::<usize>()
                    && depth < frames.len()
                {
                    let idx = frames.len() - 1 - depth;
                    frames[idx].record_branch(false);
                }
                stack.clear();
                locals.clear();
                if m == "br" {
                    reachable = false;
                }
            }
            "br_table" => {
                for op in &insn.operands {
                    for tok in op.split(|c: char| !c.is_ascii_digit()) {
                        if let Ok(depth) = tok.parse::<usize>()
                            && depth < frames.len()
                        {
                            let idx = frames.len() - 1 - depth;
                            frames[idx].record_branch(false);
                        }
                    }
                }
                stack.clear();
                locals.clear();
                reachable = false;
            }
            "return" | "return_call_indirect" | "unreachable" => {
                stack.clear();
                locals.clear();
                reachable = false;
            }
            _ => stack.clear(),
        }
    }

    let refs: Vec<&ZeroizeCallSite> = observed.iter().collect();
    Err(format_len_mismatch(export, routine, expected_len, &refs))
}

fn format_len_mismatch(
    export: &str,
    routine: &str,
    expected_len: u64,
    matching: &[&ZeroizeCallSite],
) -> String {
    if matching.is_empty() {
        return format!(
            "`{export}` contains no entry-reachable unconditional call to `{routine}` (possible caller-side DSE)"
        );
    }
    let observed: Vec<String> = matching
        .iter()
        .map(|c| match c.length {
            Some(n) => format!("line {} len={n}", c.line),
            None => format!("line {} len=<unknown>", c.line),
        })
        .collect();
    format!(
        "`{export}` calls `{routine}` on entry-reachable paths, but none proved expected length {expected_len} (observed: {})",
        observed.join(", ")
    )
}

fn enqueue_jump_target(
    label_to_block: &BTreeMap<String, usize>,
    visited: &mut BTreeSet<(usize, bool)>,
    queue: &mut VecDeque<(usize, bool)>,
    export: &str,
    label: &str,
    line: usize,
    wiped: bool,
) -> Result<(), String> {
    let Some(&next) = label_to_block.get(label) else {
        return Err(format!(
            "`{export}` jumps to unresolved label `{label}` at line {line}; refusing to assume return-path zeroization"
        ));
    };
    if visited.insert((next, wiped)) {
        queue.push_back((next, wiped));
    }
    Ok(())
}

/// Verifies that EVERY reachable non-trap return path of `export` executes an unconditional
/// `routine(len=expected_len)` call. Fails closed on unresolved local labels, indirect jumps,
/// non-local conditional branches, or unsupported Wasm `br_table`.
fn verify_all_return_paths_zeroize_len(
    text: &str,
    flavor: Flavor,
    export: &str,
    routine: &str,
    expected_len: u64,
) -> Result<usize, String> {
    let items = extract_function_items(text, flavor, export)?;
    if flavor.arch == Arch::Wasm {
        return verify_wasm_all_return_paths_zeroize_len(&items, export, routine, expected_len);
    }

    let (blocks, label_to_block) = build_basic_blocks(items);
    let mut visited: BTreeSet<(usize, bool)> = BTreeSet::new();
    let mut queue: VecDeque<(usize, bool)> = VecDeque::new();
    let mut verified_return_lines: BTreeSet<usize> = BTreeSet::new();

    visited.insert((0, false));
    queue.push_back((0, false));

    while let Some((block_id, mut wiped)) = queue.pop_front() {
        let block = &blocks[block_id];
        let mut consts: BTreeMap<String, u64> = BTreeMap::new();
        let mut terminated = false;
        for insn in &block.insns {
            let call = step_native_insn(insn, flavor, &mut consts);
            let matched_uncond_wipe = call.as_ref().is_some_and(|c| {
                !c.conditional && c.routine == routine && c.length == Some(expected_len)
            });
            if matched_uncond_wipe {
                wiped = true;
            }
            let effect = classify_terminator(insn, flavor);
            match effect {
                BranchEffect::Fallthrough => {}
                BranchEffect::Trap => {
                    terminated = true;
                    break;
                }
                BranchEffect::UnsupportedControlFlow(raw) => {
                    return Err(format!(
                        "`{export}` contains unsupported control flow at line {} (`{raw}`); refusing to assume return-path zeroization",
                        insn.line
                    ));
                }
                BranchEffect::Return | BranchEffect::CondReturn => {
                    if !wiped {
                        return Err(format!(
                            "`{export}` can reach return at line {} (`{}`) without calling `{routine}(len={expected_len})`",
                            insn.line, insn.text
                        ));
                    }
                    verified_return_lines.insert(insn.line);
                    if matches!(effect, BranchEffect::Return) {
                        terminated = true;
                        break;
                    }
                }
                BranchEffect::TailCall(target) => {
                    let tail_wipes = wiped
                        || (zeroize_routine_name(&target).as_deref() == Some(routine)
                            && matched_uncond_wipe);
                    if !tail_wipes {
                        return Err(format!(
                            "`{export}` tail-calls `{target}` at line {} without calling `{routine}(len={expected_len})`",
                            insn.line
                        ));
                    }
                    verified_return_lines.insert(insn.line);
                    terminated = true;
                    break;
                }
                BranchEffect::UncondJump(label) => {
                    enqueue_jump_target(
                        &label_to_block,
                        &mut visited,
                        &mut queue,
                        export,
                        &label,
                        insn.line,
                        wiped,
                    )?;
                    terminated = true;
                    break;
                }
                BranchEffect::CondJump(label) => {
                    enqueue_jump_target(
                        &label_to_block,
                        &mut visited,
                        &mut queue,
                        export,
                        &label,
                        insn.line,
                        wiped,
                    )?;
                }
            }
        }
        if !terminated && block_id + 1 < blocks.len() && visited.insert((block_id + 1, wiped)) {
            queue.push_back((block_id + 1, wiped));
        }
    }

    if verified_return_lines.is_empty() {
        return Err(format!(
            "`{export}` has no reachable verified return path calling `{routine}(len={expected_len})`"
        ));
    }
    Ok(verified_return_lines.len())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WasmFrameKind {
    Block,
    Loop,
    If,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WasmBranchState {
    Unreached,
    AllWiped,
    HasUnwiped,
}

#[derive(Clone, Copy)]
struct WasmFrame {
    kind: WasmFrameKind,
    entry_wiped: bool,
    entry_reachable: bool,
    then_exit: Option<(bool, bool)>, // (then_reachable, then_wiped)
    br_state: WasmBranchState,
}

impl WasmFrame {
    fn new(kind: WasmFrameKind, entry_wiped: bool, entry_reachable: bool) -> Self {
        Self {
            kind,
            entry_wiped,
            entry_reachable,
            then_exit: None,
            br_state: WasmBranchState::Unreached,
        }
    }

    fn record_branch(&mut self, wiped: bool) {
        if self.kind == WasmFrameKind::Loop {
            return;
        }
        self.br_state = match (self.br_state, wiped) {
            (WasmBranchState::HasUnwiped, _) | (_, false) => WasmBranchState::HasUnwiped,
            (_, true) => WasmBranchState::AllWiped,
        };
    }

    /// Merges all reachable incoming edges at `end` of this structured frame.
    /// Returns `(all_reachable_edges_wiped, any_edge_reachable)`.
    fn finish(self, wiped: bool, reachable: bool) -> (bool, bool) {
        let mut out_reachable = false;
        let mut out_wiped = true;

        let mut merge = |edge_reachable: bool, edge_wiped: bool| {
            if edge_reachable {
                out_reachable = true;
                out_wiped = out_wiped && edge_wiped;
            }
        };

        if self.kind == WasmFrameKind::If {
            if let Some((then_reach, then_wiped)) = self.then_exit {
                merge(then_reach, then_wiped);
                merge(reachable, wiped);
            } else {
                // `if` without `else`: then-branch may fall through AND false-condition skips it.
                merge(reachable, wiped);
                merge(self.entry_reachable, self.entry_wiped);
            }
        } else {
            merge(reachable, wiped);
        }

        match self.br_state {
            WasmBranchState::Unreached => {}
            WasmBranchState::AllWiped => merge(true, true),
            WasmBranchState::HasUnwiped => merge(true, false),
        }

        (out_wiped, out_reachable)
    }
}

fn extract_owned_insns(items: &[FnItem]) -> Vec<Instruction> {
    items
        .iter()
        .filter_map(|it| match it {
            FnItem::Insn(i) => Some(Instruction {
                line: i.line,
                text: i.text.clone(),
                mnemonic: i.mnemonic.clone(),
                operands: i.operands.clone(),
            }),
            FnItem::Label(_) => None,
        })
        .collect()
}

/// Structured-CFG return-path verification for WebAssembly (`block`/`loop`/`if`/`else`/`end`,
/// `br`/`br_if`/`return`/`return_call`/`end_function`). Fails closed on `br_table`.
fn verify_wasm_all_return_paths_zeroize_len(
    items: &[FnItem],
    export: &str,
    routine: &str,
    expected_len: u64,
) -> Result<usize, String> {
    let owned = extract_owned_insns(items);
    let wiped_lines: BTreeSet<usize> = scan_zeroize_calls_wasm(&owned)
        .into_iter()
        .filter(|c| !c.conditional && c.routine == routine && c.length == Some(expected_len))
        .map(|c| c.line)
        .collect();

    let mut frames: Vec<WasmFrame> = Vec::new();
    let mut wiped = false;
    let mut reachable = true;
    let mut verified_returns = 0usize;

    for insn in &owned {
        let m = insn.mnemonic.as_str();
        if reachable && wiped_lines.contains(&insn.line) {
            wiped = true;
        }
        match m {
            "block" => frames.push(WasmFrame::new(WasmFrameKind::Block, wiped, reachable)),
            "loop" => frames.push(WasmFrame::new(WasmFrameKind::Loop, wiped, reachable)),
            "if" => frames.push(WasmFrame::new(WasmFrameKind::If, wiped, reachable)),
            "else" => {
                if let Some(top) = frames.last_mut() {
                    top.then_exit = Some((reachable, wiped));
                    wiped = top.entry_wiped;
                    reachable = top.entry_reachable;
                }
            }
            "end_block" | "end_loop" | "end_if" | "end" => {
                if let Some(top) = frames.pop() {
                    (wiped, reachable) = top.finish(wiped, reachable);
                }
            }
            "br_table" if reachable => {
                return Err(format!(
                    "`{export}` contains unsupported `br_table` at line {}; refusing to assume return-path zeroization",
                    insn.line
                ));
            }
            "br" | "br_if" => {
                let Some(depth) = insn.operands.first().and_then(|d| d.parse::<usize>().ok())
                else {
                    return Err(format!(
                        "`{export}` has unparseable branch depth `{}` at line {}",
                        insn.text, insn.line
                    ));
                };
                if reachable {
                    if depth < frames.len() {
                        let idx = frames.len() - 1 - depth;
                        frames[idx].record_branch(wiped);
                    } else if !wiped {
                        return Err(format!(
                            "`{export}` can exit via `{}` at line {} without calling `{routine}(len={expected_len})`",
                            insn.text, insn.line
                        ));
                    } else {
                        verified_returns += 1;
                    }
                }
                if m == "br" {
                    reachable = false;
                }
            }
            "return" | "return_call" | "return_call_indirect" if reachable => {
                if !wiped {
                    return Err(format!(
                        "`{export}` can exit via `{}` at line {} without calling `{routine}(len={expected_len})`",
                        insn.text, insn.line
                    ));
                }
                verified_returns += 1;
                reachable = false;
            }
            "unreachable" => reachable = false,
            "end_function" if reachable => {
                if !wiped {
                    return Err(format!(
                        "`{export}` reaches `end_function` at line {} without calling `{routine}(len={expected_len})`",
                        insn.line
                    ));
                }
                verified_returns += 1;
            }
            _ => {}
        }
    }

    if verified_returns == 0 {
        return Err(format!(
            "`{export}` has no verified return path calling `{routine}(len={expected_len})`"
        ));
    }
    Ok(verified_returns)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZB: &str = "_RNvNtCs11111111111_15quantaegis_core7zeroize13zeroize_bytes";
    const ZU16: &str = "_RNvNtCs11111111111_15quantaegis_core7zeroize12zeroize_u16s";
    const ZU64: &str = "_RNvNtCs11111111111_15quantaegis_core7zeroize12zeroize_u64s";

    fn flavor(triple: &str) -> Flavor {
        Flavor::from_triple(triple).unwrap_or_else(|e| unreachable!("{e}"))
    }

    fn parse(text: &str, triple: &str) -> ParsedAsm {
        parse_asm(text, flavor(triple)).unwrap_or_else(|e| unreachable!("{e}"))
    }

    #[test]
    fn x86_sysv_exact_len_shortened_deleted_and_partial_reg_clobber() {
        let f = flavor("x86_64-unknown-linux-gnu");
        let good = format!(
            "qa_probe_secret_drop_normal:\n\tleaq\t(%rsp), %rdi\n\tmovl\t$32, %esi\n\tcallq\t{ZB}@PLT\n\tretq\n"
        );
        assert!(
            verify_entry_reachable_zeroize_len(
                &good,
                f,
                "qa_probe_secret_drop_normal",
                "zeroize_bytes",
                32
            )
            .is_ok()
        );

        // Shortened length (16 instead of 32) MUST fail.
        let short = format!(
            "qa_probe_secret_drop_normal:\n\tleaq\t(%rsp), %rdi\n\tmovl\t$16, %esi\n\tcallq\t{ZB}@PLT\n\tretq\n"
        );
        let err = verify_entry_reachable_zeroize_len(
            &short,
            f,
            "qa_probe_secret_drop_normal",
            "zeroize_bytes",
            32,
        )
        .err()
        .unwrap_or_default();
        assert!(err.contains("len=16"), "{err}");

        // Partial-register write (`movb $1, %sil`) after `movl $32, %esi` invalidates `%esi`.
        let partial = format!(
            "qa_probe_secret_drop_normal:\n\tmovl\t$32, %esi\n\tmovb\t$1, %sil\n\tcallq\t{ZB}@PLT\n\tretq\n"
        );
        assert!(
            verify_entry_reachable_zeroize_len(
                &partial,
                f,
                "qa_probe_secret_drop_normal",
                "zeroize_bytes",
                32
            )
            .is_err()
        );

        // Unreachable unwind landing pad holding the ONLY zeroize_bytes(32) call MUST fail.
        let unwind_only = format!(
            "\
quantaegis_ml_kem_768_decaps:
\tretq
.LBB0_unwind:
\tmovl\t$32, %esi
\tcallq\t{ZB}@PLT
\tcallq\t_Unwind_Resume@PLT
.Lfunc_end0:
"
        );
        assert!(
            verify_entry_reachable_zeroize_len(
                &unwind_only,
                f,
                "quantaegis_ml_kem_768_decaps",
                "zeroize_bytes",
                32
            )
            .is_err()
        );
    }

    #[test]
    fn x86_windows_error_branch_and_unsupported_cf_fail_closed() {
        let f = flavor("x86_64-pc-windows-msvc");
        let both_wiped = format!(
            "\
qa_probe_secret_drop_error_branch:
\ttestb\t%dl, %dl
\tje\t.LBB0_err
\tmovl\t$32, %edx
\tcallq\t{ZB}
\txorl\t%eax, %eax
\tretq
.LBB0_err:
\tmovl\t$32, %edx
\tcallq\t{ZB}
\tmovb\t$1, %al
\tretq
.Lfunc_end0:
"
        );
        assert_eq!(
            verify_all_return_paths_zeroize_len(
                &both_wiped,
                f,
                "qa_probe_secret_drop_error_branch",
                "zeroize_bytes",
                32
            ),
            Ok(2)
        );

        // Error branch forgets to wipe -> MUST FAIL.
        let missing_err_wipe = format!(
            "\
qa_probe_secret_drop_error_branch:
\ttestb\t%dl, %dl
\tje\t.LBB0_err
\tmovl\t$32, %edx
\tcallq\t{ZB}
\txorl\t%eax, %eax
\tretq
.LBB0_err:
\tmovb\t$1, %al
\tretq
.Lfunc_end0:
"
        );
        assert!(
            verify_all_return_paths_zeroize_len(
                &missing_err_wipe,
                f,
                "qa_probe_secret_drop_error_branch",
                "zeroize_bytes",
                32,
            )
            .is_err()
        );

        // Non-local conditional jump & unresolved local label MUST fail closed.
        let nonlocal_cond = format!(
            "qa_probe_secret_drop_error_branch:\n\tje\text_handler\n\tmovl\t$32, %edx\n\tcallq\t{ZB}\n\tretq\n"
        );
        assert!(
            verify_all_return_paths_zeroize_len(
                &nonlocal_cond,
                f,
                "qa_probe_secret_drop_error_branch",
                "zeroize_bytes",
                32
            )
            .is_err()
        );

        let unresolved_label = format!(
            "qa_probe_secret_drop_error_branch:\n\tje\t.LBB_missing\n\tmovl\t$32, %edx\n\tcallq\t{ZB}\n\tretq\n"
        );
        assert!(
            verify_all_return_paths_zeroize_len(
                &unresolved_label,
                f,
                "qa_probe_secret_drop_error_branch",
                "zeroize_bytes",
                32
            )
            .is_err()
        );
    }

    #[test]
    fn aarch64_and_thumb_counterexamples_fail_closed() {
        let f_arm64 = flavor("aarch64-unknown-linux-gnu");
        let good_arm64 = format!(
            "\
qa_probe_secret_drop_error_branch:
\tcbz\tw1, .LBB0_err
\tmov\tw1, #32
\tbl\t{ZB}
\tret
.LBB0_err:
\tmov\tw1, #32
\tb\t{ZB}
.Lfunc_end0:
"
        );
        assert_eq!(
            verify_all_return_paths_zeroize_len(
                &good_arm64,
                f_arm64,
                "qa_probe_secret_drop_error_branch",
                "zeroize_bytes",
                32
            ),
            Ok(2)
        );

        // AArch64 `ldp` clobbers SECOND destination register `x1` -> MUST NOT pass len=32.
        let ldp_clobber = format!(
            "qa_probe_secret_drop_normal:\n\tmov\tw1, #32\n\tldp\tx0, x1, [sp]\n\tbl\t{ZB}\n\tret\n"
        );
        assert!(
            verify_entry_reachable_zeroize_len(
                &ldp_clobber,
                f_arm64,
                "qa_probe_secret_drop_normal",
                "zeroize_bytes",
                32
            )
            .is_err()
        );

        // AArch64 indirect `br x8` MUST fail closed.
        let br_indirect =
            format!("qa_probe_secret_drop_error_branch:\n\tmov\tw1, #32\n\tbl\t{ZB}\n\tbr\tx8\n");
        assert!(
            verify_all_return_paths_zeroize_len(
                &br_indirect,
                f_arm64,
                "qa_probe_secret_drop_error_branch",
                "zeroize_bytes",
                32
            )
            .is_err()
        );

        // Thumb conditional `blne` MUST NOT count as an unconditional wipe.
        let f_thumb = flavor("thumbv7em-none-eabihf");
        let cond_blne = format!(
            "qa_probe_secret_drop_error_branch:\n\tmovs\tr1, #32\n\tblne\t{ZB}\n\tbx\tlr\n"
        );
        assert!(
            verify_all_return_paths_zeroize_len(
                &cond_blne,
                f_thumb,
                "qa_probe_secret_drop_error_branch",
                "zeroize_bytes",
                32
            )
            .is_err()
        );
    }

    #[test]
    fn wasm_counterexamples_else_return_br_table_and_branch_local_fail_closed() {
        let f = flavor("wasm32-unknown-unknown");
        let good = format!(
            "\
qa_probe_secret_drop_error_branch:
\tblock
\tlocal.get\t1
\tbr_if\t0
\tlocal.get\t0
\ti32.const\t32
\tcall\t{ZB}
\ti32.const\t1
\treturn
\tend_block
\tlocal.get\t0
\ti32.const\t32
\tcall\t{ZB}
\ti32.const\t0
\tend_function
"
        );
        assert_eq!(
            verify_all_return_paths_zeroize_len(
                &good,
                f,
                "qa_probe_secret_drop_error_branch",
                "zeroize_bytes",
                32
            ),
            Ok(2)
        );

        // `if` falls through UNWIPED while `else` returns WIPED -> MUST FAIL at `end_function`.
        let else_returns = format!(
            "\
qa_probe_secret_drop_error_branch:
\tlocal.get\t1
\tif
\tnop
\telse
\tlocal.get\t0
\ti32.const\t32
\tcall\t{ZB}
\ti32.const\t1
\treturn
\tend_if
\ti32.const\t0
\tend_function
"
        );
        assert!(
            verify_all_return_paths_zeroize_len(
                &else_returns,
                f,
                "qa_probe_secret_drop_error_branch",
                "zeroize_bytes",
                32
            )
            .is_err()
        );

        // `br_table` MUST fail closed.
        let br_table = format!(
            "\
qa_probe_secret_drop_error_branch:
\tblock
\tlocal.get\t1
\tbr_table\t0 1
\tend_block
\tlocal.get\t0
\ti32.const\t32
\tcall\t{ZB}
\tend_function
"
        );
        assert!(
            verify_all_return_paths_zeroize_len(
                &br_table,
                f,
                "qa_probe_secret_drop_error_branch",
                "zeroize_bytes",
                32
            )
            .is_err()
        );
    }

    #[test]
    fn wasm_branch_merged_local_is_not_assumed_constant() {
        let f = flavor("wasm32-unknown-unknown");
        // Local assigned 16 vs 32 across `if`/`else` MUST NOT be assumed equal to 32 after merge.
        let branch_local = format!(
            "\
qa_probe_secret_drop_normal:
\tlocal.get\t1
\tif
\ti32.const\t16
\tlocal.set\t2
\telse
\ti32.const\t32
\tlocal.set\t2
\tend_if
\tlocal.get\t0
\tlocal.get\t2
\tcall\t{ZB}
\tend_function
"
        );
        assert!(
            verify_entry_reachable_zeroize_len(
                &branch_local,
                f,
                "qa_probe_secret_drop_normal",
                "zeroize_bytes",
                32
            )
            .is_err()
        );
    }

    #[test]
    fn zeroize_symbol_match_requires_quantaegis_core_crate() {
        assert_eq!(zeroize_routine_name(ZB).as_deref(), Some("zeroize_bytes"));
        assert_eq!(
            zeroize_routine_name("_RNvNtCs11111111111_10other_crate7zeroize13zeroize_bytes"),
            None
        );
    }

    #[test]
    fn round2_thumb_and_aarch64_counterexamples_fail_closed() {
        let f_thumb = flavor("thumbv7em-none-eabihf");
        // 1. Thumb `it eq` + `bxeq lr` unwiped conditional return MUST fail.
        let thumb_bxeq = format!(
            "qa_probe_secret_drop_error_branch:\n\tit\teq\n\tbxeq\tlr\n\tmovs\tr1, #32\n\tbl\t{ZB}\n\tbx\tlr\n"
        );
        assert!(
            verify_all_return_paths_zeroize_len(
                &thumb_bxeq,
                f_thumb,
                "qa_probe_secret_drop_error_branch",
                "zeroize_bytes",
                32
            )
            .is_err()
        );

        // 2. Thumb `popeq {r4, pc}` unwiped conditional return MUST fail.
        let thumb_popeq = format!(
            "qa_probe_secret_drop_error_branch:\n\tit\teq\n\tpopeq\t{{r4, pc}}\n\tmovs\tr1, #32\n\tbl\t{ZB}\n\tbx\tlr\n"
        );
        assert!(
            verify_all_return_paths_zeroize_len(
                &thumb_popeq,
                f_thumb,
                "qa_probe_secret_drop_error_branch",
                "zeroize_bytes",
                32
            )
            .is_err()
        );

        // 3. Thumb `umull r2, r1, r3, r4` overwrites `r1` (2nd output) -> MUST NOT pass len=32.
        let thumb_umull = format!(
            "qa_probe_secret_drop_normal:\n\tmovs\tr1, #32\n\tumull\tr2, r1, r3, r4\n\tbl\t{ZB}\n\tbx\tlr\n"
        );
        assert!(
            verify_entry_reachable_zeroize_len(
                &thumb_umull,
                f_thumb,
                "qa_probe_secret_drop_normal",
                "zeroize_bytes",
                32
            )
            .is_err()
        );

        // 4. AArch64 `ldadd w9, w1, [x3]` overwrites `w1` (2nd output) -> MUST NOT pass len=32.
        let f_arm64 = flavor("aarch64-unknown-linux-gnu");
        let arm64_ldadd = format!(
            "qa_probe_secret_drop_normal:\n\tmov\tw1, #32\n\tldadd\tw9, w1, [x3]\n\tbl\t{ZB}\n\tret\n"
        );
        assert!(
            verify_entry_reachable_zeroize_len(
                &arm64_ldadd,
                f_arm64,
                "qa_probe_secret_drop_normal",
                "zeroize_bytes",
                32
            )
            .is_err()
        );
    }

    #[test]
    fn round2_x86_and_wasm_dead_code_counterexamples_fail_closed() {
        // 5. x86 `loop` jumping to an unwiped return MUST fail.
        let f_x86 = flavor("x86_64-unknown-linux-gnu");
        let x86_loop = format!(
            "\
qa_probe_secret_drop_error_branch:
\tloop\t.LBB0_early
\tmovl\t$32, %esi
\tcallq\t{ZB}@PLT
\tretq
.LBB0_early:
\tretq
.Lfunc_end0:
"
        );
        assert!(
            verify_all_return_paths_zeroize_len(
                &x86_loop,
                f_x86,
                "qa_probe_secret_drop_error_branch",
                "zeroize_bytes",
                32
            )
            .is_err()
        );

        // 6. x86 dead call after `retq` in the same block MUST NOT count as entry-reachable.
        let x86_after_ret = format!(
            "quantaegis_ml_kem_768_decaps:\n\tretq\n\tmovl\t$32, %esi\n\tcallq\t{ZB}@PLT\n"
        );
        assert!(
            verify_entry_reachable_zeroize_len(
                &x86_after_ret,
                f_x86,
                "quantaegis_ml_kem_768_decaps",
                "zeroize_bytes",
                32
            )
            .is_err()
        );

        // 7. Wasm dead call after `br 0` before `end_block` MUST NOT count as entry-reachable.
        let f_wasm = flavor("wasm32-unknown-unknown");
        let wasm_after_br = format!(
            "\
quantaegis_wasm_ml_kem_768_decaps:
\tblock
\tbr\t0
\tlocal.get\t0
\ti32.const\t32
\tcall\t{ZB}
\tend_block
\tend_function
"
        );
        assert!(
            verify_entry_reachable_zeroize_len(
                &wasm_after_br,
                f_wasm,
                "quantaegis_wasm_ml_kem_768_decaps",
                "zeroize_bytes",
                32
            )
            .is_err()
        );
    }

    #[test]
    fn wasm_br_table_and_dead_if_reachability() {
        let f_wasm = flavor("wasm32-unknown-unknown");
        // Unreachable `if`/`else` inside dead code after `br 0` MUST NOT resurrect reachability.
        let wasm_dead_if = format!(
            "\
quantaegis_wasm_ml_kem_768_decaps:
\tblock
\tbr\t0
\tif
\tend_if
\tlocal.get\t0
\ti32.const\t32
\tcall\t{ZB}
\tend_block
\tend_function
"
        );
        assert!(
            verify_entry_reachable_zeroize_len(
                &wasm_dead_if,
                f_wasm,
                "quantaegis_wasm_ml_kem_768_decaps",
                "zeroize_bytes",
                32
            )
            .is_err()
        );

        // Reachable `br_table` target after `end_block` passes, while dead code before `end_block` fails.
        let wasm_br_table_dead = format!(
            "\
quantaegis_wasm_ml_kem_768_decaps:
\tblock
\tbr_table\t{{0}}
\tlocal.get\t0
\ti32.const\t32
\tcall\t{ZB}
\tend_block
\tend_function
"
        );
        assert!(
            verify_entry_reachable_zeroize_len(
                &wasm_br_table_dead,
                f_wasm,
                "quantaegis_wasm_ml_kem_768_decaps",
                "zeroize_bytes",
                32
            )
            .is_err()
        );

        let wasm_br_table_live = format!(
            "\
quantaegis_wasm_ml_kem_768_decaps:
\tblock
\tbr_table\t{{0}}
\tend_block
\tlocal.get\t0
\ti32.const\t32
\tcall\t{ZB}
\tend_function
"
        );
        assert!(
            verify_entry_reachable_zeroize_len(
                &wasm_br_table_live,
                f_wasm,
                "quantaegis_wasm_ml_kem_768_decaps",
                "zeroize_bytes",
                32
            )
            .is_ok()
        );
    }

    #[test]
    fn round3_thumb_arm_x86_wasm_counterexamples_fail_closed() {
        let f_thumb = flavor("thumbv7em-none-eabihf");
        // 1. Thumb `it eq` + `ldreq pc, [sp], #4` unhandled PC write MUST fail closed.
        let thumb_ldr_pc = format!(
            "\
qa_probe_secret_drop_error_branch:
\tcmp\tr0, #0
\tit\teq
\tldreq\tpc, [sp], #4
\tmovs\tr1, #32
\tbl\t{ZB}
\tbx\tlr
"
        );
        assert!(
            verify_all_return_paths_zeroize_len(
                &thumb_ldr_pc,
                f_thumb,
                "qa_probe_secret_drop_error_branch",
                "zeroize_bytes",
                32
            )
            .is_err()
        );

        // 2. Thumb `strex r1, r3, [r2]` writes exclusive-store status into `r1`, clobbering 32.
        let thumb_strex = format!(
            "\
qa_probe_secret_drop_normal:
\tmovs\tr1, #32
\tstrex\tr1, r3, [r2]
\tbl\t{ZB}
\tbx\tlr
"
        );
        assert!(
            verify_entry_reachable_zeroize_len(
                &thumb_strex,
                f_thumb,
                "qa_probe_secret_drop_normal",
                "zeroize_bytes",
                32
            )
            .is_err()
        );

        // 3. x86 `loope` decrements `%ecx` (32 -> 31), so moving `%ecx` to `%esi` on the
        //    same-block fallthrough path MUST NOT prove 32.
        let f_x86 = flavor("x86_64-unknown-linux-gnu");
        let x86_loope = format!(
            "\
quantaegis_ml_kem_768_decaps:
\tmovl\t$32, %ecx
\tloope\t.LBB0_1
\tmovl\t%ecx, %esi
\tcallq\t{ZB}@PLT
.LBB0_1:
\tretq
"
        );
        assert!(
            verify_entry_reachable_zeroize_len(
                &x86_loope,
                f_x86,
                "quantaegis_ml_kem_768_decaps",
                "zeroize_bytes",
                32
            )
            .is_err()
        );

        // 4. Wasm `return_call_indirect` terminates reachability and counts as a return exit.
        let f_wasm = flavor("wasm32-unknown-unknown");
        let wasm_rci = format!(
            "\
quantaegis_wasm_ml_kem_768_decaps:
\tlocal.get\t0
\treturn_call_indirect\t0, 0
\tlocal.get\t0
\ti32.const\t32
\tcall\t{ZB}
\tend_function
"
        );
        assert!(
            verify_entry_reachable_zeroize_len(
                &wasm_rci,
                f_wasm,
                "quantaegis_wasm_ml_kem_768_decaps",
                "zeroize_bytes",
                32
            )
            .is_err()
        );
        assert!(
            verify_all_return_paths_zeroize_len(
                &wasm_rci,
                f_wasm,
                "quantaegis_wasm_ml_kem_768_decaps",
                "zeroize_bytes",
                32
            )
            .is_err()
        );
    }

    #[test]
    fn full_probe_audit_rejects_eliminated_callee_store() {
        let f = flavor("x86_64-unknown-linux-gnu");
        let text = format!(
            "\
{ZB}:
\tretq
{ZU16}:
\tmovw\t$0, (%rdi)
\tretq
{ZU64}:
\tmovq\t$0, (%rdi)
\tretq
qa_probe_secret_drop_normal:
\tmovl\t$32, %esi
\tcallq\t{ZB}
\tretq
"
        );
        let asm = parse(&text, "x86_64-unknown-linux-gnu");
        let err = audit_probe_assembly(&text, &asm, f)
            .err()
            .unwrap_or_default();
        assert!(err.contains("no surviving non-stack zero store"), "{err}");
    }
}
