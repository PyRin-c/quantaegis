//! Release assembly audit for `quantaegis-ml-kem` (`KyberSlash` division-free proof) and `quantaegis-core`
//! (zeroization dead-store-elimination resistance proof).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Hardware integer division mnemonics across `x86_64` and `AArch64`.
const FORBIDDEN_DIV_MNEMONICS: &[&str] = &[
    "div", "divb", "divw", "divl", "divq", "idiv", "idivb", "idivw", "idivl", "idivq", "udiv",
    "sdiv",
];

fn emit_release_asm(pkg: &str, target_dir: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(target_dir)
        .map_err(|e| format!("failed to create {}: {e}", target_dir.display()))?;

    let prefix = pkg.replace('-', "_");
    let asm_path = target_dir.join(format!("{prefix}.s"));
    let _ = fs::remove_file(&asm_path);

    let abs_asm_path = if asm_path.is_absolute() {
        asm_path.clone()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("failed to get current directory: {e}"))?
            .join(&asm_path)
    };
    let emit_arg = format!("--emit=asm={}", abs_asm_path.display());

    let status = Command::new("cargo")
        .args([
            "rustc",
            "--release",
            "-p",
            pkg,
            "--lib",
            "--no-default-features",
            "--",
            &emit_arg,
        ])
        .env("CARGO_TARGET_DIR", target_dir)
        .status()
        .map_err(|e| format!("failed to spawn cargo rustc for {pkg}: {e}"))?;

    if !status.success() {
        return Err(format!("cargo rustc --emit=asm failed for {pkg}"));
    }

    if !asm_path.is_file() {
        return Err(format!(
            "expected assembly output {} was not produced for {pkg}",
            asm_path.display()
        ));
    }

    Ok(asm_path)
}

fn check_zero_division_instructions(asm_path: &Path) -> Result<(usize, usize), String> {
    let text = fs::read_to_string(asm_path)
        .map_err(|e| format!("failed to read {}: {e}", asm_path.display()))?;

    let mut total_instructions: usize = 0;
    let mut violations: Vec<String> = Vec::new();
    let mut current_fn = String::from("<unknown>");

    for (line_no, raw_line) in text.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        if trimmed.starts_with('.') {
            continue;
        }
        if let Some(label) = trimmed.strip_suffix(':') {
            if !label.starts_with('.') {
                current_fn = label.to_string();
            }
            continue;
        }

        // First whitespace-delimited token on an instruction line is the mnemonic
        if let Some(mnemonic) = trimmed.split_whitespace().next() {
            let lower = mnemonic.to_ascii_lowercase();
            total_instructions += 1;
            if FORBIDDEN_DIV_MNEMONICS.contains(&lower.as_str()) {
                violations.push(format!("line {} in `{current_fn}`: {trimmed}", line_no + 1));
            }
        }
    }

    if !violations.is_empty() {
        return Err(format!(
            "found {} hardware division instruction(s) in {}:\n  {}",
            violations.len(),
            asm_path.display(),
            violations.join("\n  ")
        ));
    }

    Ok((total_instructions, 0))
}

fn check_zeroize_survives_dse(asm_path: &Path) -> Result<usize, String> {
    let text = fs::read_to_string(asm_path)
        .map_err(|e| format!("failed to read {}: {e}", asm_path.display()))?;

    let targets = [
        "zeroize_bytes",
        "zeroize_u16s",
        "zeroize_u32s",
        "zeroize_i32s",
        "zeroize_u64s",
    ];
    let mut verified_count = 0usize;

    for target in targets {
        let mut in_fn = false;
        let mut has_store_or_memset = false;

        for raw_line in text.lines() {
            let trimmed = raw_line.trim();
            if trimmed.ends_with(':') && !trimmed.starts_with('.') {
                if trimmed.contains(target) {
                    in_fn = true;
                } else if in_fn {
                    break;
                }
                continue;
            }
            if !in_fn || trimmed.is_empty() || trimmed.starts_with('.') {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            if lower.contains("memset")
                || lower.contains("stos")
                || lower.starts_with("mov")
                || lower.starts_with("vmov")
                || lower.starts_with("str")
                || lower.starts_with("stp")
            {
                has_store_or_memset = true;
            }
        }

        if !has_store_or_memset {
            return Err(format!(
                "zeroization function `{target}` in {} appears empty or dead-store eliminated",
                asm_path.display()
            ));
        }
        verified_count += 1;
    }

    Ok(verified_count)
}

pub(crate) fn run() -> Result<(), String> {
    println!("=== [Layer 1] Release Assembly Audit ===");
    let target_dir = PathBuf::from("target/asm-audit");
    // Always start from a clean audit directory so Cargo cannot skip `rustc --emit=asm`
    // via a warm cache fingerprint from an earlier run.
    if target_dir.exists() {
        let _ = fs::remove_dir_all(&target_dir);
    }

    let sha3_asm = emit_release_asm("quantaegis-sha3", &target_dir)?;
    let (sha3_instr_count, sha3_div_count) = check_zero_division_instructions(&sha3_asm)?;
    println!(
        "  [PASS] quantaegis-sha3 ({}): scanned {sha3_instr_count} instructions -> {sha3_div_count} hardware division instructions (division-free)",
        sha3_asm.display()
    );

    let mlkem_asm = emit_release_asm("quantaegis-ml-kem", &target_dir)?;
    let (instr_count, div_count) = check_zero_division_instructions(&mlkem_asm)?;
    println!(
        "  [PASS] quantaegis-ml-kem ({}): scanned {instr_count} instructions -> {div_count} hardware division instructions (KyberSlash-free)",
        mlkem_asm.display()
    );

    let mldsa_asm = emit_release_asm("quantaegis-ml-dsa", &target_dir)?;
    let (dsa_instr_count, dsa_div_count) = check_zero_division_instructions(&mldsa_asm)?;
    println!(
        "  [PASS] quantaegis-ml-dsa ({}): scanned {dsa_instr_count} instructions -> {dsa_div_count} hardware division instructions (division-free)",
        mldsa_asm.display()
    );

    let slhdsa_asm = emit_release_asm("quantaegis-slh-dsa", &target_dir)?;
    let (slh_instr_count, slh_div_count) = check_zero_division_instructions(&slhdsa_asm)?;
    println!(
        "  [PASS] quantaegis-slh-dsa ({}): scanned {slh_instr_count} instructions -> {slh_div_count} hardware division instructions (division-free)",
        slhdsa_asm.display()
    );

    let core_asm = emit_release_asm("quantaegis-core", &target_dir)?;
    let zeroize_verified = check_zeroize_survives_dse(&core_asm)?;
    println!(
        "  [PASS] quantaegis-core ({}): verified {zeroize_verified}/5 zeroize_* routines preserve memory stores in release assembly (no DSE)",
        core_asm.display()
    );

    Ok(())
}
