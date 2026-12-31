//! Release assembly audit for the Layer 1 primitive crates.
//!
//! Each crate's library target is compiled with the release profile (`codegen-units = 1`) through
//! `cargo rustc -- --emit=asm`, optionally for another `--target <triple>`, and the generated
//! assembly is inspected. LLVM's default output syntax is parsed (AT&T on `x86_64`); assembly in
//! Intel syntax is rejected instead of being misread.
//!
//! # Division check
//!
//! `quantaegis-sha3`, `quantaegis-ml-kem`, `quantaegis-ml-dsa`, `quantaegis-slh-dsa` and
//! `quantaegis-core` must not contain any hardware integer division or remainder instruction
//! (`KyberSlash`-class variable-time operations): `div`/`idiv` on `x86_64`, `udiv`/`sdiv` on
//! `AArch64` and Armv7-M (e.g. `thumbv7em-none-eabihf`, where Cortex-M `UDIV`/`SDIV` latency depends
//! on the operands), `div*`/`rem*` on RISC-V and `i32`/`i64` `div_*`/`rem_*` on WebAssembly.
//! Mnemonics are compared as whole tokens, so floating-point divisions (`divps`, `fdiv`, `f64.div`)
//! and symbol names that merely contain `div` are not flagged. A reference to one of the
//! compiler runtime's software division routines (`__udivti3`, `__aeabi_uldivmod`, ...) is flagged
//! as well: targets without a wide enough divide instruction lower `/` and `%` to these calls, and
//! they are not constant-time either. The check fails when no instruction
//! was scanned or when a public entry point that must be emitted (e.g.
//! `ml_kem_768::hazmat::decaps_internal`) is missing, so an empty, truncated or wrong-crate assembly
//! file cannot pass vacuously.
//!
//! # Zeroization check
//!
//! Every `zeroize_*` routine declared in `crates/quantaegis-core/src/zeroize.rs` must contain an
//! actual store of zero to memory that is not addressed relative to the stack pointer:
//! - `x86_64`: a store of the immediate `$0`, or a store (including SIMD `movups`/`movdqu`/
//!   `vmovdqu`/...) from a register zeroed earlier in the function by a same-register
//!   `xor`/`pxor`/`xorps`/`vpxor` idiom or `mov $0`; or a call to `memset` whose fill-value argument
//!   register is zeroed, or to `bzero`;
//! - `AArch64`: `str`/`strb`/`strh`/`stur`/`stp` from `xzr`/`wzr`, or from a general-purpose or SIMD
//!   register zeroed by `mov`/`movi #0`/`eor` (`movi v0.2d, #0` followed by `str q0`/`stp q0, q0`);
//!   or the `memset`/`bzero` calls described above;
//! - WebAssembly: a `*.store*`, `memory.fill` or `call memset` whose value operand is a constant zero
//!   (tracked with a small operand-stack model);
//! - Arm/Thumb and RISC-V: the same rules on a best-effort basis.
//!
//! Register-to-register moves never count, and neither do stack-pointer-relative stores such as the
//! slice pointer and length that `core::hint::black_box` spills to the stack: those spills remain
//! even when the zeroing loop itself has been eliminated.
//!
//! # Limitations
//!
//! - The per-crate zeroization check inspects each `#[inline(never)]` `zeroize_*` routine on its
//!   own (per-function codegen), and [`caller_zeroize`] additionally compiles pre-link cross-crate
//!   Fat-LTO (`-C lto=fat`, `codegen-units = 1`, `opt-level = 3`) assemblies — a `#![no_std]`
//!   probe on every target plus `quantaegis-ffi` (`staticlib` on `x86_64`/`aarch64`) and
//!   `quantaegis-wasm` (`cdylib` on `wasm32`) — to verify that `zeroize_*` callees still store
//!   zero, callers reach them (with all-return-path CFG checks on two `#![no_std]` probes and
//!   call-length argument verification on decapsulation wipes), and an unprotected `fill(0)`
//!   control makes no `zeroize_*` calls.
//! - Register tracking is a linear scan in program order (the latest definition wins), not a full
//!   data-flow analysis. It is conservative for the straight-line code LLVM emits for these routines.
//! - "Not the stack" is decided syntactically: only addresses written relative to the stack pointer
//!   are excluded. A routine that zero-filled a local buffer through a frame pointer, through a
//!   register copied from the stack pointer, or by calling `memset`/`bzero` on a stack address would
//!   be accepted. The `zeroize_*` routines have no such local, and the failure this check exists
//!   for (the zeroing loop removed, leaving only the `black_box` spill) contains no zero value at
//!   all, so it is still rejected.
//! - Some legitimate zeroing forms are not recognised and fail loudly instead of passing
//!   (`rep stos`, `and $0`, `dc zva`, indirect `__imp_memset` calls). None occurs in current codegen.
//! - `--target` needs the target's `core` library (`rustup target add <triple>`). `x86_64`,
//!   `AArch64`, Arm/Thumb, RISC-V and wasm targets are understood.

mod caller_zeroize;
mod zero_store;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Hardware integer division / remainder mnemonics (lower-case, matched as whole tokens).
const FORBIDDEN_DIV_MNEMONICS: &[&str] = &[
    // x86 / x86_64 (AT&T size suffixes). `divw` is also the RISC-V RV64M 32-bit division.
    "div",
    "divb",
    "divw",
    "divl",
    "divq",
    "idiv",
    "idivb",
    "idivw",
    "idivl",
    "idivq",
    // AArch64 / Armv7 (`sdivr`/`udivr` are the SVE reversed forms).
    "udiv",
    "sdiv",
    "udivr",
    "sdivr",
    // RISC-V M extension (`div`/`divw` listed above).
    "divu",
    "divuw",
    "rem",
    "remu",
    "remw",
    "remuw",
    // WebAssembly.
    "i32.div_u",
    "i32.div_s",
    "i64.div_u",
    "i64.div_s",
    "i32.rem_u",
    "i32.rem_s",
    "i64.rem_u",
    "i64.rem_s",
];

/// Software integer division / remainder routines of compiler-rt and libgcc, without leading
/// underscores. Code that references one performs a variable-time division through a call.
const DIVISION_HELPERS: &[&str] = &[
    "udivsi3",
    "divsi3",
    "umodsi3",
    "modsi3",
    "udivmodsi4",
    "divmodsi4",
    "udivdi3",
    "divdi3",
    "umoddi3",
    "moddi3",
    "udivmoddi4",
    "divmoddi4",
    "udivti3",
    "divti3",
    "umodti3",
    "modti3",
    "udivmodti4",
    "divmodti4",
    "aeabi_uidiv",
    "aeabi_idiv",
    "aeabi_uidivmod",
    "aeabi_idivmod",
    "aeabi_uldivmod",
    "aeabi_ldivmod",
];

/// Arm condition-code suffixes (`udivne` inside an IT block, `beq`, ...).
const ARM_CONDITION_CODES: &[&str] = &[
    "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
    "al",
];

/// Crates scanned for hardware division instructions, with the label printed on success.
const DIVISION_AUDITED: &[(&str, &str)] = &[
    ("quantaegis-sha3", "division-free"),
    ("quantaegis-drbg", "division-free"),
    ("quantaegis-ml-kem", "KyberSlash-free"),
    ("quantaegis-ml-dsa", "division-free"),
    ("quantaegis-slh-dsa", "division-free"),
    ("quantaegis-fips", "division-free"),
    ("quantaegis-core", "division-free"),
];

/// Crate whose `zeroize_*` routines are checked for surviving zero stores.
const ZEROIZE_CRATE: &str = "quantaegis-core";

/// Source file declaring the `zeroize_*` routines (the checked list is derived from it).
const ZEROIZE_SOURCE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../crates/quantaegis-core/src/zeroize.rs"
);

/// Placeholder function name for instructions that precede any symbol label.
const NO_SYMBOL: &str = "<no symbol>";

/// Instruction-set families the audit can parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arch {
    X86_64,
    AArch64,
    Arm,
    RiscV,
    Wasm,
}

/// Assembly dialect details derived from the target triple.
#[derive(Clone, Copy, Debug)]
struct Flavor {
    arch: Arch,
    /// Mach-O output: assembler-local labels start with `L`/`l` instead of `.L`.
    macho: bool,
    /// Windows x64 calling convention (`memset` fill value in `%edx` instead of `%esi`).
    windows: bool,
}

impl Flavor {
    fn from_triple(triple: &str) -> Result<Self, String> {
        let arch_name = triple.split('-').next().unwrap_or_default();
        let arch = if arch_name == "x86_64" {
            Arch::X86_64
        } else if arch_name.starts_with("aarch64") || arch_name.starts_with("arm64") {
            Arch::AArch64
        } else if arch_name.starts_with("arm") || arch_name.starts_with("thumb") {
            Arch::Arm
        } else if arch_name.starts_with("riscv") {
            Arch::RiscV
        } else if arch_name.starts_with("wasm") {
            Arch::Wasm
        } else {
            return Err(format!(
                "unsupported target architecture `{arch_name}` (from `{triple}`)"
            ));
        };
        Ok(Self {
            arch,
            macho: triple.contains("-apple-"),
            windows: triple.contains("-windows"),
        })
    }

    /// Line-comment marker used by LLVM's assembly printer for this target.
    fn comment_marker(self) -> &'static str {
        match self.arch {
            Arch::AArch64 if self.macho => ";",
            Arch::AArch64 => "//",
            Arch::Arm => "@",
            Arch::X86_64 | Arch::RiscV | Arch::Wasm => "#",
        }
    }

    fn is_local_label(self, label: &str) -> bool {
        label.starts_with('.')
            || label.starts_with(|c: char| c.is_ascii_digit())
            || (self.macho && label.starts_with(['L', 'l']))
    }

    fn is_function_end(self, label: &str) -> bool {
        label.starts_with(".Lfunc_end") || (self.macho && label.starts_with("Lfunc_end"))
    }
}

/// One assembly instruction (comments stripped).
#[derive(Debug)]
struct Instruction {
    /// 1-based line number in the `.s` file.
    line: usize,
    text: String,
    /// Lower-cased mnemonic (first token).
    mnemonic: String,
    /// Operands split at top-level commas (brackets, parentheses and braces are kept together).
    operands: Vec<String>,
}

/// Instructions between one non-local symbol label and the next.
#[derive(Debug)]
struct AsmFunction {
    name: String,
    instructions: Vec<Instruction>,
}

#[derive(Debug, Default)]
struct ParsedAsm {
    functions: Vec<AsmFunction>,
    instruction_count: usize,
}

fn split_operands(rest: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (idx, ch) in rest.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                out.push(rest[start..idx].trim().to_owned());
                start = idx + 1;
            }
            _ => {}
        }
    }
    let last = rest[start..].trim();
    if !last.is_empty() {
        out.push(last.to_owned());
    }
    out
}

fn parse_asm(text: &str, flavor: Flavor) -> Result<ParsedAsm, String> {
    let mut parsed = ParsedAsm::default();
    let mut current: Option<AsmFunction> = None;
    let marker = flavor.comment_marker();
    let mut in_inline_asm = false;

    for (idx, raw) in text.lines().enumerate() {
        if flavor.arch == Arch::X86_64 {
            // Inline-asm blocks may legitimately switch syntax between `#APP` and `#NO_APP`.
            match raw.trim() {
                "#APP" => in_inline_asm = true,
                "#NO_APP" => in_inline_asm = false,
                line if line.starts_with(".intel_syntax") && !in_inline_asm => {
                    return Err(String::from(
                        "assembly is in Intel syntax; the audit parses LLVM's default AT&T syntax only",
                    ));
                }
                _ => {}
            }
        }

        let code = raw.find(marker).map_or(raw, |pos| &raw[..pos]).trim();
        if code.is_empty() {
            continue;
        }
        if let Some(label) = code.strip_suffix(':') {
            let label = label.trim().trim_matches('"');
            if flavor.is_function_end(label) {
                parsed.functions.extend(current.take());
            } else if !flavor.is_local_label(label) {
                parsed.functions.extend(current.take());
                current = Some(AsmFunction {
                    name: label.to_owned(),
                    instructions: Vec::new(),
                });
            }
            continue;
        }
        if code.starts_with('.') {
            // Assembler directive (`.p2align`, `.cfi_*`, `.functype`, ...).
            continue;
        }

        let (mnemonic, rest) = code.split_once(char::is_whitespace).unwrap_or((code, ""));
        parsed.instruction_count += 1;
        current
            .get_or_insert_with(|| AsmFunction {
                name: String::from(NO_SYMBOL),
                instructions: Vec::new(),
            })
            .instructions
            .push(Instruction {
                line: idx + 1,
                text: code.to_owned(),
                mnemonic: mnemonic.to_ascii_lowercase(),
                operands: split_operands(rest),
            });
    }
    parsed.functions.extend(current);
    Ok(parsed)
}

fn is_division_mnemonic(mnemonic: &str) -> bool {
    let lower = mnemonic.to_ascii_lowercase();
    if FORBIDDEN_DIV_MNEMONICS.contains(&lower.as_str()) {
        return true;
    }
    // Arm/Thumb: `udiv`/`sdiv` may carry a width qualifier (`sdiv.w`) and, inside an IT block, a
    // condition-code suffix (`udivne`).
    let base = lower.split('.').next().unwrap_or_default();
    ["udiv", "sdiv"].iter().any(|div| {
        base.strip_prefix(div)
            .is_some_and(|rest| rest.is_empty() || ARM_CONDITION_CODES.contains(&rest))
    })
}

/// Returns whether `insn` references a software division routine (`callq __udivti3@PLT`,
/// `bl __aeabi_uldivmod`, wasm `call __udivti3`, a tail call `b __aeabi_uidiv`, ...).
///
/// Operands are reduced to a bare symbol name first (indirection `*`, relocation suffixes such as
/// `@PLT` or `(PLT)`, and leading underscores removed) and compared as a whole, so a Rust symbol
/// that merely contains such a name does not match.
fn references_division_helper(insn: &Instruction) -> bool {
    insn.operands.iter().any(|operand| {
        let symbol = operand
            .trim()
            .trim_start_matches('*')
            .split(['@', '(', '+', ' '])
            .next()
            .unwrap_or_default()
            .trim_start_matches('_');
        DIVISION_HELPERS.contains(&symbol)
    })
}

fn parse_legacy_segments(mut rest: &str) -> Option<Vec<&str>> {
    let mut segments = Vec::new();
    while !rest.is_empty() {
        let digits_len = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits_len == 0 {
            return None;
        }
        let seg_len: usize = rest[..digits_len].parse().ok()?;
        rest = &rest[digits_len..];
        if rest.len() < seg_len {
            return None;
        }
        let (seg, tail) = rest.split_at(seg_len);
        segments.push(seg);
        rest = tail;
    }
    Some(segments)
}

/// Decodes an RFC 2603 base-62 integer (`_` = 0, `<base62>_` = value + 1).
fn parse_v0_base62(rest: &str) -> Option<(usize, &str)> {
    let end = rest.find('_')?;
    let digits = &rest[..end];
    let after = &rest[end + 1..];
    if digits.is_empty() {
        return Some((0, after));
    }
    let mut val = 0usize;
    for b in digits.bytes() {
        let d = match b {
            b'0'..=b'9' => usize::from(b - b'0'),
            b'a'..=b'z' => usize::from(b - b'a') + 10,
            b'A'..=b'Z' => usize::from(b - b'A') + 36,
            _ => return None,
        };
        val = val.checked_mul(62)?.checked_add(d)?;
    }
    Some((val.checked_add(1)?, after))
}

/// Parses an RFC 2603 v0 `<identifier>` (`[s<base62>_][u]<decimal_len>[_]<ident>`).
fn parse_v0_ident(mut rest: &str) -> Option<(&str, &str)> {
    if let Some(after_s) = rest.strip_prefix('s') {
        let (_, tail) = parse_v0_base62(after_s)?;
        rest = tail;
    }
    if let Some(after_u) = rest.strip_prefix('u') {
        rest = after_u;
    }
    let digits_len = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits_len == 0 {
        return None;
    }
    let seg_len: usize = rest[..digits_len].parse().ok()?;
    rest = &rest[digits_len..];
    if let Some(after_sep) = rest.strip_prefix('_') {
        rest = after_sep;
    }
    if rest.len() < seg_len {
        return None;
    }
    let (ident, tail) = rest.split_at(seg_len);
    Some((ident, tail))
}

/// Parses an RFC 2603 v0 `<path>` starting at `pos` inside `body` (the slice after `_R`),
/// resolving inherent `impl` blocks (`M`) and backreferences (`B<base62>_`).
fn parse_v0_path(body: &str, pos: usize, depth: usize) -> Option<(Vec<&str>, usize)> {
    if depth > 32 || pos >= body.len() {
        return None;
    }
    let rest = &body[pos..];
    let tag = rest.as_bytes()[0];
    match tag {
        // Crate root: `C <identifier>`
        b'C' => {
            let (ident, tail) = parse_v0_ident(&rest[1..])?;
            let next_pos = body.len() - tail.len();
            Some((vec![ident], next_pos))
        }
        // Nested path: `N <ns> <path> <identifier>`
        b'N' => {
            if rest.len() < 2 || !rest.as_bytes()[1].is_ascii_alphabetic() {
                return None;
            }
            let (mut segments, mid_pos) = parse_v0_path(body, pos + 2, depth + 1)?;
            let (ident, tail) = parse_v0_ident(&body[mid_pos..])?;
            segments.push(ident);
            let next_pos = body.len() - tail.len();
            Some((segments, next_pos))
        }
        // Inherent impl: `M [s<base62>_] <impl-path> <type>`
        b'M' => {
            let mut cur = &rest[1..];
            if let Some(after_s) = cur.strip_prefix('s') {
                let (_, tail) = parse_v0_base62(after_s)?;
                cur = tail;
            }
            let impl_path_pos = body.len() - cur.len();
            let (_, type_pos) = parse_v0_path(body, impl_path_pos, depth + 1)?;
            parse_v0_path(body, type_pos, depth + 1)
        }
        // Backreference: `B <base62>_` pointing to an earlier byte offset in `body`
        b'B' => {
            let (target_offset, tail) = parse_v0_base62(&rest[1..])?;
            if target_offset >= pos {
                return None;
            }
            let (segments, _) = parse_v0_path(body, target_offset, depth + 1)?;
            let next_pos = body.len() - tail.len();
            Some((segments, next_pos))
        }
        _ => None,
    }
}

/// Decodes the ordered path identifier segments of a Rust legacy (`_ZN...E`) or v0 (`_R...`)
/// mangled symbol, stripping optional leading Mach-O `_`, trailing LLVM clone suffixes (`.llvm.*`),
/// and legacy `17h<16hex>` disambiguator hashes.
fn decode_mangled_segments(symbol: &str) -> Option<Vec<&str>> {
    let base = symbol.split('.').next().unwrap_or(symbol);
    let sym = if base.starts_with("__ZN") || base.starts_with("__R") {
        &base[1..]
    } else {
        base
    };

    if let Some(body) = sym.strip_prefix("_ZN") {
        let body = body.strip_suffix('E')?;
        let mut segments = parse_legacy_segments(body)?;
        if let Some(&last) = segments.last()
            && last.len() == 17
            && last.starts_with('h')
            && last[1..].bytes().all(|b| b.is_ascii_hexdigit())
        {
            segments.pop();
        }
        return (!segments.is_empty()).then_some(segments);
    }

    if let Some(body) = sym.strip_prefix("_R") {
        let (segments, end_pos) = parse_v0_path(body, 0, 0)?;
        // Reject symbols with unconsumed trailing path tokens (e.g. generic args or extra items)
        // except optional instantiating-crate backref `B..._` or crate root suffix.
        let trailing = &body[end_pos..];
        let valid_tail = trailing.is_empty()
            || (trailing.starts_with('B')
                && parse_v0_base62(&trailing[1..]).is_some_and(|(_, t)| t.is_empty()));
        if !valid_tail {
            return None;
        }
        return (!segments.is_empty()).then_some(segments);
    }

    None
}

/// Returns whether the decoded path of mangled `symbol` ends with the exact contiguous `path`
/// segments. Rejects both nested inner helpers (e.g., `cast::cast_ml_dsa_44::step_keygen`) AND
/// intervening path segments (e.g., `cast::helper::cast_ml_dsa_44`).
fn symbol_matches(symbol: &str, path: &[String]) -> bool {
    if path.is_empty() {
        return false;
    }
    let Some(segments) = decode_mangled_segments(symbol) else {
        return false;
    };
    if segments.len() < path.len() {
        return false;
    }
    segments[segments.len() - path.len()..]
        .iter()
        .zip(path.iter())
        .all(|(seg, wanted)| *seg == wanted.as_str())
}

/// Public, non-generic entry points that each audited crate always emits; a missing symbol means
/// the scan looked at the wrong (or a truncated) assembly file.
fn expected_symbols(package: &str) -> Vec<Vec<String>> {
    fn hazmat(param_sets: &[&str], functions: &[&str]) -> Vec<Vec<String>> {
        param_sets
            .iter()
            .flat_map(|set| {
                functions.iter().map(move |func| {
                    vec![
                        (*set).to_owned(),
                        String::from("hazmat"),
                        (*func).to_owned(),
                    ]
                })
            })
            .collect()
    }
    let path = |segments: &[&str]| segments.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

    match package {
        "quantaegis-sha3" => vec![
            path(&["keccak", "keccak_f1600"]),
            path(&["Sha3_256", "finalize"]),
            path(&["Shake256", "finalize_xof"]),
        ],
        "quantaegis-drbg" => vec![
            path(&["sha256", "compress_block"]),
            path(&["HmacSha256", "init_into"]),
            path(&["HmacSha256", "try_finalize_into"]),
            path(&["HmacDrbgSha256", "generate"]),
        ],
        "quantaegis-ml-kem" => hazmat(
            &["ml_kem_512", "ml_kem_768", "ml_kem_1024"],
            &["keygen_internal", "encaps_internal", "decaps_internal"],
        ),
        "quantaegis-ml-dsa" => hazmat(
            &["ml_dsa_44", "ml_dsa_65", "ml_dsa_87"],
            &["keygen_internal", "sign_internal", "verify_internal"],
        ),
        "quantaegis-slh-dsa" => hazmat(
            &[
                "slh_dsa_shake_128s",
                "slh_dsa_shake_128f",
                "slh_dsa_shake_192s",
                "slh_dsa_shake_192f",
                "slh_dsa_shake_256s",
                "slh_dsa_shake_256f",
            ],
            &["keygen_internal", "sign_internal", "verify_internal"],
        ),
        "quantaegis-fips" => vec![
            path(&["quantaegis_fips", "cast", "run_pqc_cast"]),
            path(&["quantaegis_fips", "cast", "cast_ml_kem_768"]),
            path(&["quantaegis_fips", "cast", "cast_ml_dsa_44"]),
            path(&["quantaegis_fips", "cast", "cast_ml_dsa_44_ct0"]),
            path(&["quantaegis_fips", "cast", "cast_slh_dsa_128f"]),
            path(&["quantaegis_fips", "self_test_fips202"]),
            path(&["quantaegis_fips", "handles", "HandleTable", "zeroize_all"]),
        ],
        _ => Vec::new(),
    }
}

/// Extracts the `pub fn zeroize_*` routine names declared in `zeroize.rs`.
fn discover_zeroize_routines(source: &str) -> Vec<String> {
    source
        .lines()
        .filter_map(|line| {
            let name = line
                .trim_start()
                .strip_prefix("pub fn ")?
                .split(['(', '<'])
                .next()?
                .trim();
            name.starts_with("zeroize_").then(|| name.to_owned())
        })
        .collect()
}

#[derive(Debug)]
struct DivisionReport {
    instructions: usize,
    functions: usize,
    expected_symbols: usize,
}

fn check_division_free(
    asm: &ParsedAsm,
    expected: &[Vec<String>],
) -> Result<DivisionReport, String> {
    let mut problems = Vec::new();
    if asm.instruction_count == 0 {
        problems.push(String::from(
            "scanned 0 instructions: the assembly is empty or could not be parsed",
        ));
    }

    let violations: Vec<String> = asm
        .functions
        .iter()
        .flat_map(|func| {
            func.instructions
                .iter()
                .filter(|insn| {
                    is_division_mnemonic(&insn.mnemonic) || references_division_helper(insn)
                })
                .map(move |insn| format!("line {} in `{}`: {}", insn.line, func.name, insn.text))
        })
        .collect();
    if !violations.is_empty() {
        problems.push(format!(
            "found {} hardware division instruction(s) or software division call(s):\n    {}",
            violations.len(),
            violations.join("\n    ")
        ));
    }

    let missing: Vec<String> = expected
        .iter()
        .filter(|path| !asm.functions.iter().any(|f| symbol_matches(&f.name, path)))
        .map(|path| path.join("::"))
        .collect();
    if !missing.is_empty() {
        problems.push(format!(
            "{} expected symbol(s) not found in the assembly: {}",
            missing.len(),
            missing.join(", ")
        ));
    }

    if problems.is_empty() {
        Ok(DivisionReport {
            instructions: asm.instruction_count,
            functions: asm
                .functions
                .iter()
                .filter(|f| !f.instructions.is_empty())
                .count(),
            expected_symbols: expected.len(),
        })
    } else {
        Err(problems.join("\n  "))
    }
}

/// Verifies that every routine in `routines` stores zero to non-stack memory; returns one evidence
/// line per checked symbol.
fn check_zeroization(
    asm: &ParsedAsm,
    flavor: Flavor,
    routines: &[String],
) -> Result<Vec<String>, String> {
    let mut evidence = Vec::with_capacity(routines.len());
    for routine in routines {
        let path = [String::from("zeroize"), routine.clone()];
        let mut found = false;
        for func in asm
            .functions
            .iter()
            .filter(|f| symbol_matches(&f.name, &path))
        {
            found = true;
            let insn = zero_store::find_zero_store(func, flavor).ok_or_else(|| {
                format!(
                    "zeroization routine `{routine}` (`{}`) contains no store of zero to non-stack \
                     memory and no zero-fill call; its zeroing stores appear to have been removed \
                     (dead-store elimination)",
                    func.name
                )
            })?;
            evidence.push(format!("{routine}: line {} `{}`", insn.line, insn.text));
        }
        if !found {
            return Err(format!(
                "zeroization routine `{routine}` not found in the assembly"
            ));
        }
    }
    Ok(evidence)
}

fn host_triple() -> Result<String, String> {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| String::from("rustc"));
    let output = Command::new(&rustc)
        .arg("-vV")
        .output()
        .map_err(|e| format!("failed to run `{rustc} -vV`: {e}"))?;
    if !output.status.success() {
        return Err(format!("`{rustc} -vV` failed"));
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .map(|host| host.trim().to_owned())
        .ok_or_else(|| format!("`{rustc} -vV` did not report a host triple"))
}

fn emit_release_asm(pkg: &str, target_dir: &Path, target: Option<&str>) -> Result<PathBuf, String> {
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

    let mut cmd = Command::new("cargo");
    cmd.args([
        "rustc",
        "--release",
        "-p",
        pkg,
        "--lib",
        "--no-default-features",
    ]);
    if matches!(
        pkg,
        "quantaegis-ml-kem" | "quantaegis-ml-dsa" | "quantaegis-slh-dsa"
    ) {
        cmd.args(["--features", "hazmat"]);
    }
    if let Some(triple) = target {
        cmd.args(["--target", triple]);
    }
    let status = cmd
        .args(["--", &emit_arg])
        .env("CARGO_TARGET_DIR", target_dir)
        .status()
        .map_err(|e| format!("failed to spawn cargo rustc for {pkg}: {e}"))?;

    if !status.success() {
        let hint = target.map_or_else(String::new, |triple| {
            format!(" (is the target installed? `rustup target add {triple}`)")
        });
        return Err(format!("cargo rustc --emit=asm failed for {pkg}{hint}"));
    }

    if !asm_path.is_file() {
        return Err(format!(
            "expected assembly output {} was not produced for {pkg}",
            asm_path.display()
        ));
    }

    Ok(asm_path)
}

/// Validates that `triple` is safe to use as a single subdirectory name under `target/asm-audit/`.
fn validate_triple_dir_name(triple: &str) -> Result<(), String> {
    if triple.is_empty()
        || triple.starts_with('.')
        || !triple
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "refusing unsafe target triple `{triple}` as audit directory name"
        ));
    }
    Ok(())
}

/// Runs the audit for `target` (a target triple), or for the host when `None`.
pub(crate) fn run(target: Option<&str>) -> Result<(), String> {
    let triple = match target {
        Some(triple) => triple.to_owned(),
        None => host_triple()?,
    };
    validate_triple_dir_name(&triple)?;
    let flavor = Flavor::from_triple(&triple)?;
    println!("=== [Layer 1] Release Assembly Audit ({triple}) ===");

    let zeroize_source = fs::read_to_string(ZEROIZE_SOURCE)
        .map_err(|e| format!("failed to read {ZEROIZE_SOURCE}: {e}"))?;
    let zeroize_routines = discover_zeroize_routines(&zeroize_source);
    if zeroize_routines.is_empty() {
        return Err(format!(
            "no `pub fn zeroize_*` routines found in {ZEROIZE_SOURCE}"
        ));
    }

    let audit_root = PathBuf::from("target/asm-audit");
    let target_dir = audit_root.join(&triple);
    if target_dir.parent() != Some(audit_root.as_path()) {
        return Err(format!(
            "refusing audit output path outside {}: {}",
            audit_root.display(),
            target_dir.display()
        ));
    }
    // Always start from a clean per-target audit directory so Cargo cannot skip `rustc --emit=asm`
    // via a warm cache fingerprint and parallel runs for different triples do not collide.
    if target_dir.exists() {
        fs::remove_dir_all(&target_dir)
            .map_err(|e| format!("failed to clear {}: {e}", target_dir.display()))?;
    }

    // Audit every crate even if an earlier one fails, so a single run reports all findings.
    let mut failed = Vec::new();
    for &(pkg, label) in DIVISION_AUDITED {
        let routines: &[String] = if pkg == ZEROIZE_CRATE {
            &zeroize_routines
        } else {
            &[]
        };
        if let Err(e) = audit_crate(pkg, label, flavor, target, &target_dir, routines) {
            println!("  [FAIL] {e}");
            failed.push(pkg);
        }
    }

    if let Err(e) = caller_zeroize::run_all(flavor, &triple, target, &target_dir) {
        println!("  [FAIL] {e}");
        failed.push("caller-side-lto");
    }

    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "release assembly audit ({triple}) failed for {}; see the [FAIL] lines above",
            failed.join(", ")
        ))
    }
}

/// Emits and audits one crate: division scan always, zeroization check when `zeroize_routines`
/// is non-empty. Both checks run and all problems are reported together.
fn audit_crate(
    pkg: &str,
    label: &str,
    flavor: Flavor,
    target: Option<&str>,
    target_dir: &Path,
    zeroize_routines: &[String],
) -> Result<(), String> {
    let asm_path = emit_release_asm(pkg, target_dir, target)?;
    let context = |e: String| format!("{pkg} ({}): {e}", asm_path.display());
    let text = fs::read_to_string(&asm_path)
        .map_err(|e| format!("failed to read {}: {e}", asm_path.display()))?;
    let asm = parse_asm(&text, flavor).map_err(context)?;

    let expected = if zeroize_routines.is_empty() {
        expected_symbols(pkg)
    } else {
        zeroize_routines
            .iter()
            .map(|routine| vec![String::from("zeroize"), routine.clone()])
            .collect()
    };
    let mut problems = Vec::new();
    match check_division_free(&asm, &expected) {
        Ok(report) => println!(
            "  [PASS] {pkg} ({}): scanned {} instructions in {} functions, {}/{} expected symbols present -> 0 hardware division instructions, 0 software division calls ({label})",
            asm_path.display(),
            report.instructions,
            report.functions,
            report.expected_symbols,
            report.expected_symbols,
        ),
        Err(e) => problems.push(e),
    }

    if !zeroize_routines.is_empty() {
        match check_zeroization(&asm, flavor, zeroize_routines) {
            Ok(evidence) => {
                println!(
                    "  [PASS] {pkg}: {}/{} zeroize_* routines store zero to non-stack memory in their own release codegen (caller-side Fat-LTO retention is verified below)",
                    zeroize_routines.len(),
                    zeroize_routines.len(),
                );
                for line in evidence {
                    println!("         {line}");
                }
            }
            Err(e) => problems.push(e),
        }
    }

    if problems.is_empty() {
        Ok(())
    } else {
        Err(context(problems.join("\n  ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flavor(triple: &str) -> Flavor {
        Flavor::from_triple(triple).unwrap_or_else(|e| unreachable!("{e}"))
    }

    fn parse(text: &str, triple: &str) -> ParsedAsm {
        parse_asm(text, flavor(triple)).unwrap_or_else(|e| unreachable!("{e}"))
    }

    fn path(segments: &[&str]) -> Vec<String> {
        segments.iter().map(|s| (*s).to_owned()).collect()
    }

    const DECAPS_SYMBOL: &str =
        "_ZN17quantaegis_ml_kem10ml_kem_7686hazmat15decaps_internal17h0123456789abcdefE";

    #[test]
    fn zero_instruction_scan_fails() {
        let asm = parse("", "x86_64-unknown-linux-gnu");
        let err = check_division_free(&asm, &[]).err().unwrap_or_default();
        assert!(err.contains("scanned 0 instructions"), "{err}");

        // Only directives and labels: still nothing scanned.
        let asm = parse(
            "\t.text\n\t.globl\tfoo\nfoo:\n\t.cfi_startproc\n",
            "x86_64-unknown-linux-gnu",
        );
        assert!(check_division_free(&asm, &[]).is_err());
    }

    #[test]
    fn missing_expected_symbol_fails() {
        let text = format!("{DECAPS_SYMBOL}:\n\tmovq\t%rdi, %rax\n\tretq\n");
        let asm = parse(&text, "x86_64-unknown-linux-gnu");
        let present = [path(&["ml_kem_768", "hazmat", "decaps_internal"])];
        assert!(check_division_free(&asm, &present).is_ok());

        let missing = [
            path(&["ml_kem_768", "hazmat", "decaps_internal"]),
            path(&["ml_kem_1024", "hazmat", "decaps_internal"]),
        ];
        let err = check_division_free(&asm, &missing)
            .err()
            .unwrap_or_default();
        assert!(
            err.contains("ml_kem_1024::hazmat::decaps_internal"),
            "{err}"
        );
    }

    #[test]
    fn symbol_matching_handles_legacy_and_v0_mangling() {
        let wanted = path(&["ml_kem_768", "hazmat", "decaps_internal"]);
        assert!(symbol_matches(DECAPS_SYMBOL, &wanted));
        assert!(symbol_matches(
            "_RNvNtNtCs1a2b3c_17quantaegis_ml_kem10ml_kem_7686hazmat15decaps_internal",
            &wanted
        ));
        assert!(symbol_matches(&format!("_{DECAPS_SYMBOL}"), &wanted));
        assert!(!symbol_matches(
            "_ZN17quantaegis_ml_kem10ml_kem_7686hazmat15encaps_internal17h0123456789abcdefE",
            &wanted
        ));
        assert!(!symbol_matches(
            "_ZN17quantaegis_ml_kem11ml_kem_10246hazmat15decaps_internal17h0123456789abcdefE",
            &wanted
        ));
        // Nested inner helper MUST NOT satisfy a parent symbol expectation.
        assert!(!symbol_matches(
            "_ZN15quantaegis_fips4cast14cast_ml_dsa_4411step_keygen17h0123456789abcdefE",
            &path(&["cast", "cast_ml_dsa_44"])
        ));
        // Intervening path segment (`cast::helper::cast_ml_dsa_44`) MUST NOT match `cast::cast_ml_dsa_44`.
        assert!(!symbol_matches(
            "_ZN15quantaegis_fips4cast6helper14cast_ml_dsa_4417h0123456789abcdefE",
            &path(&["cast", "cast_ml_dsa_44"])
        ));
        assert!(!symbol_matches(
            "_RNvNtNtCs1a2b3c_15quantaegis_fips4cast6helper14cast_ml_dsa_44",
            &path(&["cast", "cast_ml_dsa_44"])
        ));
        assert!(symbol_matches(
            "_ZN15quantaegis_fips4cast14cast_ml_dsa_4417h0123456789abcdefE.llvm.42",
            &path(&["cast", "cast_ml_dsa_44"])
        ));
        // Real RFC 2603 v0 inherent-impl symbols (`M` + backref `B<base62>_`, default in Rust 1.100+).
        assert!(symbol_matches(
            "_RNvMCs4ZhKvSGSst4_15quantaegis_sha3NtB2_8Sha3_2568finalize",
            &path(&["Sha3_256", "finalize"])
        ));
        assert!(symbol_matches(
            "_RNvMs9_Cs4ZhKvSGSst4_15quantaegis_sha3NtB5_8Shake25612finalize_xof",
            &path(&["Shake256", "finalize_xof"])
        ));
        assert!(symbol_matches(
            "_RNvMs3_NtCs1HVD0ef9PBr_15quantaegis_fips7handlesNtB5_11HandleTable11zeroize_all",
            &path(&["quantaegis_fips", "handles", "HandleTable", "zeroize_all"])
        ));
        assert!(!symbol_matches(
            "_RNvNvNtCs1HVD0ef9PBr_15quantaegis_fips4cast14cast_ml_dsa_4411step_keygen",
            &path(&["quantaegis_fips", "cast", "cast_ml_dsa_44"])
        ));
    }

    #[test]
    fn x86_division_detected() {
        let asm = parse(
            "foo:\n\tdivq\t%rcx\n\tidivl\t%ecx\n\tretq\n",
            "x86_64-unknown-linux-gnu",
        );
        let err = check_division_free(&asm, &[]).err().unwrap_or_default();
        assert!(err.contains("found 2 hardware division"), "{err}");
    }

    #[test]
    fn wasm_division_detected_without_false_positives() {
        let text = "\
_ZN3foo3bar17h0123456789abcdefE:
\t.functype\t_ZN3foo3bar17h0123456789abcdefE (i32, i32) -> (i32)
\tlocal.get\t0
\tlocal.get\t1
\ti32.div_u
\tlocal.get\t1
\ti64.rem_s
\tf64.div
\tcall\t_ZN4core3num7div_rem17h0123456789abcdefE
\tend_function
";
        let asm = parse(text, "wasm32-unknown-unknown");
        let err = check_division_free(&asm, &[]).err().unwrap_or_default();
        assert!(err.contains("found 2 hardware division"), "{err}");
        assert!(
            err.contains("i32.div_u") && err.contains("i64.rem_s"),
            "{err}"
        );

        for name in [
            "i32.div_s",
            "i64.div_u",
            "i64.div_s",
            "i32.rem_u",
            "i32.rem_s",
            "i64.rem_u",
        ] {
            assert!(is_division_mnemonic(name), "{name}");
        }
        for benign in ["f32.div", "f64.div", "i32.add", "i32.shr_u", "i64.mul"] {
            assert!(!is_division_mnemonic(benign), "{benign}");
        }
    }

    #[test]
    fn riscv_division_detected_without_false_positives() {
        let text = "\
foo:
\tdivu\ta0, a0, a1
\tremw\ta0, a1, a2
\tfdiv.d\tfa0, fa0, fa1
\tcall\tdiv_table_lookup
\tret
";
        let asm = parse(text, "riscv64gc-unknown-linux-gnu");
        let err = check_division_free(&asm, &[]).err().unwrap_or_default();
        assert!(err.contains("found 2 hardware division"), "{err}");

        for name in [
            "div", "divu", "divw", "divuw", "rem", "remu", "remw", "remuw",
        ] {
            assert!(is_division_mnemonic(name), "{name}");
        }
    }

    #[test]
    fn arm_and_aarch64_division_detected() {
        for name in [
            "udiv", "sdiv", "udiv.w", "sdivne", "udiveq", "udivr", "sdivr",
        ] {
            assert!(is_division_mnemonic(name), "{name}");
        }
        for benign in ["vdiv.f32", "fdiv", "udivx", "sdivxx"] {
            assert!(!is_division_mnemonic(benign), "{benign}");
        }
    }

    #[test]
    fn software_division_helper_calls_detected() {
        for (text, triple) in [
            (
                "foo:\n\tcallq\t__udivti3@PLT\n\tretq\n",
                "x86_64-unknown-linux-gnu",
            ),
            ("foo:\n\tjmp\t__umodti3@PLT\n", "x86_64-unknown-linux-gnu"),
            ("foo:\n\tcallq\t___udivti3\n\tretq\n", "x86_64-apple-darwin"),
            (
                "foo:\n\tbl\t__aeabi_uldivmod\n\tbx\tlr\n",
                "thumbv7em-none-eabihf",
            ),
            (
                "foo:\n\tbl\t__aeabi_uidiv(PLT)\n\tbx\tlr\n",
                "thumbv7em-none-eabihf",
            ),
            ("foo:\n\tb\t__aeabi_idivmod\n", "thumbv7em-none-eabihf"),
            (
                "foo:\n\tbl\t__udivti3\n\tret\n",
                "aarch64-unknown-linux-gnu",
            ),
            (
                "foo:\n\tcall\t__umoddi3\n\tret\n",
                "riscv32imac-unknown-none-elf",
            ),
            (
                "foo:\n\tcall\t__udivti3\n\tend_function\n",
                "wasm32-unknown-unknown",
            ),
        ] {
            let asm = parse(text, triple);
            let err = check_division_free(&asm, &[]).err().unwrap_or_default();
            assert!(
                err.contains("found 1 hardware division"),
                "{triple}: {text:?}: {err}"
            );
        }
        // Other runtime calls, and Rust symbols that contain a helper's name, are not flagged.
        for (text, triple) in [
            (
                "foo:\n\tcallq\tmemset@PLT\n\tretq\n",
                "x86_64-unknown-linux-gnu",
            ),
            (
                "foo:\n\tcallq\t__multi3@PLT\n\tretq\n",
                "x86_64-unknown-linux-gnu",
            ),
            (
                "foo:\n\tcallq\t_ZN3foo9__udivti317h0123456789abcdefE\n\tretq\n",
                "x86_64-unknown-linux-gnu",
            ),
            (
                "foo:\n\tbl\t__aeabi_memclr\n\tbx\tlr\n",
                "thumbv7em-none-eabihf",
            ),
        ] {
            let asm = parse(text, triple);
            assert!(check_division_free(&asm, &[]).is_ok(), "{triple}: {text:?}");
        }
    }

    #[test]
    fn identifiers_and_float_divisions_are_not_flagged() {
        let text = "\
div:
_ZN4core3num7div_rem17h0123456789abcdefE:
\tdivps\t%xmm1, %xmm0
\tdivsd\t%xmm1, %xmm0
\tvdivpd\t%ymm1, %ymm2, %ymm0
\tleaq\tdiv_table(%rip), %rax
\tcallq\t_ZN4core3num7div_rem17h0123456789abcdefE
\tretq
";
        let asm = parse(text, "x86_64-unknown-linux-gnu");
        assert!(check_division_free(&asm, &[]).is_ok());
    }

    #[test]
    fn comments_are_stripped_per_architecture() {
        // `#0` is an immediate on AArch64, `//` starts a comment there.
        let asm = parse(
            "foo:\n\tmov\tw0, #0 // divq here is a comment\n\tret\n",
            "aarch64-unknown-linux-gnu",
        );
        assert_eq!(asm.instruction_count, 2);
        assert_eq!(asm.functions[0].instructions[0].operands, ["w0", "#0"]);
        assert!(check_division_free(&asm, &[]).is_ok());

        let asm = parse(
            "_foo:\n\tmov\tw0, #0 ; udiv\n\tret\n",
            "aarch64-apple-darwin",
        );
        assert!(check_division_free(&asm, &[]).is_ok());

        let asm = parse(
            "foo:                # @foo\n\txorl\t%eax, %eax # divq\n\tretq\n",
            "x86_64-unknown-linux-gnu",
        );
        assert_eq!(asm.functions[0].name, "foo");
        assert!(check_division_free(&asm, &[]).is_ok());
    }

    #[test]
    fn macho_local_labels_do_not_split_functions() {
        let asm = parse(
            "__ZN3foo3bar17h0123456789abcdefE:\n\tcbz\tx1, LBB0_2\nLBB0_2:\n\tret\nLfunc_end0:\n",
            "aarch64-apple-darwin",
        );
        assert_eq!(asm.functions.len(), 1);
        assert_eq!(asm.functions[0].instructions.len(), 2);
    }

    #[test]
    fn intel_syntax_is_rejected() {
        let text = "\t.intel_syntax noprefix\nfoo:\n\tmov\tbyte ptr [rdi], 0\n\tret\n";
        assert!(parse_asm(text, flavor("x86_64-unknown-linux-gnu")).is_err());
        // Inline-asm blocks may switch syntax locally.
        let text = "foo:\n#APP\n\t.intel_syntax noprefix\n\tnop\n\t.att_syntax\n#NO_APP\n\tretq\n";
        assert!(parse_asm(text, flavor("x86_64-unknown-linux-gnu")).is_ok());
    }

    #[test]
    fn operands_are_split_at_top_level_commas() {
        assert_eq!(split_operands("$0, (%rdi,%rcx,8)"), ["$0", "(%rdi,%rcx,8)"]);
        assert_eq!(
            split_operands("{ v0.16b, v1.16b }, [x0, #16]"),
            ["{ v0.16b, v1.16b }", "[x0, #16]"]
        );
        assert_eq!(split_operands(""), Vec::<&str>::new());
    }

    #[test]
    fn zeroize_routines_are_discovered_from_source() {
        let routines = discover_zeroize_routines(
            &fs::read_to_string(ZEROIZE_SOURCE).unwrap_or_else(|e| unreachable!("{e}")),
        );
        for name in [
            "zeroize_bytes",
            "zeroize_u16s",
            "zeroize_i16s",
            "zeroize_u32s",
            "zeroize_i32s",
            "zeroize_u64s",
        ] {
            assert!(routines.iter().any(|r| r == name), "{name}: {routines:?}");
        }
        assert!(routines.iter().all(|r| r.starts_with("zeroize_")));
    }

    #[test]
    fn missing_zeroize_routine_fails() {
        let text = "_ZN15quantaegis_core7zeroize13zeroize_bytes17h0123456789abcdefE:\n\tmovb\t$0, (%rdi)\n\tretq\n";
        let asm = parse(text, "x86_64-unknown-linux-gnu");
        let f = flavor("x86_64-unknown-linux-gnu");
        assert!(check_zeroization(&asm, f, &[String::from("zeroize_bytes")]).is_ok());
        assert!(check_zeroization(&asm, f, &[String::from("zeroize_i16s")]).is_err());
    }

    #[test]
    fn expected_symbols_cover_all_division_audited_crates() {
        for &(pkg, _) in DIVISION_AUDITED {
            if pkg != ZEROIZE_CRATE {
                assert!(!expected_symbols(pkg).is_empty(), "{pkg}");
            }
        }
    }

    #[test]
    fn target_dir_name_rejects_traversal_and_separators() {
        assert!(validate_triple_dir_name("x86_64-unknown-linux-gnu").is_ok());
        assert!(validate_triple_dir_name("thumbv7em-none-eabihf").is_ok());
        for bad in [
            "",
            ".",
            "..",
            "../x86_64",
            "x86_64/../../etc",
            "x86_64\\foo",
            "C:x86_64",
            "x86_64 foo",
        ] {
            assert!(validate_triple_dir_name(bad).is_err(), "{bad:?}");
        }
    }
}
