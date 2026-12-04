//! Recognises "a store of zero to non-stack memory" in the assembly of a single function.
//!
//! Register-machine targets are scanned linearly while tracking which registers currently hold
//! zero (the latest definition in program order wins); WebAssembly uses a small operand-stack model.
//! Unknown instructions conservatively invalidate the registers (or stack slots) they may write, so
//! the recognisers can produce false failures on unusual code. A register-to-register move, or a
//! spill of a non-zero value, is never counted as a zeroing store.
//!
//! This is a syntactic check, not a proof. "Stack" means "addressed relative to the stack
//! pointer": a zero written through a frame pointer or through a register copied from the stack
//! pointer, and a `memset`/`bzero` call whose destination is a stack address, are accepted.
//! Partial-register writes and a few rarely emitted instructions are modelled coarsely. See the
//! limitations in the parent module's documentation.

use std::collections::{BTreeMap, BTreeSet};

use super::{ARM_CONDITION_CODES, Arch, AsmFunction, Flavor, Instruction};

/// Returns the first instruction of `func` that provably writes zero to memory not addressed
/// relative to the stack pointer, or calls a zero-fill routine with a zero fill value.
pub(super) fn find_zero_store(func: &AsmFunction, flavor: Flavor) -> Option<&Instruction> {
    if flavor.arch == Arch::Wasm {
        return wasm::find_zero_store(func);
    }
    let mut zeroed = BTreeSet::new();
    for insn in &func.instructions {
        let stores_zero = match flavor.arch {
            Arch::X86_64 => x86::step(insn, flavor, &mut zeroed),
            Arch::AArch64 => aarch64::step(insn, flavor, &mut zeroed),
            Arch::Arm => arm::step(insn, flavor, &mut zeroed),
            Arch::RiscV => riscv::step(insn, flavor, &mut zeroed),
            Arch::Wasm => false,
        };
        if stores_zero {
            return Some(insn);
        }
    }
    None
}

/// Whether `literal` (without `$`/`#` prefix) is a numeric zero (`0`, `0x0`, `0000000000000000`).
fn is_zero_literal(literal: &str) -> bool {
    let s = literal.trim();
    let digits = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    !digits.is_empty()
        && digits.bytes().any(|b| b == b'0')
        && digits.bytes().all(|b| b == b'0' || b == b'.')
}

/// Library routines that fill memory.
#[derive(Clone, Copy)]
enum FillCallee {
    /// Always writes zeros (`bzero`, `__aeabi_memclr*`).
    Zero,
    /// Writes the byte passed as argument `value_arg` of `arity` arguments (`memset`, ...).
    Value { value_arg: usize, arity: usize },
}

/// Normalises a call operand (`*memset@GOTPCREL(%rip)`, `_memset`, `memset@plt`) to a bare name.
fn call_target(operand: &str) -> &str {
    operand
        .trim_start_matches('*')
        .split(['@', '('])
        .next()
        .unwrap_or_default()
        .trim_start_matches('_')
}

fn fill_callee(name: &str) -> Option<FillCallee> {
    match name {
        "bzero" | "explicit_bzero" | "aeabi_memclr" | "aeabi_memclr4" | "aeabi_memclr8" => {
            Some(FillCallee::Zero)
        }
        "memset" => Some(FillCallee::Value {
            value_arg: 1,
            arity: 3,
        }),
        "memset_chk" => Some(FillCallee::Value {
            value_arg: 1,
            arity: 4,
        }),
        "aeabi_memset" | "aeabi_memset4" | "aeabi_memset8" => Some(FillCallee::Value {
            value_arg: 2,
            arity: 3,
        }),
        _ => None,
    }
}

/// Register family holding integer argument `index` under the target's C calling convention.
fn int_arg_register(flavor: Flavor, index: usize) -> Option<String> {
    let named = |regs: &[&str]| regs.get(index).map(|r| (*r).to_owned());
    match flavor.arch {
        Arch::X86_64 if flavor.windows => named(&["c", "d", "r8", "r9"]),
        Arch::X86_64 => named(&["di", "si", "d", "c", "r8", "r9"]),
        Arch::AArch64 => (index < 8).then(|| format!("r{index}")),
        Arch::Arm => (index < 4).then(|| format!("r{index}")),
        Arch::RiscV => (index < 8).then(|| format!("a{index}")),
        Arch::Wasm => None,
    }
}

/// Whether calling `operand` zero-fills memory given the registers currently known to be zero.
fn is_zero_fill_call(operand: Option<&String>, flavor: Flavor, zeroed: &BTreeSet<String>) -> bool {
    match operand.and_then(|op| fill_callee(call_target(op))) {
        Some(FillCallee::Zero) => true,
        Some(FillCallee::Value { value_arg, .. }) => {
            int_arg_register(flavor, value_arg).is_some_and(|reg| zeroed.contains(&reg))
        }
        None => false,
    }
}

/// Expands a register list operand (`{ v0.16b, v1.16b }`, `{r4, r5}`) into its elements.
fn expand_register_list(operand: &str) -> Vec<&str> {
    match operand
        .strip_prefix('{')
        .and_then(|inner| inner.strip_suffix('}'))
    {
        Some(inner) => inner
            .split([',', '-'])
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .collect(),
        None => vec![operand],
    }
}

/// `x86_64` in AT&T syntax (`op src, dst`).
mod x86 {
    use super::{BTreeSet, Flavor, Instruction, is_zero_fill_call, is_zero_literal};

    /// Same-register zeroing idioms (`xorl %eax, %eax`, `pxor %xmm0, %xmm0`,
    /// `vpxor %xmm0, %xmm0, %xmm0`).
    const ZERO_IDIOMS: &[&str] = &[
        "xor", "xorb", "xorw", "xorl", "xorq", "sub", "subb", "subw", "subl", "subq", "pxor",
        "xorps", "xorpd", "vpxor", "vpxord", "vpxorq", "vxorps", "vxorpd",
    ];

    /// Mnemonic prefixes with register outputs other than (or in addition to) the last operand.
    const IMPLICIT_WRITERS: &[&str] = &[
        "mul", "imul", "div", "idiv", "cqto", "cltd", "cltq", "cwtl", "cwtd", "cbtw", "cpuid",
        "rdtsc", "rdrand", "rdseed", "rep", "stos", "lods", "movs", "scas", "cmps", "xchg", "xadd",
        "cmpxchg", "lahf", "syscall", "xgetbv", "pop",
    ];

    /// Register family of `%reg` operands (`%eax` and `%rax` share `a`, `%xmm0`/`%ymm0` share `v0`).
    fn reg(operand: &str) -> Option<String> {
        let name = operand.strip_prefix('%')?.to_ascii_lowercase();
        if name.contains(':') {
            // Segment-prefixed memory operand such as `%fs:(%rax)`.
            return None;
        }
        let family = match name.as_str() {
            "rax" | "eax" | "ax" | "al" | "ah" => "a",
            "rbx" | "ebx" | "bx" | "bl" | "bh" => "b",
            "rcx" | "ecx" | "cx" | "cl" | "ch" => "c",
            "rdx" | "edx" | "dx" | "dl" | "dh" => "d",
            "rsi" | "esi" | "si" | "sil" => "si",
            "rdi" | "edi" | "di" | "dil" => "di",
            "rbp" | "ebp" | "bp" | "bpl" => "bp",
            "rsp" | "esp" | "sp" | "spl" => "sp",
            _ => {
                let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
                if let Some(n) = name
                    .strip_prefix('r')
                    .map(|rest| rest.trim_end_matches(['d', 'w', 'b']))
                    && digits(n)
                {
                    return Some(format!("r{n}"));
                }
                for prefix in ["xmm", "ymm", "zmm"] {
                    if let Some(n) = name.strip_prefix(prefix)
                        && digits(n)
                    {
                        return Some(format!("v{n}"));
                    }
                }
                return Some(name);
            }
        };
        Some(family.to_owned())
    }

    fn is_zero_imm(operand: &str) -> bool {
        operand.strip_prefix('$').is_some_and(is_zero_literal)
    }

    fn is_memory(operand: &str) -> bool {
        !operand.is_empty()
            && !operand.starts_with('$')
            && (operand.contains('(') || !operand.starts_with('%'))
    }

    /// Whether a memory operand is addressed off `%rsp` (the function's own stack frame).
    fn is_stack_relative(operand: &str) -> bool {
        operand
            .split_once('(')
            .and_then(|(_, inner)| inner.split([',', ')']).next())
            .and_then(|base| reg(base.trim()))
            .is_some_and(|family| family == "sp")
    }

    pub(super) fn step(insn: &Instruction, flavor: Flavor, zeroed: &mut BTreeSet<String>) -> bool {
        let m = insn.mnemonic.as_str();
        let ops = insn.operands.as_slice();

        if m.starts_with("call") || m.starts_with("jmp") {
            let fill = is_zero_fill_call(ops.first(), flavor, zeroed);
            if m.starts_with("call") {
                zeroed.clear();
            }
            return fill;
        }

        if ZERO_IDIOMS.contains(&m) {
            match ops {
                [a, b] if a == b && reg(a).is_some() => {
                    zeroed.extend(reg(b));
                    return false;
                }
                [a, b, dst] if a == b && reg(a).is_some() => {
                    zeroed.extend(reg(dst));
                    return false;
                }
                _ => {}
            }
        }

        if (m.starts_with("mov") || m.starts_with("vmov"))
            && let [src, dst] = ops
        {
            let src_is_zero = is_zero_imm(src) || reg(src).is_some_and(|r| zeroed.contains(&r));
            if let Some(dst_reg) = reg(dst) {
                // Register-to-register (or immediate-to-register) move: never a store.
                if src_is_zero {
                    zeroed.insert(dst_reg);
                } else {
                    zeroed.remove(&dst_reg);
                }
                return false;
            }
            return src_is_zero && is_memory(dst) && !is_stack_relative(dst);
        }

        if IMPLICIT_WRITERS.iter().any(|prefix| m.starts_with(prefix)) {
            zeroed.clear();
        } else if let Some(dst_reg) = ops.last().and_then(|op| reg(op)) {
            zeroed.remove(&dst_reg);
        }
        false
    }
}

/// `AArch64` (`op dst, src`; stores are `op src, [base, ...]`).
mod aarch64 {
    use super::{
        BTreeSet, Flavor, Instruction, expand_register_list, is_zero_fill_call, is_zero_literal,
    };

    const STORES: &[&str] = &[
        "str", "strb", "strh", "stur", "sturb", "sturh", "stp", "stnp", "stlr", "stlrb", "stlrh",
        "stlur", "stlurb", "stlurh", "st1", "st2", "st3", "st4",
    ];

    /// Instructions whose first operand is read, not written.
    const NON_WRITING: &[&str] = &[
        "cmp", "cmn", "tst", "fcmp", "fcmpe", "ccmp", "ccmn", "fccmp", "cbz", "cbnz", "tbz",
        "tbnz", "ret", "br", "b", "prfm", "dmb", "dsb", "isb", "nop", "hint", "bti", "csdb",
    ];

    /// Register family: `x1`/`w1` -> `r1`; `v0`/`q0`/`d0`/`s0` -> `v0`; `xzr`/`wzr` -> `zr`.
    fn reg(operand: &str) -> Option<String> {
        let name = operand.trim().to_ascii_lowercase();
        let base = name.split(['.', '[']).next().unwrap_or_default();
        match base {
            "xzr" | "wzr" => return Some(String::from("zr")),
            "sp" | "wsp" => return Some(String::from("sp")),
            "fp" => return Some(String::from("r29")),
            "lr" => return Some(String::from("r30")),
            _ => {}
        }
        let mut chars = base.chars();
        let kind = chars.next()?;
        let num = chars.as_str();
        if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        match kind {
            'x' | 'w' => Some(format!("r{num}")),
            'v' | 'q' | 'd' | 's' | 'h' | 'b' | 'z' => Some(format!("v{num}")),
            'p' => Some(format!("p{num}")),
            _ => None,
        }
    }

    fn is_zero(operand: &str, zeroed: &BTreeSet<String>) -> bool {
        reg(operand).is_some_and(|r| r == "zr" || zeroed.contains(&r))
    }

    fn is_zero_imm(operand: &str) -> bool {
        operand
            .trim()
            .strip_prefix('#')
            .is_some_and(is_zero_literal)
    }

    fn set(zeroed: &mut BTreeSet<String>, operand: &str, is_zero: bool) {
        if let Some(r) = reg(operand).filter(|r| r != "zr") {
            if is_zero {
                zeroed.insert(r);
            } else {
                zeroed.remove(&r);
            }
        }
    }

    fn mem_base(operand: &str) -> Option<String> {
        operand
            .strip_prefix('[')
            .and_then(|inner| inner.split([',', ']']).next())
            .and_then(reg)
    }

    pub(super) fn step(insn: &Instruction, flavor: Flavor, zeroed: &mut BTreeSet<String>) -> bool {
        let m = insn.mnemonic.as_str();
        let ops = insn.operands.as_slice();

        if m == "bl" || m == "b" {
            let fill = is_zero_fill_call(ops.first(), flavor, zeroed);
            if m == "bl" {
                zeroed.clear();
            }
            return fill;
        }
        if m.starts_with("blr") {
            zeroed.clear();
            return false;
        }

        if STORES.contains(&m) || m.starts_with("st1") {
            let Some(mem) = ops.iter().position(|op| op.starts_with('[')) else {
                return false;
            };
            if mem_base(&ops[mem]).is_some_and(|base| base == "sp") {
                return false;
            }
            return ops[..mem]
                .iter()
                .flat_map(|op| expand_register_list(op))
                .any(|src| is_zero(src, zeroed));
        }

        match (m, ops) {
            ("mov" | "movz" | "fmov" | "dup" | "movi", [dst, src, ..]) => {
                let value_is_zero = is_zero(src, zeroed) || is_zero_imm(src);
                set(zeroed, dst, value_is_zero);
                return false;
            }
            ("eor", [dst, a, b]) if a == b => {
                set(zeroed, dst, true);
                return false;
            }
            _ => {}
        }

        if NON_WRITING.contains(&m) || m.starts_with("b.") {
            return false;
        }
        let written = if ["ldp", "ldnp", "ldxp", "ldaxp"]
            .iter()
            .any(|p| m.starts_with(p))
        {
            2
        } else {
            1
        };
        for op in ops.iter().take(written) {
            set(zeroed, op, false);
        }
        false
    }
}

/// Arm / Thumb-2 (best effort).
mod arm {
    use super::{
        ARM_CONDITION_CODES, BTreeSet, Flavor, Instruction, expand_register_list,
        is_zero_fill_call, is_zero_literal,
    };

    /// Register names including the aliases they overlap (`q8` = `d16:d17`).
    fn regs(operand: &str) -> Vec<String> {
        let name = operand.trim().trim_end_matches('!').to_ascii_lowercase();
        let canonical = match name.as_str() {
            "sp" | "r13" => "sp",
            "lr" => "r14",
            "pc" => "r15",
            "ip" => "r12",
            "fp" => "r11",
            "sl" => "r10",
            "sb" => "r9",
            other => other,
        };
        let mut out = vec![canonical.to_owned()];
        if let Some(q) = canonical
            .strip_prefix('q')
            .and_then(|n| n.parse::<u32>().ok())
        {
            out.push(format!("d{}", 2 * q));
            out.push(format!("d{}", 2 * q + 1));
        }
        out
    }

    fn is_zero(operand: &str, zeroed: &BTreeSet<String>) -> bool {
        regs(operand).first().is_some_and(|r| zeroed.contains(r))
    }

    fn is_zero_imm(operand: &str) -> bool {
        operand
            .trim()
            .strip_prefix('#')
            .is_some_and(is_zero_literal)
    }

    fn set(zeroed: &mut BTreeSet<String>, operand: &str, is_zero: bool) {
        for r in regs(operand) {
            if is_zero {
                zeroed.insert(r);
            } else {
                zeroed.remove(&r);
            }
        }
    }

    fn is_stack(operand: &str) -> bool {
        regs(
            operand
                .trim_start_matches('[')
                .split([',', ']'])
                .next()
                .unwrap_or_default(),
        )
        .first()
        .is_some_and(|r| r == "sp")
    }

    fn is_call(stem: &str) -> bool {
        matches!(stem, "bl" | "blx")
            || stem
                .strip_prefix("blx")
                .or_else(|| stem.strip_prefix("bl"))
                .is_some_and(|cond| ARM_CONDITION_CODES.contains(&cond))
    }

    fn is_tail_branch(stem: &str) -> bool {
        stem == "b"
            || stem
                .strip_prefix('b')
                .is_some_and(|cond| ARM_CONDITION_CODES.contains(&cond))
    }

    fn is_branch(stem: &str) -> bool {
        is_tail_branch(stem) || matches!(stem, "bx" | "cbz" | "cbnz")
    }

    pub(super) fn step(insn: &Instruction, flavor: Flavor, zeroed: &mut BTreeSet<String>) -> bool {
        // Drop width qualifiers / data types (`str.w`, `vst1.64`).
        let stem = insn.mnemonic.split('.').next().unwrap_or_default();
        let ops = insn.operands.as_slice();

        if is_call(stem) {
            let fill = is_zero_fill_call(ops.first(), flavor, zeroed);
            zeroed.clear();
            return fill;
        }
        if is_tail_branch(stem) {
            return is_zero_fill_call(ops.first(), flavor, zeroed);
        }

        if (stem.starts_with("str") && !stem.starts_with("strex")) || stem.starts_with("vst") {
            if stem.starts_with("vstm") {
                return ops.first().is_some_and(|base| !is_stack(base))
                    && ops[1..]
                        .iter()
                        .flat_map(|op| expand_register_list(op))
                        .any(|src| is_zero(src, zeroed));
            }
            let Some(mem) = ops.iter().position(|op| op.starts_with('[')) else {
                return false;
            };
            return !is_stack(&ops[mem])
                && ops[..mem]
                    .iter()
                    .flat_map(|op| expand_register_list(op))
                    .any(|src| is_zero(src, zeroed));
        }
        if stem.starts_with("stm") {
            return ops.first().is_some_and(|base| !is_stack(base))
                && ops[1..]
                    .iter()
                    .flat_map(|op| expand_register_list(op))
                    .any(|src| is_zero(src, zeroed));
        }
        if matches!(stem, "push" | "vpush") {
            return false;
        }

        match (stem, ops) {
            ("mov" | "movs" | "movw" | "vmov", [dst, src]) => {
                let value_is_zero = is_zero_imm(src) || is_zero(src, zeroed);
                set(zeroed, dst, value_is_zero);
                return false;
            }
            ("eor" | "eors" | "veor", [dst, a, b]) if a == b => {
                set(zeroed, dst, true);
                return false;
            }
            _ => {}
        }

        if is_branch(stem)
            || stem.starts_with("it")
            || matches!(
                stem,
                "cmp" | "cmn" | "tst" | "teq" | "vcmp" | "vcmpe" | "nop" | "dmb" | "dsb" | "isb"
            )
        {
            return false;
        }
        if matches!(stem, "pop" | "vpop") || stem.starts_with("ldm") || stem.starts_with("vldm") {
            zeroed.clear();
            return false;
        }
        let written = if stem.starts_with("ldrd") { 2 } else { 1 };
        for op in ops.iter().take(written) {
            set(zeroed, op, false);
        }
        false
    }
}

/// RISC-V (best effort; `op dst, src`, stores are `op src, off(base)`).
mod riscv {
    use super::{BTreeSet, Flavor, Instruction, is_zero_fill_call, is_zero_literal};

    const STORES: &[&str] = &[
        "sb", "sh", "sw", "sd", "fsh", "fsw", "fsd", "c.sw", "c.sd", "c.fsw", "c.fsd", "c.swsp",
        "c.sdsp",
    ];

    const NON_WRITING: &[&str] = &[
        "beq", "bne", "blt", "bge", "bltu", "bgeu", "beqz", "bnez", "blez", "bgez", "bltz", "bgtz",
        "bgt", "ble", "bgtu", "bleu", "j", "jr", "ret", "nop", "fence",
    ];

    fn reg(operand: &str) -> String {
        let name = operand.trim().to_ascii_lowercase();
        if name == "x0" {
            String::from("zero")
        } else {
            name
        }
    }

    fn is_zero(operand: &str, zeroed: &BTreeSet<String>) -> bool {
        let r = reg(operand);
        r == "zero" || zeroed.contains(&r)
    }

    fn set(zeroed: &mut BTreeSet<String>, operand: &str, is_zero: bool) {
        let r = reg(operand);
        if r == "zero" {
            return;
        }
        if is_zero {
            zeroed.insert(r);
        } else {
            zeroed.remove(&r);
        }
    }

    fn is_stack(operand: &str) -> bool {
        operand
            .split_once('(')
            .and_then(|(_, inner)| inner.strip_suffix(')'))
            .is_some_and(|base| reg(base) == "sp")
    }

    pub(super) fn step(insn: &Instruction, flavor: Flavor, zeroed: &mut BTreeSet<String>) -> bool {
        let m = insn.mnemonic.as_str();
        let ops = insn.operands.as_slice();

        if matches!(m, "call" | "tail" | "jal") {
            let fill = is_zero_fill_call(ops.last(), flavor, zeroed);
            if m != "tail" {
                zeroed.clear();
            }
            return fill;
        }
        if m == "jalr" {
            zeroed.clear();
            return false;
        }

        if STORES.contains(&m)
            || m.starts_with("vse")
            || (m.starts_with("vs") && m.ends_with("r.v"))
        {
            return match ops {
                [src, mem, ..] => !is_stack(mem) && is_zero(src, zeroed),
                _ => false,
            };
        }

        match (m, ops) {
            ("li" | "vmv.v.i", [dst, imm]) => set(zeroed, dst, is_zero_literal(imm)),
            ("mv" | "vmv.v.x" | "vmv.s.x" | "fmv.w.x" | "fmv.d.x" | "fmv.h.x", [dst, src]) => {
                let value_is_zero = is_zero(src, zeroed);
                set(zeroed, dst, value_is_zero);
            }
            ("addi" | "addiw" | "ori" | "xori", [dst, src, imm]) => {
                let value_is_zero = is_zero(src, zeroed) && is_zero_literal(imm);
                set(zeroed, dst, value_is_zero);
            }
            ("xor" | "sub" | "subw", [dst, a, b]) if a == b => set(zeroed, dst, true),
            _ if NON_WRITING.contains(&m) => {}
            (_, [dst, ..]) => set(zeroed, dst, false),
            _ => {}
        }
        false
    }
}

/// WebAssembly operand-stack model.
mod wasm {
    use super::{AsmFunction, BTreeMap, FillCallee, Instruction, call_target, fill_callee};

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Val {
        /// Known to be zero.
        Zero,
        /// Derived from `__stack_pointer` (shadow-stack address).
        StackAddr,
        Other,
    }

    fn is_zero_const(operands: &[String]) -> bool {
        !operands.is_empty() && operands.iter().all(|op| super::is_zero_literal(op))
    }

    fn pop_n(stack: &mut Vec<Val>, n: usize) {
        stack.truncate(stack.len().saturating_sub(n));
    }

    fn is_binary(op: &str) -> bool {
        matches!(
            op,
            "add"
                | "sub"
                | "mul"
                | "div"
                | "and"
                | "or"
                | "xor"
                | "shl"
                | "rotl"
                | "rotr"
                | "eq"
                | "ne"
                | "lt"
                | "gt"
                | "le"
                | "ge"
                | "min"
                | "max"
                | "copysign"
        ) || ["div_", "rem_", "shr_", "lt_", "gt_", "le_", "ge_"]
            .iter()
            .any(|p| op.starts_with(p))
    }

    fn is_unary(op: &str) -> bool {
        matches!(
            op,
            "eqz"
                | "clz"
                | "ctz"
                | "popcnt"
                | "abs"
                | "neg"
                | "sqrt"
                | "ceil"
                | "floor"
                | "trunc"
                | "nearest"
                | "wrap_i64"
                | "demote_f64"
                | "promote_f32"
        ) || ["extend", "trunc_", "convert_", "reinterpret_"]
            .iter()
            .any(|p| op.starts_with(p))
    }

    /// Stack effect of instructions not handled explicitly; anything unknown (control flow,
    /// calls, ...) clears the model.
    fn apply_generic(mnemonic: &str, stack: &mut Vec<Val>) {
        let Some((_, op)) = mnemonic.split_once('.') else {
            stack.clear();
            return;
        };
        if op.starts_with("load") || op.contains(".load") {
            pop_n(stack, 1);
            stack.push(Val::Other);
        } else if op == "splat" {
            let v = stack.pop().unwrap_or(Val::Other);
            stack.push(if v == Val::Zero {
                Val::Zero
            } else {
                Val::Other
            });
        } else if is_binary(op) {
            let b = stack.pop();
            let a = stack.pop();
            let stack_derived = matches!(op, "add" | "sub")
                && (a == Some(Val::StackAddr) || b == Some(Val::StackAddr));
            stack.push(if stack_derived {
                Val::StackAddr
            } else {
                Val::Other
            });
        } else if is_unary(op) {
            pop_n(stack, 1);
            stack.push(Val::Other);
        } else {
            stack.clear();
        }
    }

    pub(super) fn find_zero_store(func: &AsmFunction) -> Option<&Instruction> {
        let mut stack: Vec<Val> = Vec::new();
        let mut locals: BTreeMap<String, Val> = BTreeMap::new();

        for insn in &func.instructions {
            let m = insn.mnemonic.as_str();
            let arg = insn.operands.first().map_or("", String::as_str);

            if m.split_once('.').is_some_and(|(_, op)| op == "const") {
                stack.push(if is_zero_const(&insn.operands) {
                    Val::Zero
                } else {
                    Val::Other
                });
                continue;
            }

            match m {
                "local.get" => stack.push(locals.get(arg).copied().unwrap_or(Val::Other)),
                "local.set" => {
                    let v = stack.pop().unwrap_or(Val::Other);
                    locals.insert(arg.to_owned(), v);
                }
                "local.tee" => {
                    let v = stack.last().copied().unwrap_or(Val::Other);
                    locals.insert(arg.to_owned(), v);
                    if stack.is_empty() {
                        stack.push(Val::Other);
                    }
                }
                "global.get" => stack.push(if arg == "__stack_pointer" {
                    Val::StackAddr
                } else {
                    Val::Other
                }),
                "global.set" | "drop" => pop_n(&mut stack, 1),
                "memory.fill" => {
                    // Operands: [dest, value, len].
                    if let [.., dest, value, _len] = stack.as_slice()
                        && *value == Val::Zero
                        && *dest != Val::StackAddr
                    {
                        return Some(insn);
                    }
                    pop_n(&mut stack, 3);
                }
                "call" => {
                    match fill_callee(call_target(arg)) {
                        Some(FillCallee::Zero) => return Some(insn),
                        Some(FillCallee::Value { value_arg, arity }) if stack.len() >= arity => {
                            let args = &stack[stack.len() - arity..];
                            if args[value_arg] == Val::Zero && args[0] != Val::StackAddr {
                                return Some(insn);
                            }
                        }
                        _ => {}
                    }
                    stack.clear();
                }
                _ if m.contains(".store") => {
                    // Operands: [address, value].
                    if let [.., addr, value] = stack.as_slice()
                        && *value == Val::Zero
                        && *addr != Val::StackAddr
                    {
                        return Some(insn);
                    }
                    pop_n(&mut stack, 2);
                }
                _ => apply_generic(m, &mut stack),
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Flavor, parse_asm};
    use super::*;

    /// Parses `body` as the body of a single function and runs the recogniser on it.
    fn zero_store_line(triple: &str, body: &str) -> Option<String> {
        let flavor = Flavor::from_triple(triple).unwrap_or_else(|e| unreachable!("{e}"));
        let text =
            format!("_ZN15quantaegis_core7zeroize13zeroize_bytes17h0123456789abcdefE:\n{body}");
        let asm = parse_asm(&text, flavor).unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(asm.functions.len(), 1, "{body}");
        find_zero_store(&asm.functions[0], flavor).map(|insn| insn.text.clone())
    }

    const LINUX: &str = "x86_64-unknown-linux-gnu";
    const WINDOWS: &str = "x86_64-pc-windows-msvc";
    const A64: &str = "aarch64-unknown-linux-gnu";
    const A64_APPLE: &str = "aarch64-apple-darwin";
    const WASM: &str = "wasm32-unknown-unknown";
    const THUMB: &str = "thumbv7em-none-eabihf";
    const RISCV: &str = "riscv64gc-unknown-linux-gnu";

    #[test]
    fn x86_immediate_zero_store_accepted() {
        assert_eq!(
            zero_store_line(LINUX, "\tmovb\t$0, (%rdi,%rax)\n\tretq\n").as_deref(),
            Some("movb\t$0, (%rdi,%rax)")
        );
        assert!(zero_store_line(LINUX, "\tmovq\t$0x0, 8(%rdi)\n").is_some());
        assert!(zero_store_line(LINUX, "\tmovl\t$0, 16(%rbp)\n").is_some());
    }

    #[test]
    fn x86_xor_zeroed_register_store_accepted() {
        let body = "\txorl\t%eax, %eax\n.LBB0_1:\n\tmovq\t%rax, (%rdi,%rcx,8)\n\tincq\t%rcx\n\tjne\t.LBB0_1\n";
        assert_eq!(
            zero_store_line(LINUX, body).as_deref(),
            Some("movq\t%rax, (%rdi,%rcx,8)")
        );
        // 32-bit zeroing idiom covers the 16-bit sub-register.
        assert!(zero_store_line(LINUX, "\txorl\t%r8d, %r8d\n\tmovw\t%r8w, (%rdi)\n").is_some());
    }

    #[test]
    fn x86_simd_zero_store_accepted() {
        let sse = "\txorps\t%xmm0, %xmm0\n\tmovups\t%xmm0, (%rdi)\n";
        assert!(zero_store_line(LINUX, sse).is_some());
        let sse2 = "\tpxor\t%xmm1, %xmm1\n\tmovdqu\t%xmm1, 16(%rdi,%rax)\n";
        assert!(zero_store_line(LINUX, sse2).is_some());
        let avx = "\tvpxor\t%xmm0, %xmm0, %xmm0\n\tvmovdqu\t%ymm0, 32(%rdi)\n";
        assert!(zero_store_line(LINUX, avx).is_some());
        let avx_ps = "\tvxorps\t%xmm2, %xmm2, %xmm3\n\tvmovaps\t%xmm3, (%rcx)\n";
        assert!(zero_store_line(LINUX, avx_ps).is_some());
    }

    #[test]
    fn x86_memset_with_zero_fill_value_accepted() {
        // Windows x64: dest %rcx, value %edx, len %r8.
        let win = "\tmovq\t%rdi, %rcx\n\txorl\t%edx, %edx\n\tmovq\t%rsi, %r8\n\tcallq\tmemset\n";
        assert_eq!(
            zero_store_line(WINDOWS, win).as_deref(),
            Some("callq\tmemset")
        );
        // System V: dest %rdi, value %esi, len %rdx; GOT-indirect call.
        let sysv = "\tleaq\t(%rbx,%rbx), %rdx\n\tmovq\t%r14, %rdi\n\txorl\t%esi, %esi\n\tcallq\t*memset@GOTPCREL(%rip)\n";
        assert!(zero_store_line(LINUX, sysv).is_some());
        // Tail call and Darwin's `__bzero`.
        assert!(zero_store_line(LINUX, "\txorl\t%esi, %esi\n\tjmp\tmemset@PLT\n").is_some());
        assert!(zero_store_line("x86_64-apple-darwin", "\tcallq\t___bzero\n").is_some());
    }

    #[test]
    fn x86_register_moves_and_stack_spills_rejected() {
        // `zeroize_*` after the zeroing loop was eliminated: only the `black_box` spill remains.
        let dse = "\tsubq\t$56, %rsp\n\tmovq\t%rdi, 40(%rsp)\n\tmovq\t%rsi, 48(%rsp)\n\tleaq\t40(%rsp), %rax\n\taddq\t$56, %rsp\n\tretq\n";
        assert_eq!(zero_store_line(WINDOWS, dse), None);
        // Register-to-register moves only (including of a zeroed register).
        let moves = "\txorl\t%eax, %eax\n\tmovq\t%rax, %rcx\n\tmovq\t%rdi, %rdx\n\tmovaps\t%xmm0, %xmm1\n\tretq\n";
        assert_eq!(zero_store_line(LINUX, moves), None);
        // A zero stored into the function's own stack frame does not zeroize the caller's buffer.
        let stack_zero = "\txorl\t%eax, %eax\n\tmovq\t%rax, 8(%rsp)\n\tmovq\t$0, (%rsp,%rcx)\n";
        assert_eq!(zero_store_line(LINUX, stack_zero), None);
    }

    #[test]
    fn x86_non_zero_values_rejected() {
        // Store of a non-zero register.
        assert_eq!(zero_store_line(LINUX, "\tmovq\t%rsi, (%rdi)\n"), None);
        // Zeroed register overwritten before the store.
        let clobbered = "\txorl\t%eax, %eax\n\tmovq\t(%rsi), %rax\n\tmovq\t%rax, (%rdi)\n";
        assert_eq!(zero_store_line(LINUX, clobbered), None);
        let clobbered_alu = "\txorl\t%eax, %eax\n\taddq\t%rcx, %rax\n\tmovq\t%rax, (%rdi)\n";
        assert_eq!(zero_store_line(LINUX, clobbered_alu), None);
        // xor of two different registers is not a zeroing idiom.
        assert_eq!(
            zero_store_line(LINUX, "\txorl\t%ecx, %eax\n\tmovl\t%eax, (%rdi)\n"),
            None
        );
        // memset with a non-zero (or unknown) fill value.
        let memset_ff = "\tmovl\t$255, %edx\n\tcallq\tmemset\n";
        assert_eq!(zero_store_line(WINDOWS, memset_ff), None);
        // The SysV value register is %esi, not %edx.
        assert_eq!(
            zero_store_line(LINUX, "\txorl\t%edx, %edx\n\tcallq\tmemset@PLT\n"),
            None
        );
        // Calls clobber tracked registers.
        let after_call = "\txorl\t%eax, %eax\n\tcallq\tfoo\n\tmovq\t%rax, (%rdi)\n";
        assert_eq!(zero_store_line(LINUX, after_call), None);
    }

    #[test]
    fn aarch64_zero_register_stores_accepted() {
        assert!(zero_store_line(A64, "\tstr\txzr, [x0]\n\tret\n").is_some());
        assert!(zero_store_line(A64, "\tstrb\twzr, [x0, x8]\n").is_some());
        assert!(zero_store_line(A64, "\tstrh\twzr, [x0], #2\n").is_some());
        assert!(zero_store_line(A64, "\tstp\txzr, xzr, [x0, #16]!\n").is_some());
        assert!(zero_store_line(A64, "\tstur\twzr, [x0, #-4]\n").is_some());
    }

    #[test]
    fn aarch64_simd_and_moved_zero_accepted() {
        let simd = "\tmovi\tv0.2d, #0000000000000000\n.LBB0_2:\n\tstp\tq0, q0, [x8, #-16]\n\tsubs\tx9, x9, #4\n\tb.ne\t.LBB0_2\n";
        assert!(zero_store_line(A64, simd).is_some());
        assert!(zero_store_line(A64, "\tmovi\td0, #0\n\tstr\td0, [x0]\n").is_some());
        assert!(zero_store_line(A64, "\tmov\tw9, wzr\n\tstr\tw9, [x0]\n").is_some());
        let st1 = "\tmovi\tv1.16b, #0\n\tst1\t{ v0.16b, v1.16b }, [x0]\n";
        assert!(zero_store_line(A64, st1).is_some());
    }

    #[test]
    fn aarch64_memset_and_bzero_accepted() {
        let memset = "\tmov\tw1, wzr\n\tmov\tx2, x8\n\tbl\tmemset\n";
        assert!(zero_store_line(A64, memset).is_some());
        assert!(zero_store_line(A64_APPLE, "\tbl\t_bzero ; tail\n").is_some());
        // Non-zero fill value.
        assert_eq!(
            zero_store_line(A64, "\tmov\tw1, #255\n\tbl\tmemset\n"),
            None
        );
    }

    #[test]
    fn aarch64_register_moves_and_stack_spills_rejected() {
        let body = "\tsub\tsp, sp, #16\n\tmov\tx8, x0\n\tstp\tx0, x1, [sp]\n\tstr\txzr, [sp, #8]\n\tadd\tsp, sp, #16\n\tret\n";
        assert_eq!(zero_store_line(A64, body), None);
        assert_eq!(zero_store_line(A64, "\tstr\tx1, [x0]\n"), None);
        let overwritten = "\tmov\tw9, wzr\n\tldr\tw9, [x1]\n\tstr\tw9, [x0]\n";
        assert_eq!(zero_store_line(A64, overwritten), None);
    }

    #[test]
    fn wasm_zero_stores_accepted() {
        // Bulk-memory fill as emitted for `zeroize_u16s`.
        let fill = "\
\t.functype\tf (i32, i32) -> ()
\tblock
\tlocal.get\t1
\ti32.const\t1
\ti32.shl
\tlocal.tee\t3
\ti32.eqz
\tbr_if\t0
\tlocal.get\t0
\ti32.const\t0
\tlocal.get\t3
\tmemory.fill\t0
\tend_block
\tend_function
";
        assert_eq!(
            zero_store_line(WASM, fill).as_deref(),
            Some("memory.fill\t0")
        );
        // Explicit stores of constant zero, directly or through a local.
        assert!(
            zero_store_line(WASM, "\tlocal.get\t0\n\ti64.const\t0\n\ti64.store\t0\n").is_some()
        );
        let via_local =
            "\ti32.const\t0\n\tlocal.set\t2\n\tlocal.get\t0\n\tlocal.get\t2\n\ti32.store8\t0\n";
        assert!(zero_store_line(WASM, via_local).is_some());
        let simd = "\tlocal.get\t0\n\tv128.const\t0, 0, 0, 0\n\tv128.store\t16\n";
        assert!(zero_store_line(WASM, simd).is_some());
        let memset = "\tlocal.get\t0\n\ti32.const\t0\n\tlocal.get\t1\n\tcall\tmemset\n\tdrop\n";
        assert!(zero_store_line(WASM, memset).is_some());
    }

    #[test]
    fn wasm_spills_and_non_zero_values_rejected() {
        // `black_box` spill of the slice into the shadow stack only.
        let spill = "\
\tglobal.get\t__stack_pointer
\ti32.const\t16
\ti32.sub
\tlocal.set\t2
\tlocal.get\t2
\tlocal.get\t1
\ti32.store\t12
\tlocal.get\t2
\tlocal.get\t0
\ti32.store\t8
\tend_function
";
        assert_eq!(zero_store_line(WASM, spill), None);
        // Zero stored into the shadow stack.
        let stack_zero = "\tglobal.get\t__stack_pointer\n\ti32.const\t0\n\ti32.store\t4\n";
        assert_eq!(zero_store_line(WASM, stack_zero), None);
        // Non-zero fill value / non-zero stored value.
        let fill_ff = "\tlocal.get\t0\n\ti32.const\t255\n\tlocal.get\t1\n\tmemory.fill\t0\n";
        assert_eq!(zero_store_line(WASM, fill_ff), None);
        assert_eq!(
            zero_store_line(WASM, "\tlocal.get\t0\n\tlocal.get\t1\n\ti64.store\t0\n"),
            None
        );
    }

    #[test]
    fn thumb_zero_stores_best_effort() {
        assert!(zero_store_line(THUMB, "\tmovs\tr2, #0\n\tstr\tr2, [r0, #4]\n").is_some());
        assert!(zero_store_line(THUMB, "\tmov.w\tr3, #0\n\tstrd\tr3, r3, [r0], #8\n").is_some());
        let neon = "\tvmov.i32\tq8, #0x0\n\tvst1.64\t{d16, d17}, [r0]!\n";
        assert!(zero_store_line(THUMB, neon).is_some());
        assert!(zero_store_line(THUMB, "\tbl\t__aeabi_memclr4\n").is_some());
        assert!(
            zero_store_line(
                THUMB,
                "\tcmp\tr1, #0\n\tittt\tne\n\tmovne\tr0, r4\n\tmovne\tr1, r5\n\tblne\t__aeabi_memclr\n"
            )
            .is_some()
        );
        assert!(zero_store_line(THUMB, "\tbne\t__aeabi_memclr8\n").is_some());
        assert!(zero_store_line(THUMB, "\tmovs\tr1, #0\n\tbl\tmemset\n").is_some());
        // Rejected: spill to the stack, register moves, and non-zero-fill conditional branches.
        let spill = "\tmovs\tr2, #0\n\tstr\tr2, [sp, #4]\n\tmov\tr1, r0\n\tpush\t{r4, lr}\n\tblne\tother_fn\n\tbne\t.LBB0_1\n";
        assert_eq!(zero_store_line(THUMB, spill), None);
    }

    #[test]
    fn riscv_zero_stores_best_effort() {
        assert!(zero_store_line(RISCV, "\tsd\tzero, 8(a0)\n").is_some());
        assert!(zero_store_line(RISCV, "\tli\ta1, 0\n\tsw\ta1, 0(a0)\n").is_some());
        assert!(zero_store_line(RISCV, "\tli\ta1, 0\n\tcall\tmemset@plt\n").is_some());
        assert_eq!(zero_store_line(RISCV, "\tsd\tzero, 8(sp)\n"), None);
        assert_eq!(
            zero_store_line(RISCV, "\tmv\ta2, a0\n\tsd\ta1, 0(a0)\n"),
            None
        );
    }
}
