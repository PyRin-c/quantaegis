//! FIPS 140-3 ELF64 sealing and release-artifact verification (`xtask fips-seal` &
//! `xtask fips-verify`).
//!
//! Pure-Rust ELF64 little-endian parser (zero external crate dependencies) implementing:
//! - Strict ELF64 header and `PT_LOAD` page-mapping validation (single read-only, non-executable
//!   `PT_LOAD` page mapping for `.quantaegis_fips_hmac`, disjoint from loader metadata)
//! - Exact `PT_DYNAMIC` consistency (single non-empty `PT_DYNAMIC` matching virtual-to-file mapping
//!   with in-range `DT_NULL` terminator) and rejection of `DT_TEXTREL` / `DF_TEXTREL`,
//!   `DF_1_PIE` / `DF_1_NOOPEN`, `DT_FILTER` / `DT_AUXILIARY` / `DT_RPATH` / `DT_RUNPATH` /
//!   `DT_AUDIT` / `DT_DEPAUDIT`, and Android packed relocations
//! - Full relocation-table overlap checks (`SHT_REL`, `SHT_RELA`, `SHT_RELR`, `DT_REL`, `DT_RELA`,
//!   `DT_RELR`, `DT_JMPREL`, `DT_RELACOUNT`, `DT_PLTGOT`) using exact per-type `x86_64` write sizes
//! - Loader-bound dynamic symbol gate (`DT_SYMTAB` / `DT_STRTAB` / `DT_GNU_HASH` / `DT_HASH` /
//!   `DT_VERSYM` matched to `SHT_DYNSYM`), verifying the exact 26 callable `STT_FUNC` C ABI
//!   exports and an exact bare-SONAME `DT_NEEDED` allowlist
//! - Atomic exclusive staging-file `HMAC-SHA-256` sealing via `OpenOptions::create_new` with
//!   permission preservation, open-handle verification prior to rename, and parent-dir sync
//! - Workspace-bound Cargo resolved normal/build feature-graph gate (`cargo metadata` + `cargo tree`)

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use quantaegis_core::ct::ct_eq_slice;
use quantaegis_drbg::{HmacSha256, Sha256};
use quantaegis_fips::MODULE_INTEGRITY_HMAC_KEY;

/// Dedicated ELF section name containing the 64-byte integrity blob.
pub const INTEGRITY_SECTION_NAME: &str = ".quantaegis_fips_hmac";

/// 16-byte magic prefix of `FipsIntegrityBlob`.
pub const INTEGRITY_BLOB_MAGIC: [u8; 16] = *b"QAEGIS_FIPS_HMAC";

/// Current `FipsIntegrityBlob` format version.
pub const INTEGRITY_BLOB_VERSION: u32 = 1;

/// Exact size of `FipsIntegrityBlob` in bytes.
pub const INTEGRITY_BLOB_SIZE: usize = 64;

/// Unsealed 32-byte HMAC sentinel embedded before `xtask fips-seal` runs.
pub const UNSEALED_HMAC_SENTINEL: [u8; 32] = [0xA5; 32];

/// Flag bit 0: marks a non-submission `dev-os-getrandom` development/CI build.
pub const BLOB_FLAG_DEV_OS_GETRANDOM: u32 = 1 << 0;

/// Exact 26-symbol C ABI export allowlist for `libquantaegis_fips.so`.
pub const ALLOWED_FIPS_EXPORTS: &[&str] = &[
    "quantaegis_fips_abi_version",
    "quantaegis_fips_destroy_handle",
    "quantaegis_fips_hmac_sha256_keygen",
    "quantaegis_fips_hmac_sha256_mac",
    "quantaegis_fips_hmac_sha256_verify",
    "quantaegis_fips_init",
    "quantaegis_fips_ml_dsa_keygen",
    "quantaegis_fips_ml_dsa_sign",
    "quantaegis_fips_ml_dsa_verify",
    "quantaegis_fips_ml_kem_decaps",
    "quantaegis_fips_ml_kem_decaps_ephemeral",
    "quantaegis_fips_ml_kem_encaps",
    "quantaegis_fips_ml_kem_keygen",
    "quantaegis_fips_perform_full_self_test",
    "quantaegis_fips_perform_self_test",
    "quantaegis_fips_sha256",
    "quantaegis_fips_sha3_256",
    "quantaegis_fips_sha3_512",
    "quantaegis_fips_shake128",
    "quantaegis_fips_shake256",
    "quantaegis_fips_show_status",
    "quantaegis_fips_show_version",
    "quantaegis_fips_slh_dsa_keygen",
    "quantaegis_fips_slh_dsa_sign",
    "quantaegis_fips_slh_dsa_verify",
    "quantaegis_fips_zeroize_all",
];

/// Exact bare-SONAME allowlist for Linux `x86_64` GNU `DT_NEEDED` runtime dependencies.
///
/// Zero external crypto, TLS, OpenSSL, or non-standard runtime libraries are permitted.
pub const ALLOWED_DT_NEEDED: &[&str] = &[
    "libc.so.6",
    "libgcc_s.so.1",
    "libm.so.6",
    "ld-linux-x86-64.so.2",
    "libdl.so.2",
    "libpthread.so.0",
];

// ELF64 constants (x86_64 little-endian System V ABI).
const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EV_CURRENT: u8 = 1;
const EV_CURRENT_U32: u32 = 1;
const ELF64_EHSIZE: u16 = 64;
const ET_DYN: u16 = 3;
const EM_X86_64: u16 = 62;
const PAGE_SIZE: u64 = 4096;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PF_X: u32 = 0x1;
const PF_W: u32 = 0x2;
const PF_R: u32 = 0x4;

const SHT_PROGBITS: u32 = 1;
const SHT_STRTAB: u32 = 3;
const SHT_RELA: u32 = 4;
const SHT_DYNAMIC: u32 = 6;
const SHT_REL: u32 = 9;
const SHT_DYNSYM: u32 = 11;
const SHT_RELR: u32 = 19;
const SHT_ANDROID_REL: u32 = 0x6000_0001;
const SHT_ANDROID_RELA: u32 = 0x6000_0002;
const SHT_ANDROID_RELR: u32 = 0x6FFF_FF00;

const SHF_WRITE: u64 = 0x1;
const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;

const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_PLTRELSZ: i64 = 2;
const DT_PLTGOT: i64 = 3;
const DT_HASH: i64 = 4;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
const DT_RELAENT: i64 = 9;
const DT_STRSZ: i64 = 10;
const DT_SYMENT: i64 = 11;
const DT_RPATH: i64 = 15;
const DT_REL: i64 = 17;
const DT_RELSZ: i64 = 18;
const DT_RELENT: i64 = 19;
const DT_PLTREL: i64 = 20;
const DT_TEXTREL: i64 = 22;
const DT_JMPREL: i64 = 23;
const DT_BIND_NOW: i64 = 24;
const DT_RUNPATH: i64 = 29;
const DT_FLAGS: i64 = 30;
const DT_RELRSZ: i64 = 35;
const DT_RELR: i64 = 36;
const DT_RELRENT: i64 = 37;
const DT_ANDROID_REL: i64 = 0x6000_000F;
const DT_ANDROID_RELSZ: i64 = 0x6000_0010;
const DT_ANDROID_RELA: i64 = 0x6000_0011;
const DT_ANDROID_RELASZ: i64 = 0x6000_0012;
const DT_ANDROID_RELR: i64 = 0x6FFF_E000;
const DT_ANDROID_RELRSZ: i64 = 0x6FFF_E001;
const DT_ANDROID_RELRENT: i64 = 0x6FFF_E003;
const DT_ANDROID_RELRCOUNT: i64 = 0x6FFF_E005;
const DT_GNU_HASH: i64 = 0x6FFF_FEF5;
const DT_DEPAUDIT: i64 = 0x6FFF_FEFB;
const DT_AUDIT: i64 = 0x6FFF_FEFC;
const DT_VERSYM: i64 = 0x6FFF_FFF0;
const DT_RELACOUNT: i64 = 0x6FFF_FFF9;
const DT_RELCOUNT: i64 = 0x6FFF_FFFA;
const DT_FLAGS_1: i64 = 0x6FFF_FFFB;
const DT_AUXILIARY: i64 = 0x7FFF_FFFD;
const DT_FILTER: i64 = 0x7FFF_FFFF;

const DF_TEXTREL: u64 = 0x04;
const DF_BIND_NOW: u64 = 0x08;
const DF_1_NOW: u64 = 0x0000_0001;
const DF_1_NODELETE: u64 = 0x0000_0008;
const DF_1_NOOPEN: u64 = 0x0000_0040;
const DF_1_PIE: u64 = 0x0800_0000;

const SHN_UNDEF: u16 = 0;
const SHN_LORESERVE: u16 = 0xFF00;
const STB_GLOBAL: u8 = 1;
const STB_WEAK: u8 = 2;
const STB_GNU_UNIQUE: u8 = 10;
const STT_FUNC: u8 = 2;
const STV_DEFAULT: u8 = 0;
const STV_PROTECTED: u8 = 3;

static STAGING_NONCE: AtomicU64 = AtomicU64::new(0);

#[allow(clippy::struct_field_names)]
#[derive(Copy, Clone, Debug)]
struct Phdr64 {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

#[allow(clippy::struct_field_names)]
#[derive(Copy, Clone, Debug)]
struct Shdr64 {
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_addralign: u64,
    sh_entsize: u64,
}

/// Metadata recorded for each visible defined dynamic symbol in `SHT_DYNSYM`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExportedSymbol {
    /// Symbol name from `DT_STRTAB`.
    pub name: String,
    /// `ELF64_ST_BIND(st_info)` (`STB_GLOBAL`, `STB_WEAK`, or `STB_GNU_UNIQUE`).
    pub bind: u8,
    /// `ELF64_ST_TYPE(st_info)`.
    pub sym_type: u8,
    /// `st_shndx`.
    pub shndx: u16,
    /// Whether the defining section is an allocated executable code section (`SHF_ALLOC | SHF_EXECINSTR`).
    pub defined_in_exec_section: bool,
    /// Raw `DT_VERSYM` entry if present (`None` when unversioned).
    pub versym: Option<u16>,
}

/// Parsed summary of a validated `libquantaegis_fips.so` ELF64 artifact.
#[derive(Debug)]
pub struct ElfInspection {
    /// File offset of the 64-byte `.quantaegis_fips_hmac` blob.
    pub blob_offset: usize,
    /// Virtual address (`sh_addr`) of the 64-byte `.quantaegis_fips_hmac` blob.
    pub blob_vaddr: u64,
    /// `flags` field recorded in the blob (`0` = production, `1` = dev-os-getrandom).
    pub blob_flags: u32,
    /// `file_len` field recorded in the blob (`0` if unsealed).
    pub blob_file_len: u64,
    /// 32-byte HMAC-SHA-256 tag stored in the blob.
    pub blob_tag: [u8; 32],
    /// Whether `DT_BIND_NOW`, `DF_BIND_NOW`, or `DF_1_NOW` is set (`-Wl,-z,now`).
    pub has_bind_now: bool,
    /// Whether `DF_1_NODELETE` is set (`-Wl,-z,nodelete`, process-lifetime singleton residency).
    pub has_nodelete: bool,
    /// Exported defined global/weak/GNU-unique dynamic symbols from loader-bound `SHT_DYNSYM`.
    pub exported_symbols: BTreeMap<String, ExportedSymbol>,
    /// Shared library dependencies from `DT_NEEDED`.
    pub dt_needed: Vec<String>,
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, String> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| String::from("ELF offset overflow reading u16"))?;
    let bytes: [u8; 2] = buf
        .get(off..end)
        .ok_or_else(|| format!("ELF truncated reading u16 at offset {off}"))?
        .try_into()
        .map_err(|_| String::from("ELF u16 slice conversion failed"))?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, String> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| String::from("ELF offset overflow reading u32"))?;
    let bytes: [u8; 4] = buf
        .get(off..end)
        .ok_or_else(|| format!("ELF truncated reading u32 at offset {off}"))?
        .try_into()
        .map_err(|_| String::from("ELF u32 slice conversion failed"))?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, String> {
    let end = off
        .checked_add(8)
        .ok_or_else(|| String::from("ELF offset overflow reading u64"))?;
    let bytes: [u8; 8] = buf
        .get(off..end)
        .ok_or_else(|| format!("ELF truncated reading u64 at offset {off}"))?
        .try_into()
        .map_err(|_| String::from("ELF u64 slice conversion failed"))?;
    Ok(u64::from_le_bytes(bytes))
}

fn read_i64_le(buf: &[u8], off: usize) -> Result<i64, String> {
    Ok(i64::from_le_bytes(read_u64_le(buf, off)?.to_le_bytes()))
}

fn u64_to_usize(v: u64, label: &str) -> Result<usize, String> {
    usize::try_from(v).map_err(|_| format!("ELF {label} ({v}) overflows usize"))
}

fn read_cstr(table: &[u8], off: usize) -> Result<&str, String> {
    let slice = table
        .get(off..)
        .ok_or_else(|| format!("ELF string table offset {off} out of bounds"))?;
    let nul = slice
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| format!("unterminated ELF string at offset {off}"))?;
    std::str::from_utf8(&slice[..nul])
        .map_err(|e| format!("non-UTF-8 ELF string at offset {off}: {e}"))
}

fn ranges_overlap(a_start: u64, a_len: u64, b_start: u64, b_len: u64) -> bool {
    if a_len == 0 || b_len == 0 {
        return false;
    }
    let a_end = a_start.saturating_add(a_len);
    let b_end = b_start.saturating_add(b_len);
    a_start < b_end && b_start < a_end
}

fn page_range(start: u64, len: u64, label: &str) -> Result<(u64, u64), String> {
    let end = start
        .checked_add(len)
        .ok_or_else(|| format!("ELF {label} address overflow"))?;
    let page_start = start & !(PAGE_SIZE - 1);
    let page_end = end
        .checked_add(PAGE_SIZE - 1)
        .ok_or_else(|| format!("ELF {label} page-round overflow"))?
        & !(PAGE_SIZE - 1);
    Ok((page_start, page_end))
}

fn vaddr_to_file_offset(loads: &[Phdr64], vaddr: u64, size: u64) -> Option<usize> {
    let req_end = vaddr.checked_add(size)?;
    let mut matched: Option<usize> = None;
    for seg in loads {
        let seg_end = seg.p_vaddr.checked_add(seg.p_filesz)?;
        if vaddr >= seg.p_vaddr && req_end <= seg_end {
            let rel = vaddr - seg.p_vaddr;
            let foff = seg.p_offset.checked_add(rel)?;
            let foff_usize = usize::try_from(foff).ok()?;
            // Reject ambiguous multiple mappings with different file offsets.
            if let Some(prev) = matched
                && prev != foff_usize
            {
                return None;
            }
            matched = Some(foff_usize);
        }
    }
    matched
}

/// Returns the exact write width (in bytes) performed by glibc's `x86_64` dynamic linker for a
/// relocation type, or rejects `R_X86_64_COPY` / unrecognized types.
fn x86_64_reloc_write_size(r_type: u32, label: &str) -> Result<u64, String> {
    match r_type {
        // R_X86_64_NONE
        0 => Ok(0),
        // R_X86_64_8, R_X86_64_PC8
        14 | 15 => Ok(1),
        // R_X86_64_16, R_X86_64_PC16
        12 | 13 => Ok(2),
        // R_X86_64_PC32, R_X86_64_32, R_X86_64_32S, R_X86_64_DTPOFF32, R_X86_64_TPOFF32, R_X86_64_SIZE32
        2 | 10 | 11 | 21 | 23 | 32 => Ok(4),
        // R_X86_64_64, R_X86_64_GLOB_DAT, R_X86_64_JUMP_SLOT, R_X86_64_RELATIVE,
        // R_X86_64_DTPMOD64, R_X86_64_DTPOFF64, R_X86_64_TPOFF64, R_X86_64_SIZE64,
        // R_X86_64_IRELATIVE, R_X86_64_RELATIVE64
        1 | 6 | 7 | 8 | 16 | 17 | 18 | 33 | 37 | 38 => Ok(8),
        // R_X86_64_TLSDESC writes a 16-byte `(entry, arg)` pair.
        36 => Ok(16),
        // R_X86_64_COPY (5) has variable size and is invalid/unapproved in a shared library.
        5 => Err(format!(
            "unsupported variable-length R_X86_64_COPY relocation in {label}"
        )),
        other => Err(format!(
            "unsupported x86_64 relocation type {other} in {label}"
        )),
    }
}

fn check_rel_table(
    buf: &[u8],
    table_off: usize,
    table_size: usize,
    expected_entsize: usize,
    actual_entsize: usize,
    blob_vaddr: u64,
    label: &str,
) -> Result<(), String> {
    if actual_entsize != expected_entsize || !table_size.is_multiple_of(expected_entsize) {
        return Err(format!(
            "invalid ELF {label} table geometry (size={table_size}, entsize={actual_entsize}, expected={expected_entsize})"
        ));
    }
    let end = table_off
        .checked_add(table_size)
        .ok_or_else(|| format!("ELF {label} offset overflow"))?;
    if end > buf.len() {
        return Err(format!("ELF {label} table extends past EOF"));
    }
    let mut off = table_off;
    while off < end {
        let r_offset = read_u64_le(buf, off)?;
        let r_info = read_u64_le(buf, off + 8)?;
        let r_type = (r_info & 0xFFFF_FFFF) as u32;
        let write_len = x86_64_reloc_write_size(r_type, label)?;
        if ranges_overlap(r_offset, write_len, blob_vaddr, INTEGRITY_BLOB_SIZE as u64) {
            return Err(format!(
                "ELF {label} relocation (type={r_type}, write_len={write_len}) at r_offset={r_offset:#x} overlaps {INTEGRITY_SECTION_NAME} ({blob_vaddr:#x}..{:#x})",
                blob_vaddr + INTEGRITY_BLOB_SIZE as u64
            ));
        }
        off += expected_entsize;
    }
    Ok(())
}

/// Decodes an ELF64 `SHT_RELR` / `DT_RELR` relative relocation stream and rejects any slot
/// overlapping `[blob_vaddr, blob_vaddr + 64)`.
fn check_relr_table(
    buf: &[u8],
    table_off: usize,
    table_size: usize,
    blob_vaddr: u64,
    label: &str,
) -> Result<(), String> {
    if !table_size.is_multiple_of(8) {
        return Err(format!(
            "invalid ELF {label} size ({table_size}, must be multiple of 8)"
        ));
    }
    let end = table_off
        .checked_add(table_size)
        .ok_or_else(|| format!("ELF {label} offset overflow"))?;
    if end > buf.len() {
        return Err(format!("ELF {label} table extends past EOF"));
    }
    let mut where_addr: Option<u64> = None;
    let mut off = table_off;
    while off < end {
        let entry = read_u64_le(buf, off)?;
        if (entry & 1) == 0 {
            if ranges_overlap(entry, 8, blob_vaddr, INTEGRITY_BLOB_SIZE as u64) {
                return Err(format!(
                    "ELF {label} relocation at {entry:#x} overlaps {INTEGRITY_SECTION_NAME}"
                ));
            }
            where_addr = Some(
                entry
                    .checked_add(8)
                    .ok_or_else(|| format!("ELF {label} address overflow"))?,
            );
        } else {
            let base = where_addr.ok_or_else(|| {
                format!(
                    "malformed ELF {label}: bitmap entry {entry:#x} without preceding base address"
                )
            })?;
            let mut bitmap = entry >> 1;
            let mut idx = 0u64;
            while bitmap != 0 {
                if (bitmap & 1) != 0 {
                    let target = base
                        .checked_add(
                            idx.checked_mul(8)
                                .ok_or_else(|| format!("ELF {label} bitmap address overflow"))?,
                        )
                        .ok_or_else(|| format!("ELF {label} bitmap target overflow"))?;
                    if ranges_overlap(target, 8, blob_vaddr, INTEGRITY_BLOB_SIZE as u64) {
                        return Err(format!(
                            "ELF {label} bitmap relocation at {target:#x} overlaps {INTEGRITY_SECTION_NAME}"
                        ));
                    }
                }
                bitmap >>= 1;
                idx += 1;
            }
            where_addr = Some(
                base.checked_add(63 * 8)
                    .ok_or_else(|| format!("ELF {label} cursor overflow"))?,
            );
        }
        off += 8;
    }
    Ok(())
}

fn set_unique<T>(slot: &mut Option<T>, val: T, name: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("duplicate singleton {name} entry in PT_DYNAMIC"));
    }
    *slot = Some(val);
    Ok(())
}

/// Computes the exact GNU ELF symbol hash (DJB hash used by glibc `DT_GNU_HASH`).
fn gnu_symbol_hash(name: &str) -> u32 {
    let mut h: u32 = 5381;
    for &b in name.as_bytes() {
        h = h.wrapping_mul(33).wrapping_add(u32::from(b));
    }
    h
}

/// Computes the exact `SysV` ELF symbol hash (used by `DT_HASH`).
fn sysv_symbol_hash(name: &str) -> u32 {
    let mut h: u32 = 0;
    for &b in name.as_bytes() {
        h = (h << 4).wrapping_add(u32::from(b));
        let g = h & 0xF000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
    }
    h
}

/// Parses and validates an `x86_64` ELF64 shared library (`libquantaegis_fips.so`).
#[allow(clippy::too_many_lines, clippy::similar_names)]
pub fn inspect_elf64(buf: &[u8]) -> Result<ElfInspection, String> {
    if buf.len() < usize::from(ELF64_EHSIZE) {
        return Err(format!(
            "ELF file too short ({} bytes, need >= 64)",
            buf.len()
        ));
    }
    if buf[0..4] != ELF_MAGIC {
        return Err(String::from("not an ELF binary (bad EI_MAG)"));
    }
    if buf[4] != ELFCLASS64 || buf[5] != ELFDATA2LSB || buf[6] != EV_CURRENT {
        return Err(format!(
            "unsupported ELF identity (class={}, data={}, version={}; expected ELF64 little-endian v1)",
            buf[4], buf[5], buf[6]
        ));
    }
    let e_type = read_u16_le(buf, 16)?;
    let e_machine = read_u16_le(buf, 18)?;
    let e_version = read_u32_le(buf, 20)?;
    if e_type != ET_DYN {
        return Err(format!(
            "expected ET_DYN shared library (e_type=3), found e_type={e_type}"
        ));
    }
    if e_machine != EM_X86_64 {
        return Err(format!(
            "expected x86_64 ELF (e_machine=62), found e_machine={e_machine}"
        ));
    }
    if e_version != EV_CURRENT_U32 {
        return Err(format!(
            "unsupported ELF e_version={e_version} (expected {EV_CURRENT_U32})"
        ));
    }

    let e_phoff = u64_to_usize(read_u64_le(buf, 32)?, "e_phoff")?;
    let e_shoff = u64_to_usize(read_u64_le(buf, 40)?, "e_shoff")?;
    let e_ehsize = read_u16_le(buf, 52)?;
    let e_phentsize = usize::from(read_u16_le(buf, 54)?);
    let e_phnum = usize::from(read_u16_le(buf, 56)?);
    let e_shentsize = usize::from(read_u16_le(buf, 58)?);
    let e_shnum = usize::from(read_u16_le(buf, 60)?);
    let e_shstrndx = usize::from(read_u16_le(buf, 62)?);

    if e_ehsize != ELF64_EHSIZE {
        return Err(format!(
            "invalid ELF header size e_ehsize={e_ehsize} (expected {ELF64_EHSIZE})"
        ));
    }
    if e_phnum == 0 || e_phentsize != 56 {
        return Err(format!(
            "invalid ELF program header table (phnum={e_phnum}, phentsize={e_phentsize})"
        ));
    }
    if e_shnum == 0 || e_shentsize != 64 || e_shstrndx >= e_shnum {
        return Err(format!(
            "invalid ELF section header table (shnum={e_shnum}, shentsize={e_shentsize}, shstrndx={e_shstrndx})"
        ));
    }

    let ph_table_size = e_phnum
        .checked_mul(e_phentsize)
        .ok_or_else(|| String::from("ELF program header table size overflow"))?;
    let ph_table_end = e_phoff
        .checked_add(ph_table_size)
        .ok_or_else(|| String::from("ELF program header table end overflow"))?;
    if ph_table_end > buf.len() {
        return Err(String::from("ELF program header table extends past EOF"));
    }

    let mut loads = Vec::new();
    let mut dynamic_phdr: Option<Phdr64> = None;
    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        let ph = Phdr64 {
            p_type: read_u32_le(buf, off)?,
            p_flags: read_u32_le(buf, off + 4)?,
            p_offset: read_u64_le(buf, off + 8)?,
            p_vaddr: read_u64_le(buf, off + 16)?,
            p_filesz: read_u64_le(buf, off + 32)?,
            p_memsz: read_u64_le(buf, off + 40)?,
            p_align: read_u64_le(buf, off + 48)?,
        };
        if ph.p_type == PT_LOAD {
            let file_end = ph
                .p_offset
                .checked_add(ph.p_filesz)
                .ok_or_else(|| String::from("PT_LOAD offset+filesz overflow"))?;
            if file_end > buf.len() as u64 {
                return Err(format!("PT_LOAD segment {i} extends past EOF"));
            }
            let _ = ph
                .p_vaddr
                .checked_add(ph.p_memsz)
                .ok_or_else(|| format!("PT_LOAD segment {i} p_vaddr+p_memsz overflow"))?;
            if ph.p_memsz < ph.p_filesz {
                return Err(format!("PT_LOAD segment {i} has p_memsz < p_filesz"));
            }
            if ph.p_align != 0 && !ph.p_align.is_power_of_two() {
                return Err(format!(
                    "PT_LOAD segment {i} has non-power-of-two p_align ({})",
                    ph.p_align
                ));
            }
            if ph.p_align > 1 && (ph.p_offset % ph.p_align) != (ph.p_vaddr % ph.p_align) {
                return Err(format!(
                    "PT_LOAD segment {i} violates p_offset == p_vaddr (mod p_align)"
                ));
            }
            loads.push(ph);
        } else if ph.p_type == PT_DYNAMIC {
            if dynamic_phdr.is_some() {
                return Err(String::from("duplicate PT_DYNAMIC segment in ELF"));
            }
            dynamic_phdr = Some(ph);
        }
    }

    let dyn_ph = dynamic_phdr.ok_or_else(|| String::from("missing required PT_DYNAMIC segment"))?;
    if dyn_ph.p_filesz == 0
        || dyn_ph.p_filesz != dyn_ph.p_memsz
        || !dyn_ph.p_filesz.is_multiple_of(16)
    {
        return Err(format!(
            "invalid PT_DYNAMIC geometry (filesz={}, memsz={})",
            dyn_ph.p_filesz, dyn_ph.p_memsz
        ));
    }
    let dyn_off = u64_to_usize(dyn_ph.p_offset, "PT_DYNAMIC.p_offset")?;
    let dyn_sz = u64_to_usize(dyn_ph.p_filesz, "PT_DYNAMIC.p_filesz")?;
    let dyn_end = dyn_off
        .checked_add(dyn_sz)
        .ok_or_else(|| String::from("PT_DYNAMIC end overflow"))?;
    if dyn_end > buf.len() {
        return Err(String::from("PT_DYNAMIC extends past EOF"));
    }
    // Require glibc's virtual PT_DYNAMIC mapping to resolve to the exact same file offset.
    let dyn_mapped_off = vaddr_to_file_offset(&loads, dyn_ph.p_vaddr, dyn_ph.p_filesz)
        .ok_or_else(|| String::from("PT_DYNAMIC p_vaddr range not uniquely backed by PT_LOAD"))?;
    if dyn_mapped_off != dyn_off {
        return Err(format!(
            "PT_DYNAMIC p_vaddr maps to file offset {dyn_mapped_off:#x}, disagreeing with p_offset {dyn_off:#x}"
        ));
    }

    let sh_table_size = e_shnum
        .checked_mul(e_shentsize)
        .ok_or_else(|| String::from("ELF section header table size overflow"))?;
    let sh_table_end = e_shoff
        .checked_add(sh_table_size)
        .ok_or_else(|| String::from("ELF section header table end overflow"))?;
    if sh_table_end > buf.len() {
        return Err(String::from("ELF section header table extends past EOF"));
    }

    let mut sections = Vec::with_capacity(e_shnum);
    for i in 0..e_shnum {
        let off = e_shoff + i * e_shentsize;
        sections.push(Shdr64 {
            sh_name: read_u32_le(buf, off)?,
            sh_type: read_u32_le(buf, off + 4)?,
            sh_flags: read_u64_le(buf, off + 8)?,
            sh_addr: read_u64_le(buf, off + 16)?,
            sh_offset: read_u64_le(buf, off + 24)?,
            sh_size: read_u64_le(buf, off + 32)?,
            sh_link: read_u32_le(buf, off + 40)?,
            sh_addralign: read_u64_le(buf, off + 48)?,
            sh_entsize: read_u64_le(buf, off + 56)?,
        });
    }

    // If SHT_DYNAMIC is present, require exact match with PT_DYNAMIC.
    let mut saw_sht_dynamic = false;
    for sh in &sections {
        if sh.sh_type == SHT_DYNAMIC {
            if saw_sht_dynamic {
                return Err(String::from("duplicate SHT_DYNAMIC section in ELF"));
            }
            saw_sht_dynamic = true;
            if sh.sh_offset != dyn_ph.p_offset
                || sh.sh_addr != dyn_ph.p_vaddr
                || sh.sh_size != dyn_ph.p_filesz
            {
                return Err(String::from(
                    "SHT_DYNAMIC section disagrees with PT_DYNAMIC program header",
                ));
            }
        }
    }

    let shstrtab_sh = sections[e_shstrndx];
    let shstr_off = u64_to_usize(shstrtab_sh.sh_offset, "shstrtab.sh_offset")?;
    let shstr_len = u64_to_usize(shstrtab_sh.sh_size, "shstrtab.sh_size")?;
    let shstr_end = shstr_off
        .checked_add(shstr_len)
        .ok_or_else(|| String::from("ELF shstrtab end overflow"))?;
    let shstrtab = buf
        .get(shstr_off..shstr_end)
        .ok_or_else(|| String::from("ELF shstrtab extends past EOF"))?;

    // Locate the unique `.quantaegis_fips_hmac` section and verify all retention/placement rules.
    let mut blob_section: Option<Shdr64> = None;
    for sh in &sections {
        let name = read_cstr(shstrtab, sh.sh_name as usize)?;
        if name == INTEGRITY_SECTION_NAME {
            if blob_section.is_some() {
                return Err(format!("duplicate {INTEGRITY_SECTION_NAME} section in ELF"));
            }
            blob_section = Some(*sh);
        }
    }
    let blob_sh = blob_section
        .ok_or_else(|| format!("missing required {INTEGRITY_SECTION_NAME} section in ELF"))?;

    if blob_sh.sh_type != SHT_PROGBITS {
        return Err(format!(
            "{INTEGRITY_SECTION_NAME} must be SHT_PROGBITS (1), found {}",
            blob_sh.sh_type
        ));
    }
    if blob_sh.sh_size != INTEGRITY_BLOB_SIZE as u64 {
        return Err(format!(
            "{INTEGRITY_SECTION_NAME} must be exactly {INTEGRITY_BLOB_SIZE} bytes, found {}",
            blob_sh.sh_size
        ));
    }
    if blob_sh.sh_addralign < 8
        || !blob_sh.sh_offset.is_multiple_of(8)
        || !blob_sh.sh_addr.is_multiple_of(8)
    {
        return Err(format!(
            "{INTEGRITY_SECTION_NAME} must be 8-byte aligned (addralign={}, offset={:#x}, addr={:#x})",
            blob_sh.sh_addralign, blob_sh.sh_offset, blob_sh.sh_addr
        ));
    }
    if (blob_sh.sh_flags & SHF_ALLOC) == 0 {
        return Err(format!(
            "{INTEGRITY_SECTION_NAME} must have SHF_ALLOC flag set"
        ));
    }
    if (blob_sh.sh_flags & (SHF_WRITE | SHF_EXECINSTR)) != 0 {
        return Err(format!(
            "{INTEGRITY_SECTION_NAME} must be read-only non-executable (sh_flags={:#x})",
            blob_sh.sh_flags
        ));
    }

    let blob_offset = u64_to_usize(blob_sh.sh_offset, "blob.sh_offset")?;
    let blob_end = blob_offset
        .checked_add(INTEGRITY_BLOB_SIZE)
        .ok_or_else(|| String::from("blob offset overflow"))?;
    let blob_bytes = buf
        .get(blob_offset..blob_end)
        .ok_or_else(|| format!("{INTEGRITY_SECTION_NAME} extends past EOF"))?;

    // Require blob file bytes to be disjoint from ELF header, PHDR table, SHDR table, and PT_DYNAMIC.
    let blob_off_u64 = blob_sh.sh_offset;
    let blob_sz_u64 = INTEGRITY_BLOB_SIZE as u64;
    if ranges_overlap(blob_off_u64, blob_sz_u64, 0, u64::from(ELF64_EHSIZE))
        || ranges_overlap(
            blob_off_u64,
            blob_sz_u64,
            e_phoff as u64,
            ph_table_size as u64,
        )
        || ranges_overlap(
            blob_off_u64,
            blob_sz_u64,
            e_shoff as u64,
            sh_table_size as u64,
        )
        || ranges_overlap(blob_off_u64, blob_sz_u64, dyn_ph.p_offset, dyn_ph.p_filesz)
    {
        return Err(format!(
            "{INTEGRITY_SECTION_NAME} file bytes overlap ELF header or loader metadata"
        ));
    }

    // Validate EVERY PT_LOAD's 4 KiB page mapping: require the blob's page(s) to be mapped by
    // EXACTLY ONE PT_LOAD segment, strictly read-only AND non-executable (`PF_R` only).
    let blob_vaddr = blob_sh.sh_addr;
    let blob_vaddr_end = blob_vaddr
        .checked_add(blob_sz_u64)
        .ok_or_else(|| String::from("blob virtual address overflow"))?;
    let (blob_page_start, blob_page_end) = page_range(blob_vaddr, blob_sz_u64, "blob")?;
    let mut covering_load: Option<Phdr64> = None;
    for seg in &loads {
        if seg.p_memsz == 0 {
            continue;
        }
        let (seg_page_start, seg_page_end) = page_range(seg.p_vaddr, seg.p_memsz, "PT_LOAD")?;
        if !ranges_overlap(
            blob_page_start,
            blob_page_end - blob_page_start,
            seg_page_start,
            seg_page_end - seg_page_start,
        ) {
            continue;
        }
        if covering_load.is_some() {
            return Err(format!(
                "multiple PT_LOAD segments overlap {INTEGRITY_SECTION_NAME} page range ({blob_page_start:#x}..{blob_page_end:#x})"
            ));
        }
        let seg_file_vaddr_end = seg
            .p_vaddr
            .checked_add(seg.p_filesz)
            .ok_or_else(|| String::from("PT_LOAD vaddr+filesz overflow"))?;
        if blob_vaddr < seg.p_vaddr || blob_vaddr_end > seg_file_vaddr_end {
            return Err(format!(
                "{INTEGRITY_SECTION_NAME} ({blob_vaddr:#x}..{blob_vaddr_end:#x}) is not fully file-backed inside its PT_LOAD segment"
            ));
        }
        if (seg.p_flags & PF_R) == 0 || (seg.p_flags & (PF_W | PF_X)) != 0 {
            return Err(format!(
                "{INTEGRITY_SECTION_NAME} must reside in a strictly read-only non-executable PT_LOAD (found p_flags={:#x})",
                seg.p_flags
            ));
        }
        let expected_foff = seg
            .p_offset
            .checked_add(blob_vaddr - seg.p_vaddr)
            .ok_or_else(|| String::from("PT_LOAD file offset overflow"))?;
        if expected_foff != blob_sh.sh_offset {
            return Err(format!(
                "{INTEGRITY_SECTION_NAME} sh_offset ({:#x}) disagrees with PT_LOAD mapping ({expected_foff:#x})",
                blob_sh.sh_offset
            ));
        }
        covering_load = Some(*seg);
    }
    if covering_load.is_none() {
        return Err(format!(
            "{INTEGRITY_SECTION_NAME} is not contained in any read-only non-executable PT_LOAD segment"
        ));
    }

    // Validate blob header fields.
    if blob_bytes[0..16] != INTEGRITY_BLOB_MAGIC {
        return Err(format!("{INTEGRITY_SECTION_NAME} has invalid magic bytes"));
    }
    let blob_version = read_u32_le(blob_bytes, 16)?;
    if blob_version != INTEGRITY_BLOB_VERSION {
        return Err(format!(
            "unsupported {INTEGRITY_SECTION_NAME} version {blob_version} (expected {INTEGRITY_BLOB_VERSION})"
        ));
    }
    let blob_flags = read_u32_le(blob_bytes, 20)?;
    if (blob_flags & !BLOB_FLAG_DEV_OS_GETRANDOM) != 0 {
        return Err(format!(
            "{INTEGRITY_SECTION_NAME} contains unknown reserved flag bits ({blob_flags:#x})"
        ));
    }
    let blob_file_len = read_u64_le(blob_bytes, 24)?;
    let mut blob_tag = [0u8; 32];
    blob_tag.copy_from_slice(&blob_bytes[32..64]);

    // Check EVERY relocation section (`SHT_REL`, `SHT_RELA`, `SHT_RELR`) for overlap with blob,
    // and reject unknown/Android packed relocation section encodings.
    for sh in &sections {
        match sh.sh_type {
            SHT_REL => {
                let off = u64_to_usize(sh.sh_offset, "SHT_REL.sh_offset")?;
                let sz = u64_to_usize(sh.sh_size, "SHT_REL.sh_size")?;
                let entsz = u64_to_usize(sh.sh_entsize, "SHT_REL.sh_entsize")?;
                check_rel_table(buf, off, sz, 16, entsz, blob_vaddr, "SHT_REL")?;
            }
            SHT_RELA => {
                let off = u64_to_usize(sh.sh_offset, "SHT_RELA.sh_offset")?;
                let sz = u64_to_usize(sh.sh_size, "SHT_RELA.sh_size")?;
                let entsz = u64_to_usize(sh.sh_entsize, "SHT_RELA.sh_entsize")?;
                check_rel_table(buf, off, sz, 24, entsz, blob_vaddr, "SHT_RELA")?;
            }
            SHT_RELR => {
                let off = u64_to_usize(sh.sh_offset, "SHT_RELR.sh_offset")?;
                let sz = u64_to_usize(sh.sh_size, "SHT_RELR.sh_size")?;
                if sh.sh_entsize != 8 {
                    return Err(format!(
                        "invalid SHT_RELR sh_entsize={} (expected 8)",
                        sh.sh_entsize
                    ));
                }
                check_relr_table(buf, off, sz, blob_vaddr, "SHT_RELR")?;
            }
            SHT_ANDROID_REL | SHT_ANDROID_RELA | SHT_ANDROID_RELR => {
                return Err(format!(
                    "unsupported packed Android relocation section type {:#x}",
                    sh.sh_type
                ));
            }
            _ => {}
        }
    }

    // Parse PT_DYNAMIC up to mandatory in-range DT_NULL terminator, rejecting duplicate singleton
    // dynamic tags so glibc and the verifier always observe the exact same active entries.
    let mut needed_offsets = Vec::new();
    let mut dt_strtab: Option<u64> = None;
    let mut dt_strsz: Option<u64> = None;
    let mut dt_symtab: Option<u64> = None;
    let mut dt_syment: Option<u64> = None;
    let mut dt_hash: Option<u64> = None;
    let mut dt_gnu_hash: Option<u64> = None;
    let mut dt_versym: Option<u64> = None;
    let mut dt_pltgot: Option<u64> = None;
    let mut dt_flags: Option<u64> = None;
    let mut dt_flags_1: Option<u64> = None;
    let mut dt_rel: Option<u64> = None;
    let mut dt_relsz: Option<u64> = None;
    let mut dt_relent: Option<u64> = None;
    let mut dt_relcount: Option<u64> = None;
    let mut dt_rela: Option<u64> = None;
    let mut dt_relasz: Option<u64> = None;
    let mut dt_relaent: Option<u64> = None;
    let mut dt_relacount: Option<u64> = None;
    let mut dt_relr: Option<u64> = None;
    let mut dt_relrsz: Option<u64> = None;
    let mut dt_relrent: Option<u64> = None;
    let mut dt_jmprel: Option<u64> = None;
    let mut dt_pltrelsz: Option<u64> = None;
    let mut dt_pltrel: Option<i64> = None;
    let mut has_bind_now = false;
    let mut has_nodelete = false;
    let mut saw_dt_null = false;
    let mut seen_singleton_tags: BTreeSet<i64> = BTreeSet::new();

    let mut cur = dyn_off;
    while cur < dyn_end {
        let tag = read_i64_le(buf, cur)?;
        let val = read_u64_le(buf, cur + 8)?;
        cur += 16;
        if tag == DT_NULL {
            saw_dt_null = true;
            break;
        }
        if tag != DT_NEEDED && !seen_singleton_tags.insert(tag) {
            return Err(format!("duplicate singleton PT_DYNAMIC tag {tag:#x}"));
        }
        match tag {
            DT_NEEDED => needed_offsets.push(val),
            DT_STRTAB => set_unique(&mut dt_strtab, val, "DT_STRTAB")?,
            DT_STRSZ => set_unique(&mut dt_strsz, val, "DT_STRSZ")?,
            DT_SYMTAB => set_unique(&mut dt_symtab, val, "DT_SYMTAB")?,
            DT_SYMENT => set_unique(&mut dt_syment, val, "DT_SYMENT")?,
            DT_HASH => set_unique(&mut dt_hash, val, "DT_HASH")?,
            DT_GNU_HASH => set_unique(&mut dt_gnu_hash, val, "DT_GNU_HASH")?,
            DT_VERSYM => set_unique(&mut dt_versym, val, "DT_VERSYM")?,
            DT_PLTGOT => set_unique(&mut dt_pltgot, val, "DT_PLTGOT")?,
            DT_BIND_NOW => has_bind_now = true,
            DT_TEXTREL => {
                return Err(String::from(
                    "ELF contains forbidden DT_TEXTREL (text relocations disallowed)",
                ));
            }
            DT_FLAGS => {
                set_unique(&mut dt_flags, val, "DT_FLAGS")?;
                if (val & DF_TEXTREL) != 0 {
                    return Err(String::from(
                        "ELF contains forbidden DF_TEXTREL flag (text relocations disallowed)",
                    ));
                }
                if (val & DF_BIND_NOW) != 0 {
                    has_bind_now = true;
                }
            }
            DT_FLAGS_1 => {
                set_unique(&mut dt_flags_1, val, "DT_FLAGS_1")?;
                if (val & DF_1_PIE) != 0 {
                    return Err(String::from(
                        "ELF contains forbidden DF_1_PIE flag (not a dlopenable shared library)",
                    ));
                }
                if (val & DF_1_NOOPEN) != 0 {
                    return Err(String::from(
                        "ELF contains forbidden DF_1_NOOPEN flag (blocks dlopen)",
                    ));
                }
                if (val & DF_1_NOW) != 0 {
                    has_bind_now = true;
                }
                if (val & DF_1_NODELETE) != 0 {
                    has_nodelete = true;
                }
            }
            DT_FILTER | DT_AUXILIARY | DT_RPATH | DT_RUNPATH | DT_AUDIT | DT_DEPAUDIT => {
                return Err(format!(
                    "ELF contains forbidden dynamic loader tag {tag:#x} (unapproved dependency/search path)"
                ));
            }
            DT_REL => set_unique(&mut dt_rel, val, "DT_REL")?,
            DT_RELSZ => set_unique(&mut dt_relsz, val, "DT_RELSZ")?,
            DT_RELENT => set_unique(&mut dt_relent, val, "DT_RELENT")?,
            DT_RELCOUNT => set_unique(&mut dt_relcount, val, "DT_RELCOUNT")?,
            DT_RELA => set_unique(&mut dt_rela, val, "DT_RELA")?,
            DT_RELASZ => set_unique(&mut dt_relasz, val, "DT_RELASZ")?,
            DT_RELAENT => set_unique(&mut dt_relaent, val, "DT_RELAENT")?,
            DT_RELACOUNT => set_unique(&mut dt_relacount, val, "DT_RELACOUNT")?,
            DT_RELR => set_unique(&mut dt_relr, val, "DT_RELR")?,
            DT_RELRSZ => set_unique(&mut dt_relrsz, val, "DT_RELRSZ")?,
            DT_RELRENT => set_unique(&mut dt_relrent, val, "DT_RELRENT")?,
            DT_JMPREL => set_unique(&mut dt_jmprel, val, "DT_JMPREL")?,
            DT_PLTRELSZ => set_unique(&mut dt_pltrelsz, val, "DT_PLTRELSZ")?,
            DT_PLTREL => set_unique(
                &mut dt_pltrel,
                i64::from_le_bytes(val.to_le_bytes()),
                "DT_PLTREL",
            )?,
            DT_ANDROID_REL | DT_ANDROID_RELSZ | DT_ANDROID_RELA | DT_ANDROID_RELASZ
            | DT_ANDROID_RELR | DT_ANDROID_RELRSZ | DT_ANDROID_RELRENT | DT_ANDROID_RELRCOUNT => {
                return Err(format!(
                    "unsupported dynamic Android relocation tag {tag:#x}"
                ));
            }
            _ => {}
        }
    }
    if !saw_dt_null {
        return Err(String::from(
            "PT_DYNAMIC table missing in-range DT_NULL terminator",
        ));
    }

    // Validate DT_PLTGOT reserved slots do not overlap the integrity blob.
    if let Some(pltgot) = dt_pltgot
        && ranges_overlap(pltgot, 24, blob_vaddr, blob_sz_u64)
    {
        return Err(format!(
            "DT_PLTGOT reserved slots ({pltgot:#x}..{:#x}) overlap {INTEGRITY_SECTION_NAME}",
            pltgot.saturating_add(24)
        ));
    }

    // Validate complete relocation tag groups and scan every dynamic relocation table.
    if dt_rel.is_some() || dt_relsz.is_some() || dt_relent.is_some() || dt_relcount.is_some() {
        let va = dt_rel.ok_or_else(|| String::from("incomplete DT_REL group: missing DT_REL"))?;
        let sz =
            dt_relsz.ok_or_else(|| String::from("incomplete DT_REL group: missing DT_RELSZ"))?;
        let ent =
            dt_relent.ok_or_else(|| String::from("incomplete DT_REL group: missing DT_RELENT"))?;
        if let Some(count) = dt_relcount {
            let needed = count
                .checked_mul(16)
                .ok_or_else(|| String::from("DT_RELCOUNT overflow"))?;
            if needed > sz {
                return Err(format!(
                    "DT_RELCOUNT ({count}) exceeds DT_RELSZ ({sz} bytes)"
                ));
            }
        }
        if sz > 0 {
            let off = vaddr_to_file_offset(&loads, va, sz)
                .ok_or_else(|| String::from("DT_REL range not backed by PT_LOAD"))?;
            check_rel_table(
                buf,
                off,
                u64_to_usize(sz, "DT_RELSZ")?,
                16,
                u64_to_usize(ent, "DT_RELENT")?,
                blob_vaddr,
                "DT_REL",
            )?;
        }
    }
    if dt_rela.is_some() || dt_relasz.is_some() || dt_relaent.is_some() || dt_relacount.is_some() {
        let va =
            dt_rela.ok_or_else(|| String::from("incomplete DT_RELA group: missing DT_RELA"))?;
        let sz =
            dt_relasz.ok_or_else(|| String::from("incomplete DT_RELA group: missing DT_RELASZ"))?;
        let ent = dt_relaent
            .ok_or_else(|| String::from("incomplete DT_RELA group: missing DT_RELAENT"))?;
        if let Some(count) = dt_relacount {
            let needed = count
                .checked_mul(24)
                .ok_or_else(|| String::from("DT_RELACOUNT overflow"))?;
            if needed > sz {
                return Err(format!(
                    "DT_RELACOUNT ({count}) exceeds DT_RELASZ ({sz} bytes)"
                ));
            }
        }
        if sz > 0 {
            let off = vaddr_to_file_offset(&loads, va, sz)
                .ok_or_else(|| String::from("DT_RELA range not backed by PT_LOAD"))?;
            check_rel_table(
                buf,
                off,
                u64_to_usize(sz, "DT_RELASZ")?,
                24,
                u64_to_usize(ent, "DT_RELAENT")?,
                blob_vaddr,
                "DT_RELA",
            )?;
        }
    }
    if dt_relr.is_some() || dt_relrsz.is_some() || dt_relrent.is_some() {
        let va =
            dt_relr.ok_or_else(|| String::from("incomplete DT_RELR group: missing DT_RELR"))?;
        let sz =
            dt_relrsz.ok_or_else(|| String::from("incomplete DT_RELR group: missing DT_RELRSZ"))?;
        let ent = dt_relrent
            .ok_or_else(|| String::from("incomplete DT_RELR group: missing DT_RELRENT"))?;
        if ent != 8 {
            return Err(format!("invalid DT_RELRENT ({ent}, expected 8)"));
        }
        if sz > 0 {
            let off = vaddr_to_file_offset(&loads, va, sz)
                .ok_or_else(|| String::from("DT_RELR range not backed by PT_LOAD"))?;
            check_relr_table(
                buf,
                off,
                u64_to_usize(sz, "DT_RELRSZ")?,
                blob_vaddr,
                "DT_RELR",
            )?;
        }
    }
    if dt_jmprel.is_some() || dt_pltrelsz.is_some() || dt_pltrel.is_some() {
        let va = dt_jmprel
            .ok_or_else(|| String::from("incomplete PLT reloc group: missing DT_JMPREL"))?;
        let sz = dt_pltrelsz
            .ok_or_else(|| String::from("incomplete PLT reloc group: missing DT_PLTRELSZ"))?;
        let kind = dt_pltrel
            .ok_or_else(|| String::from("incomplete PLT reloc group: missing DT_PLTREL"))?;
        let expected_ent = match kind {
            DT_REL => 16usize,
            DT_RELA => 24usize,
            other => {
                return Err(format!(
                    "unsupported DT_PLTREL value {other} (expected DT_REL=17 or DT_RELA=7)"
                ));
            }
        };
        if sz > 0 {
            let off = vaddr_to_file_offset(&loads, va, sz)
                .ok_or_else(|| String::from("DT_JMPREL range not backed by PT_LOAD"))?;
            check_rel_table(
                buf,
                off,
                u64_to_usize(sz, "DT_PLTRELSZ")?,
                expected_ent,
                expected_ent,
                blob_vaddr,
                "DT_JMPREL",
            )?;
        }
    }

    // Bind DT_SYMTAB / DT_STRTAB / hash table to SHT_DYNSYM so the verifier inspects the exact
    // symbol table used by glibc's dynamic linker.
    let str_va = dt_strtab.ok_or_else(|| String::from("PT_DYNAMIC missing required DT_STRTAB"))?;
    let str_sz = dt_strsz.ok_or_else(|| String::from("PT_DYNAMIC missing required DT_STRSZ"))?;
    let sym_va = dt_symtab.ok_or_else(|| String::from("PT_DYNAMIC missing required DT_SYMTAB"))?;
    let sym_ent = dt_syment.ok_or_else(|| String::from("PT_DYNAMIC missing required DT_SYMENT"))?;
    if sym_ent != 24 {
        return Err(format!("invalid DT_SYMENT ({sym_ent}, expected 24)"));
    }
    if dt_hash.is_none() && dt_gnu_hash.is_none() {
        return Err(String::from(
            "PT_DYNAMIC missing dynamic symbol hash table (DT_GNU_HASH or DT_HASH required)",
        ));
    }

    let str_off = vaddr_to_file_offset(&loads, str_va, str_sz)
        .ok_or_else(|| String::from("DT_STRTAB not uniquely backed by PT_LOAD"))?;
    let str_len = u64_to_usize(str_sz, "DT_STRSZ")?;
    let str_end = str_off
        .checked_add(str_len)
        .ok_or_else(|| String::from("DT_STRTAB end overflow"))?;
    let dynstr = buf
        .get(str_off..str_end)
        .ok_or_else(|| String::from("DT_STRTAB extends past EOF"))?;

    let mut dt_needed = Vec::with_capacity(needed_offsets.len());
    for name_off in needed_offsets {
        let lib_name = read_cstr(dynstr, u64_to_usize(name_off, "DT_NEEDED")?)?;
        dt_needed.push(lib_name.to_owned());
    }

    // Locate the unique SHT_DYNSYM and require exact match with DT_SYMTAB & DT_STRTAB.
    let mut dynsym_section: Option<Shdr64> = None;
    for sh in &sections {
        if sh.sh_type == SHT_DYNSYM {
            if dynsym_section.is_some() {
                return Err(String::from("duplicate SHT_DYNSYM section in ELF"));
            }
            dynsym_section = Some(*sh);
        }
    }
    let dynsym_sh =
        dynsym_section.ok_or_else(|| String::from("missing required SHT_DYNSYM section"))?;
    if dynsym_sh.sh_addr != sym_va || dynsym_sh.sh_entsize != 24 {
        return Err(format!(
            "SHT_DYNSYM (addr={:#x}, entsize={}) disagrees with DT_SYMTAB ({sym_va:#x}, 24)",
            dynsym_sh.sh_addr, dynsym_sh.sh_entsize
        ));
    }
    let link = dynsym_sh.sh_link as usize;
    if link >= sections.len() || sections[link].sh_type != SHT_STRTAB {
        return Err(String::from("SHT_DYNSYM has invalid sh_link string table"));
    }
    let dynstr_sh = sections[link];
    let dynstr_sh_off = u64_to_usize(dynstr_sh.sh_offset, "dynstr.sh_offset")?;
    let dynstr_sh_len = u64_to_usize(dynstr_sh.sh_size, "dynstr.sh_size")?;
    let _ = dynstr_sh_off
        .checked_add(dynstr_sh_len)
        .ok_or_else(|| String::from("SHT_DYNSYM linked dynstr end overflow"))?;
    if dynstr_sh.sh_addr != str_va || dynstr_sh.sh_size != str_sz || dynstr_sh_off != str_off {
        return Err(String::from(
            "SHT_DYNSYM linked string table disagrees with DT_STRTAB / DT_STRSZ",
        ));
    }

    let sym_off = u64_to_usize(dynsym_sh.sh_offset, "dynsym.sh_offset")?;
    let sym_sz = u64_to_usize(dynsym_sh.sh_size, "dynsym.sh_size")?;
    if sym_sz == 0 || !sym_sz.is_multiple_of(24) {
        return Err(format!(
            "invalid SHT_DYNSYM size ({sym_sz}, must be non-zero multiple of 24)"
        ));
    }
    let mapped_sym_off = vaddr_to_file_offset(&loads, sym_va, dynsym_sh.sh_size)
        .ok_or_else(|| String::from("DT_SYMTAB range not uniquely backed by PT_LOAD"))?;
    if mapped_sym_off != sym_off {
        return Err(format!(
            "DT_SYMTAB maps to file offset {mapped_sym_off:#x}, disagreeing with SHT_DYNSYM {sym_off:#x}"
        ));
    }
    let sym_end = sym_off
        .checked_add(sym_sz)
        .ok_or_else(|| String::from("SHT_DYNSYM end overflow"))?;
    if sym_end > buf.len() {
        return Err(String::from("SHT_DYNSYM extends past EOF"));
    }
    let dynsym_count = sym_sz / 24;

    // Validate DT_HASH and/or DT_GNU_HASH bounds, buckets, chains, and collect loader-reachable
    // symbol indices so every exported ABI symbol is proven lookup-reachable by glibc.
    let mut hash_reachable_syms: Option<BTreeSet<usize>> = None;
    if let Some(gnu_hash_va) = dt_gnu_hash {
        let gh_off = vaddr_to_file_offset(&loads, gnu_hash_va, 16)
            .ok_or_else(|| String::from("DT_GNU_HASH header not backed by PT_LOAD"))?;
        let nbuckets = u64::from(read_u32_le(buf, gh_off)?);
        let symoffset = u64::from(read_u32_le(buf, gh_off + 4)?);
        let bloom_size = u64::from(read_u32_le(buf, gh_off + 8)?);
        let bloom_shift = read_u32_le(buf, gh_off + 12)?;
        if nbuckets == 0
            || bloom_size == 0
            || !bloom_size.is_power_of_two()
            || bloom_shift >= 32
            || symoffset > dynsym_count as u64
        {
            return Err(format!(
                "invalid DT_GNU_HASH header (nbuckets={nbuckets}, bloom_size={bloom_size}, bloom_shift={bloom_shift}, symoffset={symoffset}, dynsym_count={dynsym_count})"
            ));
        }
        let chain_count = (dynsym_count as u64) - symoffset;
        let bloom_bytes = bloom_size
            .checked_mul(8)
            .ok_or_else(|| String::from("DT_GNU_HASH bloom overflow"))?;
        let buckets_bytes = nbuckets
            .checked_mul(4)
            .ok_or_else(|| String::from("DT_GNU_HASH buckets overflow"))?;
        let chains_bytes = chain_count
            .checked_mul(4)
            .ok_or_else(|| String::from("DT_GNU_HASH chains overflow"))?;
        let total_gh_bytes = 16u64
            .checked_add(bloom_bytes)
            .and_then(|v| v.checked_add(buckets_bytes))
            .and_then(|v| v.checked_add(chains_bytes))
            .ok_or_else(|| String::from("DT_GNU_HASH total size overflow"))?;
        let _ = vaddr_to_file_offset(&loads, gnu_hash_va, total_gh_bytes)
            .ok_or_else(|| String::from("DT_GNU_HASH table extends outside PT_LOAD"))?;

        let bloom_off = gh_off + 16;
        let bloom_size_usize = u64_to_usize(bloom_size, "DT_GNU_HASH bloom_size")?;
        let buckets_off = bloom_off + u64_to_usize(bloom_bytes, "DT_GNU_HASH bloom")?;
        let chains_off = buckets_off + u64_to_usize(buckets_bytes, "DT_GNU_HASH buckets")?;
        let symoffset_usize = u64_to_usize(symoffset, "DT_GNU_HASH symoffset")?;
        let nbuckets_usize = u64_to_usize(nbuckets, "DT_GNU_HASH nbuckets")?;
        let mut reachable = BTreeSet::new();

        for b in 0..nbuckets_usize {
            let start_idx = read_u32_le(buf, buckets_off + b * 4)? as usize;
            if start_idx == 0 {
                continue;
            }
            if start_idx < symoffset_usize || start_idx >= dynsym_count {
                return Err(format!(
                    "DT_GNU_HASH bucket {b} index {start_idx} outside [{symoffset_usize}..{dynsym_count})"
                ));
            }
            let mut idx = start_idx;
            loop {
                if idx >= dynsym_count {
                    return Err(format!(
                        "DT_GNU_HASH chain starting at {start_idx} ran past SHT_DYNSYM ({dynsym_count})"
                    ));
                }
                let chain_entry = read_u32_le(buf, chains_off + (idx - symoffset_usize) * 4)?;
                let st_name = read_u32_le(buf, sym_off + idx * 24)? as usize;
                let sym_name = read_cstr(dynstr, st_name)?;
                let expected_hash = gnu_symbol_hash(sym_name);
                if (expected_hash & !1) != (chain_entry & !1)
                    || (expected_hash as usize % nbuckets_usize) != b
                {
                    return Err(format!(
                        "DT_GNU_HASH chain mismatch for symbol `{sym_name}` at index {idx}"
                    ));
                }
                // Verify glibc's 64-bit Bloom filter passes for `expected_hash`.
                let bloom_idx = ((expected_hash as usize) / 64) & (bloom_size_usize - 1);
                let bloom_word = read_u64_le(buf, bloom_off + bloom_idx * 8)?;
                let bit1 = 1u64 << (expected_hash % 64);
                let bit2 = 1u64 << ((expected_hash >> bloom_shift) % 64);
                if (bloom_word & (bit1 | bit2)) != (bit1 | bit2) {
                    return Err(format!(
                        "DT_GNU_HASH Bloom filter rejects symbol `{sym_name}` at index {idx}"
                    ));
                }
                reachable.insert(idx);
                if (chain_entry & 1) != 0 {
                    break;
                }
                idx += 1;
            }
        }
        hash_reachable_syms = Some(reachable);
    }
    if let Some(hash_va) = dt_hash {
        let hash_off = vaddr_to_file_offset(&loads, hash_va, 8)
            .ok_or_else(|| String::from("DT_HASH header not backed by PT_LOAD"))?;
        let nbucket = u64::from(read_u32_le(buf, hash_off)?);
        let nchain = u64::from(read_u32_le(buf, hash_off + 4)?);
        if nbucket == 0 || nchain != dynsym_count as u64 {
            return Err(format!(
                "DT_HASH header invalid (nbucket={nbucket}, nchain={nchain}, dynsym_count={dynsym_count})"
            ));
        }
        let total_hash_bytes = 8u64
            .checked_add(
                nbucket
                    .checked_add(nchain)
                    .and_then(|n| n.checked_mul(4))
                    .ok_or_else(|| String::from("DT_HASH size overflow"))?,
            )
            .ok_or_else(|| String::from("DT_HASH total size overflow"))?;
        let _ = vaddr_to_file_offset(&loads, hash_va, total_hash_bytes)
            .ok_or_else(|| String::from("DT_HASH table extends outside PT_LOAD"))?;

        // Always validate SysV DT_HASH buckets and every chain entry even when DT_GNU_HASH is also present.
        let buckets_off = hash_off + 8;
        let nbuckets_usize = u64_to_usize(nbucket, "DT_HASH nbucket")?;
        let chains_off = buckets_off + nbuckets_usize * 4;
        for c in 0..dynsym_count {
            let next_idx = read_u32_le(buf, chains_off + c * 4)? as usize;
            if next_idx >= dynsym_count {
                return Err(format!(
                    "DT_HASH chain[{c}] index {next_idx} out of range (dynsym_count={dynsym_count})"
                ));
            }
        }
        let mut sysv_reachable = BTreeSet::new();
        for b in 0..nbuckets_usize {
            let mut idx = read_u32_le(buf, buckets_off + b * 4)? as usize;
            let mut steps = 0usize;
            while idx != 0 {
                if idx >= dynsym_count || steps > dynsym_count {
                    return Err(format!("DT_HASH invalid or cyclic chain at bucket {b}"));
                }
                let st_name = read_u32_le(buf, sym_off + idx * 24)? as usize;
                let sym_name = read_cstr(dynstr, st_name)?;
                if (sysv_symbol_hash(sym_name) as usize % nbuckets_usize) != b {
                    return Err(format!(
                        "DT_HASH bucket mismatch for symbol `{sym_name}` at index {idx}"
                    ));
                }
                sysv_reachable.insert(idx);
                idx = read_u32_le(buf, chains_off + idx * 4)? as usize;
                steps += 1;
            }
        }
        if hash_reachable_syms.is_none() {
            hash_reachable_syms = Some(sysv_reachable);
        }
    }

    // Map DT_VERSYM if present so symbol version flags are checked per entry.
    let versym_slice: Option<&[u8]> = if let Some(vs_va) = dt_versym {
        let vs_bytes = (dynsym_count as u64)
            .checked_mul(2)
            .ok_or_else(|| String::from("DT_VERSYM size overflow"))?;
        let vs_off = vaddr_to_file_offset(&loads, vs_va, vs_bytes)
            .ok_or_else(|| String::from("DT_VERSYM not backed by PT_LOAD"))?;
        let vs_len = u64_to_usize(vs_bytes, "DT_VERSYM size")?;
        let vs_end = vs_off
            .checked_add(vs_len)
            .ok_or_else(|| String::from("DT_VERSYM end overflow"))?;
        Some(
            buf.get(vs_off..vs_end)
                .ok_or_else(|| String::from("DT_VERSYM extends past EOF"))?,
        )
    } else {
        None
    };

    let mut exported_symbols = BTreeMap::new();
    for sym_idx in 0..dynsym_count {
        let entry_off = sym_off + sym_idx * 24;
        let st_name = read_u32_le(buf, entry_off)? as usize;
        let st_info = buf[entry_off + 4];
        let st_other = buf[entry_off + 5];
        let st_shndx = read_u16_le(buf, entry_off + 6)?;

        let bind = st_info >> 4;
        let sym_type = st_info & 0x0F;
        let vis = st_other & 0x03;
        let is_exported_bind = bind == STB_GLOBAL || bind == STB_WEAK || bind == STB_GNU_UNIQUE;
        let is_exported_vis = vis == STV_DEFAULT || vis == STV_PROTECTED;
        if st_shndx == SHN_UNDEF || !is_exported_bind || !is_exported_vis {
            continue;
        }

        let versym = match versym_slice {
            Some(vs) => Some(read_u16_le(vs, sym_idx * 2)?),
            None => None,
        };
        if versym == Some(0) {
            // VER_NDX_LOCAL: explicitly unexported local version.
            continue;
        }

        let sym_name = read_cstr(dynstr, st_name)?;
        if sym_name.is_empty() {
            return Err(format!(
                "exported dynamic symbol at index {sym_idx} has empty name"
            ));
        }
        if let Some(ref reachable) = hash_reachable_syms
            && !reachable.contains(&sym_idx)
        {
            return Err(format!(
                "exported dynamic symbol `{sym_name}` (index {sym_idx}) is unreachable from ELF dynamic hash table"
            ));
        }

        let defined_in_exec_section = st_shndx < SHN_LORESERVE
            && usize::from(st_shndx) < sections.len()
            && (sections[usize::from(st_shndx)].sh_flags & (SHF_ALLOC | SHF_EXECINSTR))
                == (SHF_ALLOC | SHF_EXECINSTR);

        let record = ExportedSymbol {
            name: sym_name.to_owned(),
            bind,
            sym_type,
            shndx: st_shndx,
            defined_in_exec_section,
            versym,
        };
        if exported_symbols
            .insert(sym_name.to_owned(), record)
            .is_some()
        {
            return Err(format!(
                "duplicate exported dynamic symbol `{sym_name}` in SHT_DYNSYM"
            ));
        }
    }

    Ok(ElfInspection {
        blob_offset,
        blob_vaddr,
        blob_flags,
        blob_file_len,
        blob_tag,
        has_bind_now,
        has_nodelete,
        exported_symbols,
        dt_needed,
    })
}

/// Computes the canonical FIPS 140-3 `HMAC-SHA-256` tag over `buf` with
/// `[blob_offset + 32 .. blob_offset + 64]` masked to 32 zero bytes.
pub fn compute_canonical_hmac(buf: &[u8], blob_offset: usize) -> Result<[u8; 32], String> {
    let tag_start = blob_offset
        .checked_add(32)
        .ok_or_else(|| String::from("HMAC tag start offset overflow"))?;
    let tag_end = tag_start
        .checked_add(32)
        .ok_or_else(|| String::from("HMAC tag end offset overflow"))?;
    if tag_end > buf.len() {
        return Err(String::from("HMAC tag slot extends past EOF"));
    }

    let mut mac = HmacSha256::new(&MODULE_INTEGRITY_HMAC_KEY);
    mac.update(&buf[..tag_start]);
    mac.update(&[0u8; 32]);
    mac.update(&buf[tag_end..]);
    Ok(mac.finalize())
}

/// Verifies a sealed ELF64 `.so` image in memory without modifying it.
pub fn verify_elf_bytes(buf: &[u8], require_production: bool) -> Result<ElfInspection, String> {
    let info = inspect_elf64(buf)?;
    if !info.has_bind_now {
        return Err(String::from(
            "ELF missing eager binding flag (`DT_BIND_NOW`/`DF_BIND_NOW`/`DF_1_NOW`; link with `-Wl,-z,now`)",
        ));
    }
    if !info.has_nodelete {
        return Err(String::from(
            "ELF missing process-lifetime residency flag (`DF_1_NODELETE`; link with `-Wl,-z,nodelete`)",
        ));
    }
    if require_production && info.blob_flags != 0 {
        return Err(format!(
            "production build required (flags == 0), found flags={:#x} (dev-os-getrandom non-submission build)",
            info.blob_flags
        ));
    }
    if info.blob_file_len == 0 || info.blob_tag == UNSEALED_HMAC_SENTINEL {
        return Err(String::from(
            "ELF binary is unsealed (file_len == 0 or sentinel HMAC tag present)",
        ));
    }
    if info.blob_file_len != buf.len() as u64 {
        return Err(format!(
            "ELF file length mismatch: blob records {} bytes, actual file is {} bytes",
            info.blob_file_len,
            buf.len()
        ));
    }
    let computed = compute_canonical_hmac(buf, info.blob_offset)?;
    if !ct_eq_slice(&computed, &info.blob_tag).into_bool() {
        return Err(String::from(
            "ELF HMAC-SHA-256 integrity verification FAILED (digest mismatch)",
        ));
    }
    Ok(info)
}

/// Verifies that the exported `.dynsym` symbols match `ALLOWED_FIPS_EXPORTS` exactly (every
/// required export is a callable `STB_GLOBAL` `STT_FUNC` in an executable section with default
/// visibility and non-hidden version) and that `DT_NEEDED` contains ONLY bare SONAMEs in
/// `ALLOWED_DT_NEEDED`.
pub fn verify_exports_and_needed(info: &ElfInspection) -> Result<(), String> {
    for lib in &info.dt_needed {
        if lib.contains('/') || lib.contains('\\') || !ALLOWED_DT_NEEDED.contains(&lib.as_str()) {
            return Err(format!(
                "unapproved DT_NEEDED dependency `{lib}` (allowed bare SONAMEs: {ALLOWED_DT_NEEDED:?})"
            ));
        }
    }

    let expected: BTreeSet<&str> = ALLOWED_FIPS_EXPORTS.iter().copied().collect();
    let actual: BTreeSet<&str> = info.exported_symbols.keys().map(String::as_str).collect();
    if actual != expected {
        let unexpected: Vec<&str> = actual.difference(&expected).copied().collect();
        let missing: Vec<&str> = expected.difference(&actual).copied().collect();
        return Err(format!(
            "ELF .dynsym export allowlist mismatch (expected {} symbols, found {}): unexpected={unexpected:?}, missing={missing:?}",
            expected.len(),
            actual.len()
        ));
    }

    for (name, sym) in &info.exported_symbols {
        if sym.bind != STB_GLOBAL {
            return Err(format!(
                "exported ABI symbol `{name}` must have STB_GLOBAL binding (found bind={})",
                sym.bind
            ));
        }
        if sym.sym_type != STT_FUNC {
            return Err(format!(
                "exported ABI symbol `{name}` must have STT_FUNC type (found type={})",
                sym.sym_type
            ));
        }
        if !sym.defined_in_exec_section {
            return Err(format!(
                "exported ABI symbol `{name}` (shndx={:#x}) is not defined in an executable code section",
                sym.shndx
            ));
        }
        if let Some(v) = sym.versym
            && (v & 0x8000) != 0
        {
            return Err(format!(
                "exported ABI symbol `{name}` has hidden symbol version ({v:#x})"
            ));
        }
    }
    Ok(())
}

/// Seals `buf` in memory (setting `file_len` and computing canonical `HMAC-SHA-256`).
pub fn seal_elf_bytes(buf: &mut [u8], require_production: bool) -> Result<ElfInspection, String> {
    let info = inspect_elf64(buf)?;
    if !info.has_bind_now {
        return Err(String::from(
            "cannot seal ELF without eager binding flag (`-Wl,-z,now`)",
        ));
    }
    if !info.has_nodelete {
        return Err(String::from(
            "cannot seal ELF without process-lifetime residency flag (`-Wl,-z,nodelete`)",
        ));
    }
    if require_production && info.blob_flags != 0 {
        return Err(format!(
            "cannot seal as production artifact: blob flags={:#x} (expected 0)",
            info.blob_flags
        ));
    }
    let file_len_bytes = (buf.len() as u64).to_le_bytes();
    buf[info.blob_offset + 24..info.blob_offset + 32].copy_from_slice(&file_len_bytes);
    buf[info.blob_offset + 32..info.blob_offset + 64].fill(0);
    let tag = compute_canonical_hmac(buf, info.blob_offset)?;
    buf[info.blob_offset + 32..info.blob_offset + 64].copy_from_slice(&tag);
    verify_elf_bytes(buf, require_production)
}

fn create_exclusive_staging_file(
    parent: &Path,
    file_name: &str,
) -> Result<(PathBuf, File), String> {
    let pid = process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    for attempt in 0..32u64 {
        let seq = STAGING_NONCE.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(
            ".{file_name}.fips-seal.{pid}.{nanos:x}.{seq:x}.{attempt}.tmp"
        ));
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(format!(
                    "failed to exclusively create staging file `{}`: {e}",
                    candidate.display()
                ));
            }
        }
    }
    Err(format!(
        "exhausted unique staging filenames in `{}`",
        parent.display()
    ))
}

/// Seals `input_path` via an exclusive randomized staging file (`O_CREAT | O_EXCL`), preserving
/// source permissions, verifying the sealed bytes through the SAME open file handle BEFORE atomic
/// rename into `dest_path`, and syncing the parent directory on Unix.
pub fn seal_file(
    input_path: &Path,
    out_path: Option<&Path>,
    verify_only: bool,
    require_production: bool,
) -> Result<ElfInspection, String> {
    let mut src_file = File::open(input_path)
        .map_err(|e| format!("failed to open `{}`: {e}", input_path.display()))?;
    let src_perms = src_file
        .metadata()
        .map_err(|e| format!("failed to stat `{}`: {e}", input_path.display()))?
        .permissions();
    let mut data = Vec::new();
    src_file
        .read_to_end(&mut data)
        .map_err(|e| format!("failed to read `{}`: {e}", input_path.display()))?;
    drop(src_file);

    if verify_only {
        return verify_elf_bytes(&data, require_production);
    }

    seal_elf_bytes(&mut data, require_production)?;
    let dest = out_path.unwrap_or(input_path);
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid destination path `{}`", dest.display()))?;

    let (staging_path, mut staging_file) = create_exclusive_staging_file(parent, file_name)?;

    let publish = || -> Result<ElfInspection, String> {
        staging_file
            .set_permissions(src_perms)
            .map_err(|e| format!("failed to apply permissions on staging file: {e}"))?;
        staging_file.write_all(&data).map_err(|e| {
            format!(
                "failed to write staging file `{}`: {e}",
                staging_path.display()
            )
        })?;
        staging_file.sync_all().map_err(|e| {
            format!(
                "failed to sync staging file `{}`: {e}",
                staging_path.display()
            )
        })?;

        // Verify the sealed image through the SAME open handle BEFORE closing and renaming.
        staging_file
            .seek(SeekFrom::Start(0))
            .map_err(|e| format!("failed to rewind staging file: {e}"))?;
        // Reuse only the allocation. Verification must see exactly the bytes read back.
        data.clear();
        staging_file
            .read_to_end(&mut data)
            .map_err(|e| format!("failed to re-read staging file handle: {e}"))?;
        let verified = verify_elf_bytes(&data, require_production)?;
        drop(staging_file);

        fs::rename(&staging_path, dest).map_err(|e| {
            format!(
                "failed to atomically rename `{}` -> `{}`: {e}",
                staging_path.display(),
                dest.display()
            )
        })?;
        #[cfg(unix)]
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(verified)
    };

    match publish() {
        Ok(info) => Ok(info),
        Err(err) => {
            // Only removes the exclusive staging path created by this invocation.
            let _ = fs::remove_file(&staging_path);
            Err(err)
        }
    }
}

/// Checks `cargo metadata --locked` + `cargo tree --color never --locked -p quantaegis-fips-cdylib
/// -e normal,build --target all --prefix none -f "{p} [{f}]"` to prove every resolved crate is an
/// exact workspace member (zero external crates, zero out-of-workspace path crates, zero `hazmat`,
/// and when `production == true` zero `dev-os-getrandom`).
fn verify_cdylib_resolved_graph(production: bool) -> Result<(), String> {
    let workspace_specs = crate::sbom::workspace_member_specs()?;
    let profiles: &[(&str, &[&str])] = if production {
        &[
            ("no-default-features", &["--no-default-features"]),
            ("default-features", &[]),
        ]
    } else {
        &[
            ("no-default-features", &["--no-default-features"]),
            ("default-features", &[]),
            ("dev-os-getrandom", &["--features", "dev-os-getrandom"]),
        ]
    };

    for &(label, extra) in profiles {
        let mut cmd = Command::new("cargo");
        cmd.args([
            "tree",
            "--color",
            "never",
            "--locked",
            "-p",
            "quantaegis-fips-cdylib",
            "-e",
            "normal,build",
            "--target",
            "all",
            "--prefix",
            "none",
            "-f",
            "{p} [{f}]",
        ]);
        cmd.args(extra);
        let output = cmd
            .output()
            .map_err(|e| format!("failed to run `cargo tree` ({label}): {e}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("`cargo tree` ({label}) failed: {stderr}"));
        }
        let stdout = String::from_utf8(output.stdout)
            .map_err(|e| format!("`cargo tree` ({label}) non-UTF-8 output: {e}"))?;
        check_cdylib_tree_output(&stdout, label, production, &workspace_specs)?;
    }
    Ok(())
}

fn check_cdylib_tree_output(
    tree_output: &str,
    profile: &str,
    production: bool,
    workspace_specs: &BTreeMap<String, (String, PathBuf)>,
) -> Result<(), String> {
    let mut saw_root = false;
    for raw_line in tree_output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let open = line.rfind('[').ok_or_else(|| {
            format!("unexpected cargo tree line without feature brackets ({profile}): `{line}`")
        })?;
        let close = line[open..].find(']').ok_or_else(|| {
            format!(
                "unexpected cargo tree line with unclosed feature bracket ({profile}): `{line}`"
            )
        })? + open;
        let pkg_spec = line[..open].trim();
        let feats = &line[open + 1..close];

        // Parse `{name} v{version} ({path})` from Cargo's `{p}` format.
        // Registry/git crates omit `({local_path})` or point outside the workspace and fail here.
        let mut parts = pkg_spec.splitn(3, ' ');
        let pkg_name = parts.next().unwrap_or("");
        let version_tok = parts.next().unwrap_or("");
        let path_part = parts.next().unwrap_or("").trim();
        let Some(version) = version_tok.strip_prefix('v') else {
            return Err(format!(
                "unexpected package spec without version ({profile}): `{line}`"
            ));
        };
        let Some(raw_path) = path_part
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
        else {
            return Err(format!(
                "`quantaegis-fips-cdylib` depends on non-workspace external crate `{pkg_name}` ({profile}): `{line}`"
            ));
        };
        let (expected_ver, expected_dir) = workspace_specs.get(pkg_name).ok_or_else(|| {
            format!(
                "`quantaegis-fips-cdylib` depends on non-workspace crate `{pkg_name}` ({profile}): `{line}`"
            )
        })?;
        let actual_dir =
            fs::canonicalize(Path::new(raw_path)).unwrap_or_else(|_| PathBuf::from(raw_path));
        if expected_ver != version || expected_dir != &actual_dir {
            return Err(format!(
                "resolved crate `{pkg_name} v{version} ({})` does not match workspace member `v{expected_ver} ({})` ({profile})",
                actual_dir.display(),
                expected_dir.display()
            ));
        }

        if pkg_name == "quantaegis-fips-cdylib" {
            saw_root = true;
        }
        for feat in feats.split(',').map(str::trim).filter(|f| !f.is_empty()) {
            if feat == "hazmat" {
                return Err(format!(
                    "`quantaegis-fips-cdylib` resolved forbidden `hazmat` feature ({profile}): `{line}`"
                ));
            }
            if production && feat == "dev-os-getrandom" {
                return Err(format!(
                    "production `quantaegis-fips-cdylib` resolved forbidden `dev-os-getrandom` feature ({profile}): `{line}`"
                ));
            }
        }
    }
    if !saw_root {
        return Err(format!(
            "`cargo tree` output for `{profile}` did not include `quantaegis-fips-cdylib`"
        ));
    }
    Ok(())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0F)] as char);
    }
    out
}

/// CLI entry point for `xtask fips-seal`.
pub fn run_seal(
    path: &str,
    out: Option<&str>,
    verify_only: bool,
    require_production: bool,
) -> Result<(), String> {
    let input = Path::new(path);
    let out_path = out.map(Path::new);
    let info = seal_file(input, out_path, verify_only, require_production)?;
    let target_display = out_path.unwrap_or(input).display();
    let mode = if info.blob_flags == 0 {
        "production"
    } else {
        "dev-os-getrandom (NON-SUBMISSION)"
    };
    let verb = if verify_only { "Verified" } else { "Sealed" };
    println!(
        "  [PASS] {verb} FIPS ELF64 artifact: {target_display} ({} bytes, blob@{:#x}, vaddr={:#x}, profile={mode})",
        info.blob_file_len, info.blob_offset, info.blob_vaddr
    );
    Ok(())
}

/// CLI entry point for `xtask fips-verify`.
pub fn run_verify(path: &str, production: bool, skip_cargo_tree: bool) -> Result<(), String> {
    println!("=== [FIPS 140-3] ELF64 Artifact & Boundary Verification ===");
    let input = Path::new(path);
    let data = fs::read(input).map_err(|e| format!("failed to read `{path}`: {e}"))?;
    let info = verify_elf_bytes(&data, production)?;
    verify_exports_and_needed(&info)?;
    if !skip_cargo_tree {
        verify_cdylib_resolved_graph(production)?;
    }
    let sha256 = Sha256::digest(&data);
    let profile = if info.blob_flags == 0 {
        "production (IG D.U Case 4 AF_ALG)"
    } else {
        "dev-os-getrandom (NON-SUBMISSION)"
    };
    println!(
        "  [PASS] ELF64 integrity & layout: {} bytes, sha256={}, HMAC-SHA-256 valid, BIND_NOW, 0 relocations in blob, 0 TEXTREL, profile={profile}",
        info.blob_file_len,
        hex_lower(&sha256)
    );
    println!(
        "  [PASS] Dynamic symbol gate: {}/{} exact callable `quantaegis_fips_*` exports, {} allowlisted DT_NEEDED libs",
        info.exported_symbols.len(),
        ALLOWED_FIPS_EXPORTS.len(),
        info.dt_needed.len()
    );
    if !skip_cargo_tree {
        println!(
            "  [PASS] Resolved Cargo graph (--target all): workspace-only (0 external crates), 0 `hazmat`{}",
            if production {
                ", 0 `dev-os-getrandom`"
            } else {
                ""
            }
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal, spec-valid 64-bit little-endian `ET_DYN` `EM_X86_64` ELF image for
    /// hermetic testing of sealing, tampering, relocation overlap, and `.dynsym` allowlisting.
    #[allow(clippy::struct_excessive_bools)]
    struct SyntheticElfOptions<'a> {
        blob_flags: u32,
        blob_sh_flags: u64,
        blob_load_flags: u32,
        add_overlapping_second_load: bool,
        duplicate_blob_section: bool,
        exports: &'a [&'a str],
        export_sym_type: u8,
        export_shndx_override: Option<u16>,
        dt_needed: &'a [&'a str],
        include_bind_now: bool,
        omit_dt_null: bool,
        add_textrel: bool,
        add_dt_filter: bool,
        add_df1_pie: bool,
        add_rela_at: Option<(u64, u32)>,
        add_jmprel_at: Option<(u64, u32)>,
        add_pltgot_at: Option<u64>,
        add_relr_entries: &'a [u64],
    }

    impl Default for SyntheticElfOptions<'_> {
        fn default() -> Self {
            Self {
                blob_flags: 0,
                blob_sh_flags: SHF_ALLOC,
                blob_load_flags: PF_R,
                add_overlapping_second_load: false,
                duplicate_blob_section: false,
                exports: ALLOWED_FIPS_EXPORTS,
                export_sym_type: STT_FUNC,
                export_shndx_override: None,
                dt_needed: &["libc.so.6"],
                include_bind_now: true,
                omit_dt_null: false,
                add_textrel: false,
                add_dt_filter: false,
                add_df1_pie: false,
                add_rela_at: None,
                add_jmprel_at: None,
                add_pltgot_at: None,
                add_relr_entries: &[],
            }
        }
    }

    #[allow(
        clippy::too_many_lines,
        clippy::cast_possible_truncation,
        clippy::similar_names
    )]
    fn build_synthetic_elf(opts: &SyntheticElfOptions<'_>) -> Vec<u8> {
        // Layout (file offset == virtual address inside a single RO PT_LOAD at 0x0000,
        // plus an executable .text PT_LOAD starting on page 0x10000):
        //   0x0000..0x0040: ELF64 header
        //   0x0040..0x0120: 4 or 5 Phdr64 entries (56 bytes each)
        //   0x0200..0x0240: `.quantaegis_fips_hmac` (64 bytes, 8-byte aligned, RO non-X)
        //   0x0240..      : `.dynstr`, `.dynsym`, `.hash`, `.rela.dyn`, `.rela.plt`, `.relr.dyn`,
        //                   `.dynamic`, `.shstrtab`, Shdr64 table
        //   0x10000..0x10010: `.text` (SHF_ALLOC | SHF_EXECINSTR, separate page PT_LOAD PF_R|PF_X)
        let mut buf = vec![0u8; 0x0240];

        // 1. Blob at 0x0200..0x0240 (vaddr 0x0200).
        let blob_off = 0x0200usize;
        buf[blob_off..blob_off + 16].copy_from_slice(&INTEGRITY_BLOB_MAGIC);
        buf[blob_off + 16..blob_off + 20].copy_from_slice(&INTEGRITY_BLOB_VERSION.to_le_bytes());
        buf[blob_off + 20..blob_off + 24].copy_from_slice(&opts.blob_flags.to_le_bytes());
        buf[blob_off + 24..blob_off + 32].copy_from_slice(&0u64.to_le_bytes());
        buf[blob_off + 32..blob_off + 64].copy_from_slice(&UNSEALED_HMAC_SENTINEL);

        // 2. Build `.dynstr` (needed libs + exported symbols).
        let mut dynstr = vec![0u8];
        let mut needed_offs = Vec::new();
        for lib in opts.dt_needed {
            needed_offs.push(dynstr.len() as u64);
            dynstr.extend_from_slice(lib.as_bytes());
            dynstr.push(0);
        }
        let mut sym_name_offs = Vec::new();
        for sym in opts.exports {
            sym_name_offs.push(dynstr.len() as u32);
            dynstr.extend_from_slice(sym.as_bytes());
            dynstr.push(0);
        }
        let dynstr_off = buf.len();
        buf.extend_from_slice(&dynstr);
        while !buf.len().is_multiple_of(8) {
            buf.push(0);
        }

        // Section index of `.text` will be 2 (0=NULL, 1=.quantaegis_fips_hmac, 2=.text).
        let text_shndx: u16 = 2;

        // 3. Build `.dynsym` (null symbol + exported symbols).
        let dynsym_off = buf.len();
        buf.extend_from_slice(&[0u8; 24]); // STN_UNDEF
        for name_off in &sym_name_offs {
            let mut ent = [0u8; 24];
            ent[0..4].copy_from_slice(&name_off.to_le_bytes());
            ent[4] = (STB_GLOBAL << 4) | (opts.export_sym_type & 0x0F);
            ent[5] = STV_DEFAULT;
            let shndx = opts.export_shndx_override.unwrap_or(text_shndx);
            ent[6..8].copy_from_slice(&shndx.to_le_bytes());
            ent[8..16].copy_from_slice(&0x1_0000u64.to_le_bytes());
            buf.extend_from_slice(&ent);
        }
        let dynsym_sz = buf.len() - dynsym_off;
        let dynsym_count = (dynsym_sz / 24) as u32;

        // 4. Build valid SysV `DT_HASH` linking every exported symbol (`1..dynsym_count`).
        let hash_off = buf.len();
        buf.extend_from_slice(&1u32.to_le_bytes()); // nbucket = 1
        buf.extend_from_slice(&dynsym_count.to_le_bytes());
        let first_sym = u32::from(dynsym_count > 1);
        buf.extend_from_slice(&first_sym.to_le_bytes()); // bucket[0] -> 1
        buf.extend_from_slice(&0u32.to_le_bytes()); // chain[0] = 0
        for idx in 1..dynsym_count {
            let next = if idx + 1 < dynsym_count { idx + 1 } else { 0 };
            buf.extend_from_slice(&next.to_le_bytes());
        }
        while !buf.len().is_multiple_of(8) {
            buf.push(0);
        }

        // 5. Optional `.rela.dyn`
        let rela_off = buf.len();
        let rela_sz = if let Some((r_offset, r_type)) = opts.add_rela_at {
            buf.extend_from_slice(&r_offset.to_le_bytes());
            buf.extend_from_slice(&u64::from(r_type).to_le_bytes());
            buf.extend_from_slice(&0i64.to_le_bytes());
            24usize
        } else {
            0usize
        };

        // 6. Optional `.rela.plt` (`DT_JMPREL`)
        let jmprel_off = buf.len();
        let jmprel_sz = if let Some((r_offset, r_type)) = opts.add_jmprel_at {
            buf.extend_from_slice(&r_offset.to_le_bytes());
            buf.extend_from_slice(&u64::from(r_type).to_le_bytes());
            buf.extend_from_slice(&0i64.to_le_bytes());
            24usize
        } else {
            0usize
        };

        // 7. Optional `.relr.dyn`
        let relr_off = buf.len();
        for &entry in opts.add_relr_entries {
            buf.extend_from_slice(&entry.to_le_bytes());
        }
        let relr_sz = buf.len() - relr_off;

        // 8. Build `.dynamic`
        let dyn_off = buf.len();
        let push_dyn = |buf: &mut Vec<u8>, tag: i64, val: u64| {
            buf.extend_from_slice(&tag.to_le_bytes());
            buf.extend_from_slice(&val.to_le_bytes());
        };
        for noff in needed_offs {
            push_dyn(&mut buf, DT_NEEDED, noff);
        }
        push_dyn(&mut buf, DT_STRTAB, dynstr_off as u64);
        push_dyn(&mut buf, DT_STRSZ, dynstr.len() as u64);
        push_dyn(&mut buf, DT_SYMTAB, dynsym_off as u64);
        push_dyn(&mut buf, DT_SYMENT, 24);
        push_dyn(&mut buf, DT_HASH, hash_off as u64);
        let mut df1 = 0u64;
        if opts.include_bind_now {
            df1 |= DF_1_NOW | DF_1_NODELETE;
        }
        if opts.add_df1_pie {
            df1 |= DF_1_PIE;
        }
        if df1 != 0 {
            push_dyn(&mut buf, DT_FLAGS_1, df1);
        }
        if opts.add_textrel {
            push_dyn(&mut buf, DT_FLAGS, DF_TEXTREL);
        }
        if opts.add_dt_filter {
            push_dyn(&mut buf, DT_FILTER, 0);
        }
        if let Some(pltgot) = opts.add_pltgot_at {
            push_dyn(&mut buf, DT_PLTGOT, pltgot);
        }
        if rela_sz > 0 {
            push_dyn(&mut buf, DT_RELA, rela_off as u64);
            push_dyn(&mut buf, DT_RELASZ, rela_sz as u64);
            push_dyn(&mut buf, DT_RELAENT, 24);
        }
        if jmprel_sz > 0 {
            push_dyn(&mut buf, DT_JMPREL, jmprel_off as u64);
            push_dyn(&mut buf, DT_PLTRELSZ, jmprel_sz as u64);
            push_dyn(&mut buf, DT_PLTREL, DT_RELA as u64);
        }
        if relr_sz > 0 {
            push_dyn(&mut buf, DT_RELR, relr_off as u64);
            push_dyn(&mut buf, DT_RELRSZ, relr_sz as u64);
            push_dyn(&mut buf, DT_RELRENT, 8);
        }
        if !opts.omit_dt_null {
            push_dyn(&mut buf, DT_NULL, 0);
        }
        let dyn_sz = buf.len() - dyn_off;
        let ro_load_end = buf.len();

        // 9. Pad up to 0x10000 for separate executable `.text` PT_LOAD page.
        buf.resize(0x1_0000, 0);
        let text_off = buf.len();
        buf.extend_from_slice(&[0xC3; 16]); // ret instructions
        let text_sz = 16usize;

        // 10. Build `.shstrtab`
        let mut shstrtab = vec![0u8];
        let mut add_s = |s: &str| -> u32 {
            let o = shstrtab.len() as u32;
            shstrtab.extend_from_slice(s.as_bytes());
            shstrtab.push(0);
            o
        };
        let s_blob = add_s(INTEGRITY_SECTION_NAME);
        let s_text = add_s(".text");
        let s_dynstr = add_s(".dynstr");
        let s_dynsym = add_s(".dynsym");
        let s_dynamic = add_s(".dynamic");
        let s_rela = add_s(".rela.dyn");
        let s_relr = add_s(".relr.dyn");
        let s_shstrtab = add_s(".shstrtab");
        let shstrtab_off = buf.len();
        buf.extend_from_slice(&shstrtab);
        while !buf.len().is_multiple_of(8) {
            buf.push(0);
        }

        // 11. Build section header table.
        let mut shdrs: Vec<[u8; 64]> = Vec::new();
        let make_shdr = |name: u32,
                         ty: u32,
                         flags: u64,
                         addr: u64,
                         off: u64,
                         sz: u64,
                         link: u32,
                         align: u64,
                         entsz: u64|
         -> [u8; 64] {
            let mut s = [0u8; 64];
            s[0..4].copy_from_slice(&name.to_le_bytes());
            s[4..8].copy_from_slice(&ty.to_le_bytes());
            s[8..16].copy_from_slice(&flags.to_le_bytes());
            s[16..24].copy_from_slice(&addr.to_le_bytes());
            s[24..32].copy_from_slice(&off.to_le_bytes());
            s[32..40].copy_from_slice(&sz.to_le_bytes());
            s[40..44].copy_from_slice(&link.to_le_bytes());
            s[48..56].copy_from_slice(&align.to_le_bytes());
            s[56..64].copy_from_slice(&entsz.to_le_bytes());
            s
        };
        shdrs.push([0u8; 64]); // 0: SHT_NULL
        // 1: `.quantaegis_fips_hmac`
        shdrs.push(make_shdr(
            s_blob,
            SHT_PROGBITS,
            opts.blob_sh_flags,
            blob_off as u64,
            blob_off as u64,
            INTEGRITY_BLOB_SIZE as u64,
            0,
            8,
            0,
        ));
        // 2: `.text`
        shdrs.push(make_shdr(
            s_text,
            SHT_PROGBITS,
            SHF_ALLOC | SHF_EXECINSTR,
            text_off as u64,
            text_off as u64,
            text_sz as u64,
            0,
            16,
            0,
        ));
        // 3: `.dynstr`
        let dynstr_shndx = shdrs.len() as u32;
        shdrs.push(make_shdr(
            s_dynstr,
            SHT_STRTAB,
            SHF_ALLOC,
            dynstr_off as u64,
            dynstr_off as u64,
            dynstr.len() as u64,
            0,
            1,
            0,
        ));
        // 4: `.dynsym`
        shdrs.push(make_shdr(
            s_dynsym,
            SHT_DYNSYM,
            SHF_ALLOC,
            dynsym_off as u64,
            dynsym_off as u64,
            dynsym_sz as u64,
            dynstr_shndx,
            8,
            24,
        ));
        // 5: `.dynamic`
        shdrs.push(make_shdr(
            s_dynamic,
            SHT_DYNAMIC,
            SHF_ALLOC,
            dyn_off as u64,
            dyn_off as u64,
            dyn_sz as u64,
            dynstr_shndx,
            8,
            16,
        ));
        if rela_sz > 0 {
            shdrs.push(make_shdr(
                s_rela,
                SHT_RELA,
                SHF_ALLOC,
                rela_off as u64,
                rela_off as u64,
                rela_sz as u64,
                0,
                8,
                24,
            ));
        }
        if relr_sz > 0 {
            shdrs.push(make_shdr(
                s_relr,
                SHT_RELR,
                SHF_ALLOC,
                relr_off as u64,
                relr_off as u64,
                relr_sz as u64,
                0,
                8,
                8,
            ));
        }
        if opts.duplicate_blob_section {
            shdrs.push(make_shdr(
                s_blob,
                SHT_PROGBITS,
                opts.blob_sh_flags,
                blob_off as u64,
                blob_off as u64,
                INTEGRITY_BLOB_SIZE as u64,
                0,
                8,
                0,
            ));
        }
        let shstrndx = shdrs.len() as u16;
        shdrs.push(make_shdr(
            s_shstrtab,
            SHT_STRTAB,
            0,
            0,
            shstrtab_off as u64,
            shstrtab.len() as u64,
            0,
            1,
            0,
        ));

        let shoff = buf.len() as u64;
        for sh in &shdrs {
            buf.extend_from_slice(sh);
        }

        // 12. Write program headers at 0x0040.
        let write_phdr =
            |buf: &mut [u8], idx: usize, ty: u32, flags: u32, off: u64, vaddr: u64, sz: u64| {
                let p = 0x40 + idx * 56;
                buf[p..p + 4].copy_from_slice(&ty.to_le_bytes());
                buf[p + 4..p + 8].copy_from_slice(&flags.to_le_bytes());
                buf[p + 8..p + 16].copy_from_slice(&off.to_le_bytes());
                buf[p + 16..p + 24].copy_from_slice(&vaddr.to_le_bytes());
                buf[p + 24..p + 32].copy_from_slice(&vaddr.to_le_bytes());
                buf[p + 32..p + 40].copy_from_slice(&sz.to_le_bytes());
                buf[p + 40..p + 48].copy_from_slice(&sz.to_le_bytes());
                buf[p + 48..p + 56].copy_from_slice(&PAGE_SIZE.to_le_bytes());
            };
        // PT_LOAD 0: RO non-X metadata + blob (0..ro_load_end)
        write_phdr(
            &mut buf,
            0,
            PT_LOAD,
            opts.blob_load_flags,
            0,
            0,
            ro_load_end as u64,
        );
        // PT_LOAD 1: RX `.text` at 0x10000
        write_phdr(
            &mut buf,
            1,
            PT_LOAD,
            PF_R | PF_X,
            text_off as u64,
            text_off as u64,
            text_sz as u64,
        );
        // PT_DYNAMIC
        write_phdr(
            &mut buf,
            2,
            PT_DYNAMIC,
            PF_R,
            dyn_off as u64,
            dyn_off as u64,
            dyn_sz as u64,
        );
        let mut phnum: u16 = 3;
        if opts.add_overlapping_second_load {
            // Malicious later PT_LOAD overlapping the blob's 4 KiB page with RW flags.
            write_phdr(&mut buf, 3, PT_LOAD, PF_R | PF_W, 0, 0, 0x0300);
            phnum = 4;
        }

        // 13. Write ELF64 header at 0x0000..0x0040.
        buf[0..4].copy_from_slice(&ELF_MAGIC);
        buf[4] = ELFCLASS64;
        buf[5] = ELFDATA2LSB;
        buf[6] = EV_CURRENT;
        buf[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        buf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        buf[20..24].copy_from_slice(&EV_CURRENT_U32.to_le_bytes());
        buf[32..40].copy_from_slice(&0x40u64.to_le_bytes()); // e_phoff
        buf[40..48].copy_from_slice(&shoff.to_le_bytes()); // e_shoff
        buf[52..54].copy_from_slice(&ELF64_EHSIZE.to_le_bytes()); // e_ehsize
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&phnum.to_le_bytes()); // e_phnum
        buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        buf[60..62].copy_from_slice(&(shdrs.len() as u16).to_le_bytes()); // e_shnum
        buf[62..64].copy_from_slice(&shstrndx.to_le_bytes()); // e_shstrndx
        buf
    }

    #[test]
    fn seal_file_round_trip_matches_in_memory_output() -> Result<(), String> {
        let mut expected = build_synthetic_elf(&SyntheticElfOptions::default());
        let (path, mut file) = create_exclusive_staging_file(&std::env::temp_dir(), "test.so")?;
        let result = (|| -> Result<(), String> {
            file.write_all(&expected).map_err(|e| e.to_string())?;
            drop(file);
            seal_elf_bytes(&mut expected, true)?;
            seal_file(&path, None, false, true)?;
            seal_file(&path, None, true, true)?;
            if fs::read(&path).map_err(|e| e.to_string())? != expected {
                return Err(String::from("staged bytes differ from in-memory output"));
            }
            Ok(())
        })();
        fs::remove_file(path).map_err(|e| e.to_string())?;
        result
    }

    #[test]
    fn seal_verify_and_tamper_detection_work_end_to_end() {
        let mut elf = build_synthetic_elf(&SyntheticElfOptions::default());

        // Unsealed binary MUST fail verification.
        assert!(verify_elf_bytes(&elf, true).is_err());

        // Seal as production artifact and verify.
        let info = seal_elf_bytes(&mut elf, true).unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(info.blob_flags, 0);
        assert_eq!(info.blob_vaddr, 0x0200);
        assert_eq!(info.blob_file_len, elf.len() as u64);
        assert!(verify_exports_and_needed(&info).is_ok());

        // Restore the sealed bytes after each independent change to .text or the last header.
        for (pos, mask) in [(0x1_0000, 0x01), (elf.len() - 1, 0x80)] {
            elf[pos] ^= mask;
            assert!(verify_elf_bytes(&elf, true).is_err(), "offset {pos}");
            elf[pos] ^= mask;
        }

        // Appending 1 trailing byte -> verification MUST fail (file_len + HMAC mismatch).
        elf.push(0x00);
        assert!(verify_elf_bytes(&elf, true).is_err());
    }

    #[test]
    fn rejects_invalid_layout_flags_dynamic_and_relocations_in_blob() {
        // Dev flag rejected when require_production == true, allowed when false.
        let mut dev_elf = build_synthetic_elf(&SyntheticElfOptions {
            blob_flags: BLOB_FLAG_DEV_OS_GETRANDOM,
            ..Default::default()
        });
        assert!(seal_elf_bytes(&mut dev_elf, true).is_err());
        assert!(seal_elf_bytes(&mut dev_elf, false).is_ok());
        assert!(verify_elf_bytes(&dev_elf, true).is_err());
        assert!(verify_elf_bytes(&dev_elf, false).is_ok());

        // Missing BIND_NOW rejected at seal/verify.
        let mut no_bind_now = build_synthetic_elf(&SyntheticElfOptions {
            include_bind_now: false,
            ..Default::default()
        });
        assert!(seal_elf_bytes(&mut no_bind_now, true).is_err());

        // Writable or executable blob section / PT_LOAD / overlapping second PT_LOAD rejected.
        let writable = build_synthetic_elf(&SyntheticElfOptions {
            blob_sh_flags: SHF_ALLOC | SHF_WRITE,
            ..Default::default()
        });
        assert!(inspect_elf64(&writable).is_err());

        let exec_load = build_synthetic_elf(&SyntheticElfOptions {
            blob_load_flags: PF_R | PF_X,
            ..Default::default()
        });
        assert!(inspect_elf64(&exec_load).is_err());

        let overlap_load = build_synthetic_elf(&SyntheticElfOptions {
            add_overlapping_second_load: true,
            ..Default::default()
        });
        assert!(inspect_elf64(&overlap_load).is_err());

        // Duplicate blob section, missing DT_NULL, DT_TEXTREL, DT_FILTER, DF_1_PIE rejected.
        assert!(
            inspect_elf64(&build_synthetic_elf(&SyntheticElfOptions {
                duplicate_blob_section: true,
                ..Default::default()
            }))
            .is_err()
        );
        assert!(
            inspect_elf64(&build_synthetic_elf(&SyntheticElfOptions {
                omit_dt_null: true,
                ..Default::default()
            }))
            .is_err()
        );
        assert!(
            inspect_elf64(&build_synthetic_elf(&SyntheticElfOptions {
                add_textrel: true,
                ..Default::default()
            }))
            .is_err()
        );
        assert!(
            inspect_elf64(&build_synthetic_elf(&SyntheticElfOptions {
                add_dt_filter: true,
                ..Default::default()
            }))
            .is_err()
        );
        assert!(
            inspect_elf64(&build_synthetic_elf(&SyntheticElfOptions {
                add_df1_pie: true,
                ..Default::default()
            }))
            .is_err()
        );

        // SHT_RELA / DT_RELA overlapping blob rejected; 16-byte R_X86_64_TLSDESC starting 8 bytes
        // BEFORE blob (0x01F8..0x0208) overlaps blob at 0x0200 and MUST be rejected!
        let rela_hit = build_synthetic_elf(&SyntheticElfOptions {
            add_rela_at: Some((0x0220, 8)), // R_X86_64_RELATIVE
            ..Default::default()
        });
        assert!(inspect_elf64(&rela_hit).is_err());

        let tlsdesc_hit = build_synthetic_elf(&SyntheticElfOptions {
            add_rela_at: Some((0x01F8, 36)), // R_X86_64_TLSDESC writes 16 bytes -> reaches 0x0208
            ..Default::default()
        });
        assert!(inspect_elf64(&tlsdesc_hit).is_err());

        let rela_miss = build_synthetic_elf(&SyntheticElfOptions {
            add_rela_at: Some((0x0280, 8)),
            ..Default::default()
        });
        assert!(inspect_elf64(&rela_miss).is_ok());

        // DT_JMPREL overlapping blob rejected; DT_PLTGOT reserved slots overlapping blob rejected.
        let jmprel_hit = build_synthetic_elf(&SyntheticElfOptions {
            add_jmprel_at: Some((0x0200, 7)), // R_X86_64_JUMP_SLOT
            ..Default::default()
        });
        assert!(inspect_elf64(&jmprel_hit).is_err());

        let pltgot_hit = build_synthetic_elf(&SyntheticElfOptions {
            add_pltgot_at: Some(0x01F0), // [0x01F0..0x0208) overlaps blob at 0x0200
            ..Default::default()
        });
        assert!(inspect_elf64(&pltgot_hit).is_err());

        // SHT_RELR / DT_RELR bitmap overlapping blob at 0x0200 + 3*8 = 0x0218 rejected.
        let packed_bitmap = (1u64 << (4 + 1)) | 1;
        let packed_hit = build_synthetic_elf(&SyntheticElfOptions {
            add_relr_entries: &[0x01F0, packed_bitmap],
            ..Default::default()
        });
        assert!(inspect_elf64(&packed_hit).is_err());

        let packed_miss = build_synthetic_elf(&SyntheticElfOptions {
            add_relr_entries: &[0x0280],
            ..Default::default()
        });
        assert!(inspect_elf64(&packed_miss).is_ok());
    }

    #[test]
    fn export_allowlist_and_dt_needed_and_cargo_tree_gates_enforce_policy() {
        // Extra `_derand` export MUST fail allowlist check.
        let mut extra_exports = ALLOWED_FIPS_EXPORTS.to_vec();
        extra_exports.push("quantaegis_fips_ml_kem_keygen_derand");
        let elf = build_synthetic_elf(&SyntheticElfOptions {
            exports: &extra_exports,
            ..Default::default()
        });
        let info = inspect_elf64(&elf).unwrap_or_else(|e| unreachable!("{e}"));
        assert!(verify_exports_and_needed(&info).is_err());

        // Data symbol (`STT_OBJECT = 1`) or `SHN_ABS` (`0xFFF1`) masquerading as ABI export MUST fail.
        let obj_elf = build_synthetic_elf(&SyntheticElfOptions {
            export_sym_type: 1,
            ..Default::default()
        });
        let obj_info = inspect_elf64(&obj_elf).unwrap_or_else(|e| unreachable!("{e}"));
        assert!(verify_exports_and_needed(&obj_info).is_err());

        let abs_elf = build_synthetic_elf(&SyntheticElfOptions {
            export_shndx_override: Some(0xFFF1),
            ..Default::default()
        });
        let abs_info = inspect_elf64(&abs_elf).unwrap_or_else(|e| unreachable!("{e}"));
        assert!(verify_exports_and_needed(&abs_info).is_err());

        // Unapproved `DT_NEEDED` (`libcrypto.so.3` or path-qualified `/lib/libc.so.6`) MUST fail.
        for bad_needed in [
            &["libc.so.6", "libcrypto.so.3"][..],
            &["/lib/libc.so.6"][..],
        ] {
            let bad_elf = build_synthetic_elf(&SyntheticElfOptions {
                dt_needed: bad_needed,
                ..Default::default()
            });
            let bad_info = inspect_elf64(&bad_elf).unwrap_or_else(|e| unreachable!("{e}"));
            assert!(verify_exports_and_needed(&bad_info).is_err());
        }

        // Workspace-bound Cargo tree gate: only verified workspace members allowed.
        let mut ws = BTreeMap::new();
        ws.insert(
            String::from("quantaegis-fips-cdylib"),
            (String::from("0.1.0"), PathBuf::from("/ws/cdylib")),
        );
        ws.insert(
            String::from("quantaegis-fips"),
            (String::from("0.1.0"), PathBuf::from("/ws/fips")),
        );
        ws.insert(
            String::from("quantaegis-drbg"),
            (String::from("0.1.0"), PathBuf::from("/ws/drbg")),
        );

        let clean = "\
quantaegis-fips-cdylib v0.1.0 (/ws/cdylib) []
quantaegis-fips v0.1.0 (/ws/fips) []
quantaegis-drbg v0.1.0 (/ws/drbg) []
";
        assert!(check_cdylib_tree_output(clean, "default", true, &ws).is_ok());

        let dev_tree = "quantaegis-fips-cdylib v0.1.0 (/ws/cdylib) [dev-os-getrandom]\n";
        assert!(check_cdylib_tree_output(dev_tree, "dev", true, &ws).is_err());
        assert!(check_cdylib_tree_output(dev_tree, "dev", false, &ws).is_ok());

        let hazmat_tree = "\
quantaegis-fips-cdylib v0.1.0 (/ws/cdylib) []
quantaegis-fips v0.1.0 (/ws/fips) [hazmat]
";
        assert!(check_cdylib_tree_output(hazmat_tree, "default", false, &ws).is_err());

        // External crates.io crate with a `quantaegis-*` prefix MUST be rejected!
        let spoofed_registry = "\
quantaegis-fips-cdylib v0.1.0 (/ws/cdylib) []
quantaegis-evil v0.1.0 []
";
        assert!(check_cdylib_tree_output(spoofed_registry, "default", true, &ws).is_err());

        // Out-of-workspace path crate MUST be rejected!
        let outside_ws = "\
quantaegis-fips-cdylib v0.1.0 (/ws/cdylib) []
quantaegis-fips v0.1.0 (/tmp/evil) []
";
        assert!(check_cdylib_tree_output(outside_ws, "default", true, &ws).is_err());
    }
}
