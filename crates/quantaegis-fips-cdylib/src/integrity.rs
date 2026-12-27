//! FIPS 140-3 `AS05.05` / `IG 10.2.A` software integrity blob and runtime ELF verifier.
//!
//! # Security & Concurrency Properties
//! - Embeds a 64-byte read-only [`FipsIntegrityBlob`] in `.quantaegis_fips_hmac`, always read via
//!   [`core::ptr::read_volatile`] so `ThinLTO` / LLVM cannot constant-fold the compile-time sentinel.
//! - **Deadlock-Free Loader Introspection**: `dl_iterate_phdr` and `dladdr` run once inside
//!   [`prepare_loader_snapshot`] strictly **outside** the `MODULE` mutex and are cached in a
//!   `OnceLock` (valid for process lifetime because `-Wl,-z,nodelete` pins the DSO). Subsequent
//!   startup, on-demand, and periodic integrity checks inside `MODULE` perform pure non-cancellable
//!   kernel syscalls and never acquire glibc's `_dl_load_lock`.
//! - **Fault-Safe Live Memory Verification**: Reads `PT_DYNAMIC` and every read-only `PT_LOAD`
//!   segment into owned buffers through kernel-mediated `SYS_process_vm_readv` rather than raw
//!   pointer dereferences or `slice::from_raw_parts`, failing closed on unmapped/truncated pages
//!   without triggering `SIGSEGV` / `SIGBUS` or Rust UB.
//! - **RELRO + Writable-Alias Enforcement**: Parses `/proc/self/maps` as raw bytes (immune to
//!   unrelated non-UTF-8 mappings) via verified `procfs`, requires every read-only `PT_LOAD` extent
//!   to fit inside the authenticated file length, verifies `PT_GNU_RELRO` pages are mapped
//!   read-only (`r--p`), opens the canonical path with `O_NOFOLLOW | O_NONBLOCK` (immune to FIFO
//!   blocking), and rejects any `MAP_SHARED | PROT_WRITE` alias or overlapping writable VMA.

use core::mem::size_of;
use core::ptr;

use quantaegis_core::Result;

/// 16-byte magic header matching `xtask/src/fips_seal.rs`.
pub const INTEGRITY_BLOB_MAGIC: [u8; 16] = *b"QAEGIS_FIPS_HMAC";

/// Current `FipsIntegrityBlob` format version.
pub const INTEGRITY_BLOB_VERSION: u32 = 1;

/// Exact size of `FipsIntegrityBlob` in bytes.
pub const INTEGRITY_BLOB_SIZE: usize = 64;

/// Unsealed 32-byte HMAC sentinel before `xtask fips-seal` runs.
pub const UNSEALED_HMAC_SENTINEL: [u8; 32] = [0xA5; 32];

/// Flag bit 0: marks a non-submission `dev-os-getrandom` build.
pub const BLOB_FLAG_DEV_OS_GETRANDOM: u32 = 1 << 0;

/// Expected `flags` field compiled into this build profile.
#[cfg(feature = "dev-os-getrandom")]
pub const EXPECTED_BLOB_FLAGS: u32 = BLOB_FLAG_DEV_OS_GETRANDOM;

/// Expected `flags` field compiled into this build profile.
#[cfg(not(feature = "dev-os-getrandom"))]
pub const EXPECTED_BLOB_FLAGS: u32 = 0;

/// 64-byte read-only ELF integrity metadata & `HMAC-SHA-256` seal.
#[repr(C, align(8))]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FipsIntegrityBlob {
    /// Fixed ASCII magic `"QAEGIS_FIPS_HMAC"`.
    pub magic: [u8; 16],
    /// Format version (`1`, little-endian).
    pub version: u32,
    /// Build profile flags (`0` = production, `1` = `dev-os-getrandom` non-submission).
    pub flags: u32,
    /// Exact sealed ELF file length in bytes (`0` until sealed by `xtask fips-seal`).
    pub file_len: u64,
    /// 32-byte `HMAC-SHA-256` tag (`[0xA5; 32]` sentinel until sealed).
    pub hmac_sha256: [u8; 32],
}

const _: () = assert!(size_of::<FipsIntegrityBlob>() == INTEGRITY_BLOB_SIZE);

impl FipsIntegrityBlob {
    /// Serializes the blob into its exact 64-byte little-endian on-disk representation.
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; INTEGRITY_BLOB_SIZE] {
        let mut out = [0u8; INTEGRITY_BLOB_SIZE];
        out[0..16].copy_from_slice(&self.magic);
        out[16..20].copy_from_slice(&self.version.to_le_bytes());
        out[20..24].copy_from_slice(&self.flags.to_le_bytes());
        out[24..32].copy_from_slice(&self.file_len.to_le_bytes());
        out[32..64].copy_from_slice(&self.hmac_sha256);
        out
    }
}

#[used]
#[cfg_attr(
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu",
        target_pointer_width = "64"
    ),
    unsafe(link_section = ".quantaegis_fips_hmac")
)]
static FIPS_INTEGRITY_BLOB: FipsIntegrityBlob = FipsIntegrityBlob {
    magic: INTEGRITY_BLOB_MAGIC,
    version: INTEGRITY_BLOB_VERSION,
    flags: EXPECTED_BLOB_FLAGS,
    file_len: 0,
    hmac_sha256: UNSEALED_HMAC_SENTINEL,
};

/// Reads [`FIPS_INTEGRITY_BLOB`] via [`ptr::read_volatile`] so `ThinLTO`/LLVM can never
/// constant-fold the compile-time unsealed placeholder values.
#[inline(never)]
pub(crate) fn read_integrity_blob_volatile() -> FipsIntegrityBlob {
    // SAFETY: `FIPS_INTEGRITY_BLOB` is a static, properly aligned, read-only 64-byte struct
    // valid for the entire lifetime of the loaded shared library.
    unsafe { ptr::read_volatile(&raw const FIPS_INTEGRITY_BLOB) }
}

#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu",
        target_pointer_width = "64"
    )
))]
pub(crate) use proc_maps::{RoLoadSegment, validate_mapped_object};

#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu",
        target_pointer_width = "64"
    )
))]
mod proc_maps {
    use super::INTEGRITY_BLOB_SIZE;
    use quantaegis_core::{Error, Result};

    /// Read-only file-backed `PT_LOAD` segment descriptor used by both the Linux verifier and
    /// cross-platform `/proc/self/maps` unit tests.
    #[derive(Copy, Clone, Debug, Eq, PartialEq)]
    pub(crate) struct RoLoadSegment {
        pub(crate) mem_start: usize,
        pub(crate) file_offset: u64,
        pub(crate) filesz: u64,
    }

    /// Parsed single line from Linux `/proc/self/maps` (byte-slice pathname; immune to unrelated
    /// non-UTF-8 mappings).
    #[allow(clippy::struct_excessive_bools)]
    #[derive(Copy, Clone, Debug, Eq, PartialEq)]
    struct ProcMapEntry {
        pub(crate) start: usize,
        pub(crate) end: usize,
        pub(crate) readable: bool,
        pub(crate) writable: bool,
        pub(crate) executable: bool,
        pub(crate) shared: bool,
        pub(crate) file_offset: u64,
        pub(crate) dev_major: u32,
        pub(crate) dev_minor: u32,
        pub(crate) inode: u64,
    }

    /// Canonical file identity extracted from `/proc/self/maps` after validating all read-only
    /// segments, optional `PT_GNU_RELRO` protection, and rejecting any writable aliases.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub(crate) struct MappedFileIdentity {
        pub(crate) dev_major: u32,
        pub(crate) dev_minor: u32,
        pub(crate) inode: u64,
        pub(crate) pathname: Vec<u8>,
    }

    fn trim_ascii_ws_start(mut b: &[u8]) -> &[u8] {
        while let Some((&first, rest)) = b.split_first() {
            if first == b' ' || first == b'\t' {
                b = rest;
            } else {
                break;
            }
        }
        b
    }

    fn take_maps_field<'a>(s: &mut &'a [u8]) -> Option<&'a [u8]> {
        *s = trim_ascii_ws_start(s);
        if s.is_empty() {
            return None;
        }
        if let Some(idx) = s.iter().position(|&b| b == b' ' || b == b'\t') {
            let tok = &s[..idx];
            *s = &s[idx..];
            Some(tok)
        } else {
            let tok = *s;
            *s = &[];
            Some(tok)
        }
    }

    fn parse_hex_usize(bytes: &[u8]) -> Option<usize> {
        let s = core::str::from_utf8(bytes).ok()?;
        usize::from_str_radix(s, 16).ok()
    }

    fn parse_hex_u64(bytes: &[u8]) -> Option<u64> {
        let s = core::str::from_utf8(bytes).ok()?;
        u64::from_str_radix(s, 16).ok()
    }

    fn parse_hex_u32(bytes: &[u8]) -> Option<u32> {
        let s = core::str::from_utf8(bytes).ok()?;
        u32::from_str_radix(s, 16).ok()
    }

    fn parse_dec_u64(bytes: &[u8]) -> Option<u64> {
        let s = core::str::from_utf8(bytes).ok()?;
        s.parse::<u64>().ok()
    }

    /// Parses one raw byte line of Linux `/proc/self/maps`.
    fn parse_proc_maps_line(mut line: &[u8]) -> Option<(ProcMapEntry, &[u8])> {
        while let Some(&last) = line.last() {
            if last == b'\n' || last == b'\r' {
                line = &line[..line.len() - 1];
            } else {
                break;
            }
        }
        if line.is_empty() {
            return None;
        }
        let mut rest = line;

        let addr_range = take_maps_field(&mut rest)?;
        let dash = addr_range.iter().position(|&b| b == b'-')?;
        let start = parse_hex_usize(&addr_range[..dash])?;
        let end = parse_hex_usize(&addr_range[dash + 1..])?;
        if end < start {
            return None;
        }

        let perms = take_maps_field(&mut rest)?;
        if perms.len() != 4 {
            return None;
        }
        let readable = match perms[0] {
            b'r' => true,
            b'-' => false,
            _ => return None,
        };
        let writable = match perms[1] {
            b'w' => true,
            b'-' => false,
            _ => return None,
        };
        let executable = match perms[2] {
            b'x' => true,
            b'-' => false,
            _ => return None,
        };
        let shared = match perms[3] {
            b's' => true,
            b'p' => false,
            _ => return None,
        };

        let offset_hex = take_maps_field(&mut rest)?;
        let file_offset = parse_hex_u64(offset_hex)?;

        let dev_tok = take_maps_field(&mut rest)?;
        let colon = dev_tok.iter().position(|&b| b == b':')?;
        let dev_major = parse_hex_u32(&dev_tok[..colon])?;
        let dev_minor = parse_hex_u32(&dev_tok[colon + 1..])?;

        let inode_dec = take_maps_field(&mut rest)?;
        let inode = parse_dec_u64(inode_dec)?;

        let pathname = trim_ascii_ws_start(rest);

        Some((
            ProcMapEntry {
                start,
                end,
                readable,
                writable,
                executable,
                shared,
                file_offset,
                dev_major,
                dev_minor,
                inode,
            },
            pathname,
        ))
    }

    fn is_valid_canonical_map_path(pathname: &[u8]) -> bool {
        pathname.starts_with(b"/")
            && !pathname.ends_with(b" (deleted)")
            && !pathname.starts_with(b"memfd:")
            && !pathname.contains(&0)
    }

    const MAX_PROC_MAPS_BYTES: usize = 16 * 1024 * 1024;

    // Count every byte before parsing, including blank lines and unrelated
    // mappings. At the exact limit we must still read once more to confirm EOF.
    pub(super) fn read_maps_chunks(
        mut read: impl FnMut(&mut [u8]) -> Result<usize>,
        scratch: &mut [u8],
        mut visit: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        if scratch.is_empty() {
            return Err(Error::SelfTestFailed);
        }
        let mut remaining = MAX_PROC_MAPS_BYTES;
        loop {
            let n = read(scratch)?;
            if n == 0 {
                return Ok(());
            }
            remaining = remaining.checked_sub(n).ok_or(Error::SelfTestFailed)?;
            visit(scratch.get(..n).ok_or(Error::SelfTestFailed)?)?;
        }
    }

    // Borrow complete lines from scratch and keep only the unfinished line
    // across reads. A final line without a newline is also visited.
    fn read_maps_lines(
        read: impl FnMut(&mut [u8]) -> Result<usize>,
        scratch: &mut [u8],
        mut visit: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let mut pending = Vec::new();
        read_maps_chunks(read, scratch, |chunk| {
            for part in chunk.split_inclusive(|&b| b == b'\n') {
                let complete = part.last() == Some(&b'\n');
                if pending.is_empty() && complete {
                    visit(part)?;
                    continue;
                }
                pending
                    .try_reserve(part.len())
                    .map_err(|_| Error::SelfTestFailed)?;
                pending.extend_from_slice(part);
                if complete {
                    visit(&pending)?;
                    pending.clear();
                }
            }
            Ok(())
        })?;
        if !pending.is_empty() {
            visit(&pending)?;
        }
        Ok(())
    }

    impl RoLoadSegment {
        fn end(&self) -> Result<usize> {
            let len = usize::try_from(self.filesz).map_err(|_| Error::SelfTestFailed)?;
            self.mem_start.checked_add(len).ok_or(Error::SelfTestFailed)
        }
    }

    /// Validates raw `/proc/self/maps` bytes against all read-only `PT_LOAD` segments, optional
    /// `PT_GNU_RELRO` page range, and the 64-byte integrity blob address, rejecting deleted/memfd/
    /// relative paths, file-offset mismatches, gaps, writable RELRO pages, overlapping writable
    /// VMAs, and any `MAP_SHARED | PROT_WRITE` alias of the mapped `.so`.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn validate_mapped_object(
        read: impl FnMut(&mut [u8]) -> Result<usize>,
        scratch: &mut [u8],
        ro_segments: &[RoLoadSegment],
        relro_range: Option<(usize, usize)>,
        blob_addr: usize,
        blob_file_off: u64,
    ) -> Result<MappedFileIdentity> {
        if ro_segments.is_empty() {
            return Err(Error::SelfTestFailed);
        }
        let blob_end = blob_addr
            .checked_add(INTEGRITY_BLOB_SIZE)
            .ok_or(Error::SelfTestFailed)?;

        // Every line must parse. Retain only rows needed for coverage, plus
        // shared writable aliases anywhere in the process, even before the
        // first matching segment. Do not assume the rows arrive in order.
        let mut entries = Vec::new();
        let mut path = Vec::new();
        read_maps_lines(read, scratch, |line| {
            if line
                .iter()
                .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            {
                return Ok(());
            }
            let (entry, pathname) = parse_proc_maps_line(line).ok_or(Error::SelfTestFailed)?;
            let overlaps = |start, end| entry.start < end && start < entry.end;
            let mut file_backed = overlaps(blob_addr, blob_end);
            for seg in ro_segments {
                if overlaps(seg.mem_start, seg.end()?) {
                    if entry.writable {
                        return Err(Error::SelfTestFailed);
                    }
                    file_backed |= seg.filesz != 0;
                }
            }
            if file_backed {
                // All file-backed segments and the blob must name the same
                // canonical file. Compare the raw bytes before reusing scratch.
                if !is_valid_canonical_map_path(pathname) {
                    return Err(Error::SelfTestFailed);
                }
                if path.is_empty() {
                    path.try_reserve_exact(pathname.len() + 1)
                        .map_err(|_| Error::SelfTestFailed)?;
                    path.extend_from_slice(pathname);
                } else if path != pathname {
                    return Err(Error::SelfTestFailed);
                }
            } else if !(entry.writable && entry.shared
                || relro_range.is_some_and(|(start, end)| start < end && overlaps(start, end)))
            {
                return Ok(());
            }
            entries.try_reserve(1).map_err(|_| Error::SelfTestFailed)?;
            entries.push(entry);
            Ok(())
        })?;

        let mut identity = None;
        // Only one range is checked at a time. Retain capacity within this call only.
        let mut spans: Vec<(usize, usize)> = Vec::new();
        spans
            .try_reserve_exact(entries.len())
            .map_err(|_| Error::SelfTestFailed)?;
        for seg in ro_segments {
            if seg.filesz == 0 {
                continue;
            }
            let seg_end = seg.end()?;
            spans.clear();
            for entry in &entries {
                if entry.end <= seg.mem_start || entry.start >= seg_end {
                    continue;
                }
                if !entry.readable || entry.writable || entry.shared || entry.inode == 0 {
                    return Err(Error::SelfTestFailed);
                }
                let cur_id = (entry.dev_major, entry.dev_minor, entry.inode);
                match identity {
                    None => identity = Some(cur_id),
                    Some(prev) if prev == cur_id => {}
                    Some(_) => return Err(Error::SelfTestFailed),
                }

                let ov_start = entry.start.max(seg.mem_start);
                let ov_end = entry.end.min(seg_end);

                let map_delta =
                    u64::try_from(ov_start - entry.start).map_err(|_| Error::SelfTestFailed)?;
                let seg_delta =
                    u64::try_from(ov_start - seg.mem_start).map_err(|_| Error::SelfTestFailed)?;
                let map_foff = entry
                    .file_offset
                    .checked_add(map_delta)
                    .ok_or(Error::SelfTestFailed)?;
                let seg_foff = seg
                    .file_offset
                    .checked_add(seg_delta)
                    .ok_or(Error::SelfTestFailed)?;
                if map_foff != seg_foff {
                    return Err(Error::SelfTestFailed);
                }
                spans.push((ov_start, ov_end));
            }

            spans.sort_unstable_by_key(|&(s, _)| s);
            let mut covered = seg.mem_start;
            for &(s, e) in &spans {
                if s > covered {
                    return Err(Error::SelfTestFailed);
                }
                if e > covered {
                    covered = e;
                }
            }
            if covered < seg_end {
                return Err(Error::SelfTestFailed);
            }
        }

        let (dev_major, dev_minor, inode) = identity.ok_or(Error::SelfTestFailed)?;

        spans.clear();
        for entry in &entries {
            if entry.end <= blob_addr || entry.start >= blob_end {
                continue;
            }
            if !entry.readable
                || entry.writable
                || entry.executable
                || entry.shared
                || entry.dev_major != dev_major
                || entry.dev_minor != dev_minor
                || entry.inode != inode
            {
                return Err(Error::SelfTestFailed);
            }
            let ov_start = entry.start.max(blob_addr);
            let ov_end = entry.end.min(blob_end);
            let map_delta =
                u64::try_from(ov_start - entry.start).map_err(|_| Error::SelfTestFailed)?;
            let blob_delta =
                u64::try_from(ov_start - blob_addr).map_err(|_| Error::SelfTestFailed)?;
            let map_foff = entry
                .file_offset
                .checked_add(map_delta)
                .ok_or(Error::SelfTestFailed)?;
            let expected_foff = blob_file_off
                .checked_add(blob_delta)
                .ok_or(Error::SelfTestFailed)?;
            if map_foff != expected_foff {
                return Err(Error::SelfTestFailed);
            }
            spans.push((ov_start, ov_end));
        }
        spans.sort_unstable_by_key(|&(s, _)| s);
        let mut blob_covered = blob_addr;
        for &(s, e) in &spans {
            if s > blob_covered {
                return Err(Error::SelfTestFailed);
            }
            if e > blob_covered {
                blob_covered = e;
            }
        }
        if blob_covered < blob_end {
            return Err(Error::SelfTestFailed);
        }

        if let Some((relro_start, relro_end)) = relro_range
            && relro_start < relro_end
        {
            spans.clear();
            for entry in &entries {
                if entry.end <= relro_start || entry.start >= relro_end {
                    continue;
                }
                if !entry.readable || entry.writable || entry.executable || entry.shared {
                    return Err(Error::SelfTestFailed);
                }
                spans.push((entry.start.max(relro_start), entry.end.min(relro_end)));
            }
            spans.sort_unstable_by_key(|&(s, _)| s);
            let mut covered = relro_start;
            for (s, e) in spans {
                if s > covered {
                    return Err(Error::SelfTestFailed);
                }
                if e > covered {
                    covered = e;
                }
            }
            if covered < relro_end {
                return Err(Error::SelfTestFailed);
            }
        }

        for entry in &entries {
            if !entry.writable {
                continue;
            }
            if entry.shared
                && entry.dev_major == dev_major
                && entry.dev_minor == dev_minor
                && entry.inode == inode
            {
                return Err(Error::SelfTestFailed);
            }
            if entry.start < blob_end && blob_addr < entry.end {
                return Err(Error::SelfTestFailed);
            }
            if let Some((rs, re)) = relro_range
                && rs < re
                && entry.start < re
                && rs < entry.end
            {
                return Err(Error::SelfTestFailed);
            }
            for seg in ro_segments {
                let seg_end = seg.end()?;
                if entry.start < seg_end && seg.mem_start < entry.end {
                    return Err(Error::SelfTestFailed);
                }
            }
        }

        Ok(MappedFileIdentity {
            dev_major,
            dev_minor,
            inode,
            pathname: path,
        })
    }
}

/// Captures immutable glibc loader metadata (`dl_iterate_phdr` + `dladdr`) **outside** the
/// `MODULE` mutex so integrity verification inside `MODULE` can never deadlock with glibc's
/// `_dl_load_lock`.
#[inline]
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn prepare_loader_snapshot() -> Result<()> {
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu",
        target_pointer_width = "64"
    ))]
    {
        linux_verifier::ensure_loader_snapshot()
    }
    #[cfg(not(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu",
        target_pointer_width = "64"
    )))]
    {
        Ok(())
    }
}

/// Platform-specific FIPS 140-3 integrity verifier.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64"
))]
pub(crate) type PlatformIntegrityVerifier = linux_verifier::ElfIntegrityVerifier;

/// Platform-specific FIPS 140-3 integrity verifier (fail-closed stub on non-Linux targets).
#[cfg(not(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64"
)))]
pub(crate) type PlatformIntegrityVerifier = UnsupportedPlatformIntegrityVerifier;

/// Fail-closed integrity verifier stub for non-target platforms (Windows/macOS/x32).
#[cfg(not(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64"
)))]
#[derive(Default)]
pub(crate) struct UnsupportedPlatformIntegrityVerifier;

#[cfg(not(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64"
)))]
impl quantaegis_fips::IntegrityVerifier for UnsupportedPlatformIntegrityVerifier {
    fn verify_integrity(&mut self) -> Result<()> {
        let _ = read_integrity_blob_volatile();
        Err(quantaegis_core::Error::PolicyViolation)
    }
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64"
))]
mod linux_verifier {
    use core::ffi::{CStr, c_int, c_void};
    use core::mem::{offset_of, size_of};
    use core::ptr;
    use std::sync::OnceLock;

    use quantaegis_core::ct::ct_eq_slice;
    use quantaegis_core::{Error, Result};
    use quantaegis_drbg::HmacSha256;
    use quantaegis_fips::{IntegrityVerifier, MODULE_INTEGRITY_HMAC_KEY};

    use super::{
        EXPECTED_BLOB_FLAGS, FIPS_INTEGRITY_BLOB, INTEGRITY_BLOB_MAGIC, INTEGRITY_BLOB_SIZE,
        INTEGRITY_BLOB_VERSION, RoLoadSegment, UNSEALED_HMAC_SENTINEL,
        read_integrity_blob_volatile, validate_mapped_object,
    };
    use crate::sys_linux::{
        DlInfo, DlPhdrInfo, Elf64Phdr, S_IFMT, S_IFREG, Statx, StatxTimestamp, dl_iterate_phdr,
        dladdr, open_ro_cloexec, open_verified_proc_self_maps, pread_exact_retry_eintr,
        read_retry_eintr, read_self_memory_exact, statx_fd, statx_path,
    };

    const PT_LOAD: u32 = 1;
    const PT_DYNAMIC: u32 = 2;
    const PT_GNU_RELRO: u32 = 0x6474_E552;
    const PF_X: u32 = 0x1;
    const PF_W: u32 = 0x2;
    const PF_R: u32 = 0x4;
    const PAGE_SIZE: usize = 4096;

    const DT_NULL: i64 = 0;
    const DT_TEXTREL: i64 = 22;
    const DT_FLAGS: i64 = 30;
    const DF_TEXTREL: u64 = 0x04;

    const MAX_RO_LOAD_SEGMENTS: usize = 16;
    const MAX_DYNAMIC_BYTES: usize = 1024 * 1024;
    const STREAM_CHUNK_BYTES: usize = 16 * 1024;

    struct LoadedSelfSnapshot {
        blob_addr: usize,
        blob_file_off: u64,
        ro_segments: Vec<RoLoadSegment>,
        relro_range: Option<(usize, usize)>,
        dli_fname_nul: Vec<u8>,
        dli_fname_is_absolute: bool,
    }

    static LOADER_SNAPSHOT: OnceLock<core::result::Result<LoadedSelfSnapshot, ()>> =
        OnceLock::new();

    #[derive(Clone, Eq, PartialEq)]
    struct PinnedModuleIdentity {
        dev_major: u32,
        dev_minor: u32,
        inode: u64,
        file_len: u64,
        ctime: StatxTimestamp,
        mtime: StatxTimestamp,
        canonical_path_nul: Vec<u8>,
        hmac_sha256: [u8; 32],
    }

    struct PhdrScanState {
        blob_addr: usize,
        blob_file_off: u64,
        ro_segments: [RoLoadSegment; MAX_RO_LOAD_SEGMENTS],
        ro_count: usize,
        relro_range: Option<(usize, usize)>,
        dyn_addr: usize,
        dyn_len: usize,
        found: bool,
        failed: bool,
    }

    impl PhdrScanState {
        fn new(blob_addr: usize) -> Self {
            Self {
                blob_addr,
                blob_file_off: 0,
                ro_segments: [RoLoadSegment {
                    mem_start: 0,
                    file_offset: 0,
                    filesz: 0,
                }; MAX_RO_LOAD_SEGMENTS],
                ro_count: 0,
                relro_range: None,
                dyn_addr: 0,
                dyn_len: 0,
                found: false,
                failed: false,
            }
        }
    }

    fn page_range_usize(start: usize, len: usize) -> Option<(usize, usize)> {
        let end = start.checked_add(len)?;
        let p_start = start & !(PAGE_SIZE - 1);
        let p_end = end.checked_add(PAGE_SIZE - 1)? & !(PAGE_SIZE - 1);
        Some((p_start, p_end))
    }

    /// `dl_iterate_phdr` callback locating the loaded shared object owning `FIPS_INTEGRITY_BLOB`
    /// and recording validated `PT_LOAD`, `PT_GNU_RELRO`, and `PT_DYNAMIC` ranges WITHOUT
    /// dereferencing `PT_DYNAMIC` memory.
    #[allow(clippy::too_many_lines)]
    unsafe extern "C" fn phdr_callback(
        info: *mut DlPhdrInfo,
        size: usize,
        data: *mut c_void,
    ) -> c_int {
        let min_size = offset_of!(DlPhdrInfo, dlpi_phnum) + size_of::<u16>();
        if info.is_null() || data.is_null() || size < min_size {
            return 0;
        }
        // SAFETY: `data` points to the caller's stack-allocated `PhdrScanState` for the duration
        // of `dl_iterate_phdr`.
        let state = unsafe { &mut *data.cast::<PhdrScanState>() };
        // SAFETY: `info` is valid for at least `min_size` bytes as guaranteed by glibc.
        let dl = unsafe { &*info };
        if dl.dlpi_phdr.is_null() || dl.dlpi_phnum == 0 {
            return 0;
        }
        let phnum = usize::from(dl.dlpi_phnum);
        // SAFETY: glibc guarantees `dlpi_phdr` points to `dlpi_phnum` contiguous `Elf64Phdr`s.
        let phdrs: &[Elf64Phdr] = unsafe { core::slice::from_raw_parts(dl.dlpi_phdr, phnum) };

        let Some(blob_end) = state.blob_addr.checked_add(INTEGRITY_BLOB_SIZE) else {
            state.failed = true;
            return 1;
        };
        let Some((blob_page_start, blob_page_end)) =
            page_range_usize(state.blob_addr, INTEGRITY_BLOB_SIZE)
        else {
            state.failed = true;
            return 1;
        };

        // Check whether this object contains `blob_addr` in any PT_LOAD segment.
        // Note: glibc computes `l_addr + p_vaddr` with unsigned wrapping load bias, while
        // `[seg_start, seg_start + memsz)` must not wrap.
        let mut contains_blob = false;
        for ph in phdrs {
            if ph.p_type != PT_LOAD || ph.p_memsz == 0 {
                continue;
            }
            let (Ok(vaddr), Ok(memsz)) = (usize::try_from(ph.p_vaddr), usize::try_from(ph.p_memsz))
            else {
                continue;
            };
            let seg_start = dl.dlpi_addr.wrapping_add(vaddr);
            let Some(seg_end) = seg_start.checked_add(memsz) else {
                continue;
            };
            if state.blob_addr >= seg_start && blob_end <= seg_end {
                contains_blob = true;
                break;
            }
        }
        if !contains_blob {
            return 0;
        }

        let mut blob_covering_count = 0usize;
        let mut dynamic_ph: Option<Elf64Phdr> = None;
        let mut relro_ph: Option<Elf64Phdr> = None;

        for ph in phdrs {
            match ph.p_type {
                PT_DYNAMIC => {
                    if dynamic_ph.is_some() {
                        state.failed = true;
                        return 1;
                    }
                    dynamic_ph = Some(*ph);
                    continue;
                }
                PT_GNU_RELRO => {
                    if relro_ph.is_some() {
                        state.failed = true;
                        return 1;
                    }
                    relro_ph = Some(*ph);
                    continue;
                }
                PT_LOAD => {}
                _ => continue,
            }

            if ph.p_memsz < ph.p_filesz
                || ph.p_offset.checked_add(ph.p_filesz).is_none()
                || ph.p_vaddr.checked_add(ph.p_memsz).is_none()
            {
                state.failed = true;
                return 1;
            }
            if ph.p_align != 0 && !ph.p_align.is_power_of_two() {
                state.failed = true;
                return 1;
            }
            if ph.p_align > 1 && (ph.p_offset % ph.p_align) != (ph.p_vaddr % ph.p_align) {
                state.failed = true;
                return 1;
            }
            let (Ok(vaddr), Ok(filesz_usize), Ok(memsz_usize)) = (
                usize::try_from(ph.p_vaddr),
                usize::try_from(ph.p_filesz),
                usize::try_from(ph.p_memsz),
            ) else {
                state.failed = true;
                return 1;
            };
            let seg_start = dl.dlpi_addr.wrapping_add(vaddr);
            let Some(seg_file_end) = seg_start.checked_add(filesz_usize) else {
                state.failed = true;
                return 1;
            };
            if seg_start.checked_add(memsz_usize).is_none() {
                state.failed = true;
                return 1;
            }

            if memsz_usize > 0 {
                let Some((seg_page_start, seg_page_end)) = page_range_usize(seg_start, memsz_usize)
                else {
                    state.failed = true;
                    return 1;
                };
                if seg_page_start < blob_page_end && blob_page_start < seg_page_end {
                    blob_covering_count += 1;
                    if blob_covering_count != 1
                        || (ph.p_flags & PF_R) == 0
                        || (ph.p_flags & (PF_W | PF_X)) != 0
                        || state.blob_addr < seg_start
                        || blob_end > seg_file_end
                    {
                        state.failed = true;
                        return 1;
                    }
                    let Ok(rel) = u64::try_from(state.blob_addr - seg_start) else {
                        state.failed = true;
                        return 1;
                    };
                    let Some(foff) = ph.p_offset.checked_add(rel) else {
                        state.failed = true;
                        return 1;
                    };
                    state.blob_file_off = foff;
                }
            }

            if (ph.p_flags & PF_R) != 0 && (ph.p_flags & PF_W) == 0 && ph.p_filesz > 0 {
                if state.ro_count >= MAX_RO_LOAD_SEGMENTS {
                    state.failed = true;
                    return 1;
                }
                state.ro_segments[state.ro_count] = RoLoadSegment {
                    mem_start: seg_start,
                    file_offset: ph.p_offset,
                    filesz: ph.p_filesz,
                };
                state.ro_count += 1;
            }
        }

        if blob_covering_count != 1 || state.ro_count == 0 {
            state.failed = true;
            return 1;
        }

        // Compute page-rounded glibc `_dl_protect_relro` range if PT_GNU_RELRO is present.
        if let Some(relro) = relro_ph
            && relro.p_memsz > 0
        {
            let (Ok(rv), Ok(rm)) = (
                usize::try_from(relro.p_vaddr),
                usize::try_from(relro.p_memsz),
            ) else {
                state.failed = true;
                return 1;
            };
            let start_addr = dl.dlpi_addr.wrapping_add(rv);
            let Some(end_addr) = start_addr.checked_add(rm) else {
                state.failed = true;
                return 1;
            };
            let p_start = start_addr & !(PAGE_SIZE - 1);
            let p_end = end_addr & !(PAGE_SIZE - 1);
            if p_start < p_end {
                state.relro_range = Some((p_start, p_end));
            }
        }

        // Record PT_DYNAMIC bounds (will be read safely outside via `SYS_process_vm_readv`).
        let Some(dyn_ph) = dynamic_ph else {
            state.failed = true;
            return 1;
        };
        if dyn_ph.p_memsz == 0
            || !dyn_ph.p_memsz.is_multiple_of(16)
            || dyn_ph.p_memsz > MAX_DYNAMIC_BYTES as u64
        {
            state.failed = true;
            return 1;
        }
        let (Ok(dyn_vaddr), Ok(dyn_len)) = (
            usize::try_from(dyn_ph.p_vaddr),
            usize::try_from(dyn_ph.p_memsz),
        ) else {
            state.failed = true;
            return 1;
        };
        let dyn_runtime_addr = dl.dlpi_addr.wrapping_add(dyn_vaddr);
        if dyn_runtime_addr.checked_add(dyn_len).is_none() {
            state.failed = true;
            return 1;
        }
        state.dyn_addr = dyn_runtime_addr;
        state.dyn_len = dyn_len;
        state.found = true;
        1
    }

    fn capture_loader_snapshot() -> core::result::Result<LoadedSelfSnapshot, ()> {
        let blob_addr = (&raw const FIPS_INTEGRITY_BLOB) as usize;
        let mut scan = PhdrScanState::new(blob_addr);
        // SAFETY: `phdr_callback` only borrows `&mut scan` synchronously during `dl_iterate_phdr`.
        unsafe {
            let _ = dl_iterate_phdr(phdr_callback, (&raw mut scan).cast::<c_void>());
        }
        if scan.failed || !scan.found || scan.ro_count == 0 {
            return Err(());
        }

        // Copy live PT_DYNAMIC bytes through kernel-mediated `SYS_process_vm_readv` (fault-safe)
        // and verify DT_NULL terminator + absence of DT_TEXTREL / DF_TEXTREL.
        let mut dyn_bytes = Vec::new();
        dyn_bytes.try_reserve_exact(scan.dyn_len).map_err(|_| ())?;
        dyn_bytes.resize(scan.dyn_len, 0u8);
        read_self_memory_exact(scan.dyn_addr, &mut dyn_bytes).map_err(|_| ())?;
        let mut saw_null = false;
        let mut off = 0usize;
        while off + 16 <= dyn_bytes.len() {
            let tag_bytes: [u8; 8] = dyn_bytes[off..off + 8].try_into().map_err(|_| ())?;
            let val_bytes: [u8; 8] = dyn_bytes[off + 8..off + 16].try_into().map_err(|_| ())?;
            let tag = i64::from_le_bytes(tag_bytes);
            let val = u64::from_le_bytes(val_bytes);
            off += 16;
            match tag {
                DT_NULL => {
                    saw_null = true;
                    break;
                }
                DT_TEXTREL => return Err(()),
                DT_FLAGS if (val & DF_TEXTREL) != 0 => return Err(()),
                _ => {}
            }
        }
        if !saw_null {
            return Err(());
        }
        // Release the transient dynamic table before allocating the two
        // process-lifetime snapshot buffers.
        drop(dyn_bytes);

        let mut dl_info = DlInfo {
            dli_fname: ptr::null(),
            dli_fbase: ptr::null_mut(),
            dli_sname: ptr::null(),
            dli_saddr: ptr::null_mut(),
        };
        // SAFETY: `&raw const FIPS_INTEGRITY_BLOB` is a static address in this DSO and
        // `&mut dl_info` is a valid writable `DlInfo`.
        let dl_rc = unsafe {
            dladdr(
                (&raw const FIPS_INTEGRITY_BLOB).cast::<c_void>(),
                &raw mut dl_info,
            )
        };
        if dl_rc == 0 || dl_info.dli_fname.is_null() {
            return Err(());
        }
        // SAFETY: `dladdr` returned non-zero with a non-null NUL-terminated `dli_fname`.
        let name = unsafe { CStr::from_ptr(dl_info.dli_fname) }.to_bytes_with_nul();
        if name.len() <= 1 {
            return Err(());
        }
        let mut dli_fname_nul = Vec::new();
        dli_fname_nul
            .try_reserve_exact(name.len())
            .map_err(|_| ())?;
        dli_fname_nul.extend_from_slice(name);
        let dli_fname_is_absolute = dli_fname_nul[0] == b'/';
        let mut ro_segments = Vec::new();
        ro_segments
            .try_reserve_exact(scan.ro_count)
            .map_err(|_| ())?;
        ro_segments.extend_from_slice(&scan.ro_segments[..scan.ro_count]);

        Ok(LoadedSelfSnapshot {
            blob_addr,
            blob_file_off: scan.blob_file_off,
            ro_segments,
            relro_range: scan.relro_range,
            dli_fname_nul,
            dli_fname_is_absolute,
        })
    }

    pub(crate) fn ensure_loader_snapshot() -> Result<()> {
        if let Some(res) = LOADER_SNAPSHOT.get() {
            return res.as_ref().map(|_| ()).map_err(|()| Error::SelfTestFailed);
        }
        // Capture `dl_iterate_phdr` + `dladdr` completely OUTSIDE both `MODULE.lock()` and
        // `OnceLock`'s internal initialization slot to eliminate any lock-order inversion with
        // glibc's `_dl_load_lock`.
        let captured = capture_loader_snapshot();
        let _ = LOADER_SNAPSHOT.set(captured);
        LOADER_SNAPSHOT
            .get()
            .and_then(|res| res.as_ref().ok())
            .map(|_| ())
            .ok_or(Error::SelfTestFailed)
    }

    fn statx_matches_full(a: &Statx, b: &Statx) -> bool {
        (a.stx_mode & S_IFMT) == S_IFREG
            && (b.stx_mode & S_IFMT) == S_IFREG
            && a.stx_dev_major == b.stx_dev_major
            && a.stx_dev_minor == b.stx_dev_minor
            && a.stx_ino == b.stx_ino
            && a.stx_size == b.stx_size
            && a.stx_ctime == b.stx_ctime
            && a.stx_mtime == b.stx_mtime
    }

    /// Production Linux `x86_64` LP64 ELF `HMAC-SHA-256` software integrity verifier.
    #[derive(Default)]
    pub(crate) struct ElfIntegrityVerifier {
        pinned: Option<PinnedModuleIdentity>,
    }

    impl IntegrityVerifier for ElfIntegrityVerifier {
        #[allow(clippy::too_many_lines)]
        fn verify_integrity(&mut self) -> Result<()> {
            // 1. Read embedded blob via volatile read (prevents ThinLTO constant-folding).
            let mem_blob = read_integrity_blob_volatile();
            if mem_blob.magic != INTEGRITY_BLOB_MAGIC
                || mem_blob.version != INTEGRITY_BLOB_VERSION
                || mem_blob.flags != EXPECTED_BLOB_FLAGS
                || mem_blob.file_len < INTEGRITY_BLOB_SIZE as u64
                || mem_blob.hmac_sha256 == UNSEALED_HMAC_SENTINEL
            {
                return Err(Error::SelfTestFailed);
            }
            let mem_blob_bytes = mem_blob.to_le_bytes();

            // 2. Retrieve immutable loader snapshot captured OUTSIDE `MODULE.lock()`.
            let snapshot = LOADER_SNAPSHOT
                .get()
                .and_then(|res| res.as_ref().ok())
                .ok_or(Error::SelfTestFailed)?;
            let ro_segments = snapshot.ro_segments.as_slice();
            let blob_file_off = snapshot.blob_file_off;
            let blob_file_end = blob_file_off
                .checked_add(INTEGRITY_BLOB_SIZE as u64)
                .ok_or(Error::SelfTestFailed)?;
            if blob_file_end > mem_blob.file_len {
                return Err(Error::SelfTestFailed);
            }

            // Require EVERY read-only PT_LOAD file extent to fit completely inside the
            // authenticated `mem_blob.file_len` (no silent clipping at EOF).
            for seg in ro_segments {
                let seg_file_end = seg
                    .file_offset
                    .checked_add(seg.filesz)
                    .ok_or(Error::SelfTestFailed)?;
                if seg_file_end > mem_blob.file_len {
                    return Err(Error::SelfTestFailed);
                }
            }

            // 3. Parse & validate verified-procfs `/proc/self/maps` (raw bytes, private RO
            //    coverage, RELRO read-only check, no shared writable aliases / writable overlaps).
            // Reuse the file streaming buffer instead of a separate maps array.
            let mut buf = [0u8; STREAM_CHUNK_BYTES];
            let map_id = {
                let maps = open_verified_proc_self_maps().map_err(|_| Error::SelfTestFailed)?;
                validate_mapped_object(
                    |dst| read_retry_eintr(&maps, dst).map_err(|_| Error::SelfTestFailed),
                    &mut buf,
                    ro_segments,
                    snapshot.relro_range,
                    snapshot.blob_addr,
                    blob_file_off,
                )?
            };
            let mut path_nul = map_id.pathname;
            path_nul.push(0);

            // 4. Open canonical path (`O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK` — never
            //    blocks on a FIFO) and verify `statx` identity.
            let fd = open_ro_cloexec(&path_nul, true, true).map_err(|_| Error::SelfTestFailed)?;
            let stx_start = statx_fd(&fd).map_err(|_| Error::SelfTestFailed)?;
            if (stx_start.stx_mode & S_IFMT) != S_IFREG
                || stx_start.stx_dev_major != map_id.dev_major
                || stx_start.stx_dev_minor != map_id.dev_minor
                || stx_start.stx_ino != map_id.inode
                || stx_start.stx_size != mem_blob.file_len
            {
                return Err(Error::SelfTestFailed);
            }
            // Verify `dli_fname` on initial verification (or on every verification when absolute).
            if self.pinned.is_none() || snapshot.dli_fname_is_absolute {
                let stx_dl_start = statx_path(&snapshot.dli_fname_nul, false)
                    .map_err(|_| Error::SelfTestFailed)?;
                if !statx_matches_full(&stx_start, &stx_dl_start) {
                    return Err(Error::SelfTestFailed);
                }
            }

            // 5. Stream full file `[0 .. file_len)` via non-cancellable `SYS_pread64`:
            //    - capture unmasked 64-byte disk blob
            //    - compare every read-only PT_LOAD range against live process memory copied safely
            //      through `SYS_process_vm_readv`
            //    - compute HMAC-SHA-256 masking ONLY `[blob_file_off + 32 .. blob_file_off + 64]`
            let tag_start = blob_file_off.checked_add(32).ok_or(Error::SelfTestFailed)?;
            let tag_end = tag_start.checked_add(32).ok_or(Error::SelfTestFailed)?;

            let mut mac = HmacSha256::new(&MODULE_INTEGRITY_HMAC_KEY);
            let mut disk_blob = [0u8; INTEGRITY_BLOB_SIZE];
            let mut disk_blob_copied = 0usize;
            let mut live_buf = [0u8; STREAM_CHUNK_BYTES];
            let mut pos: u64 = 0;

            while pos < mem_blob.file_len {
                let remaining = mem_blob.file_len - pos;
                let to_read = usize::try_from(remaining.min(STREAM_CHUNK_BYTES as u64))
                    .map_err(|_| Error::SelfTestFailed)?;
                let chunk = &mut buf[..to_read];
                pread_exact_retry_eintr(&fd, pos, chunk).map_err(|_| Error::SelfTestFailed)?;
                let chunk_end = pos
                    .checked_add(to_read as u64)
                    .ok_or(Error::SelfTestFailed)?;

                if pos < blob_file_end && blob_file_off < chunk_end {
                    let ov_start = pos.max(blob_file_off);
                    let ov_end = chunk_end.min(blob_file_end);
                    let src_off =
                        usize::try_from(ov_start - pos).map_err(|_| Error::SelfTestFailed)?;
                    let dst_off = usize::try_from(ov_start - blob_file_off)
                        .map_err(|_| Error::SelfTestFailed)?;
                    let len =
                        usize::try_from(ov_end - ov_start).map_err(|_| Error::SelfTestFailed)?;
                    disk_blob[dst_off..dst_off + len]
                        .copy_from_slice(&chunk[src_off..src_off + len]);
                    disk_blob_copied += len;
                }

                for seg in ro_segments {
                    let seg_file_end = seg
                        .file_offset
                        .checked_add(seg.filesz)
                        .ok_or(Error::SelfTestFailed)?;
                    if pos < seg_file_end && seg.file_offset < chunk_end {
                        let ov_start = pos.max(seg.file_offset);
                        let ov_end = chunk_end.min(seg_file_end);
                        let src_off =
                            usize::try_from(ov_start - pos).map_err(|_| Error::SelfTestFailed)?;
                        let seg_delta = usize::try_from(ov_start - seg.file_offset)
                            .map_err(|_| Error::SelfTestFailed)?;
                        let len = usize::try_from(ov_end - ov_start)
                            .map_err(|_| Error::SelfTestFailed)?;
                        let live_addr = seg
                            .mem_start
                            .checked_add(seg_delta)
                            .ok_or(Error::SelfTestFailed)?;
                        read_self_memory_exact(live_addr, &mut live_buf[..len])
                            .map_err(|_| Error::SelfTestFailed)?;
                        if live_buf[..len] != chunk[src_off..src_off + len] {
                            return Err(Error::SelfTestFailed);
                        }
                    }
                }

                if pos < tag_end && tag_start < chunk_end {
                    let ov_start = pos.max(tag_start);
                    let ov_end = chunk_end.min(tag_end);
                    let mask_off =
                        usize::try_from(ov_start - pos).map_err(|_| Error::SelfTestFailed)?;
                    let mask_len =
                        usize::try_from(ov_end - ov_start).map_err(|_| Error::SelfTestFailed)?;
                    chunk[mask_off..mask_off + mask_len].fill(0);
                }
                mac.update(chunk);
                pos = chunk_end;
            }

            if disk_blob_copied != INTEGRITY_BLOB_SIZE {
                return Err(Error::SelfTestFailed);
            }
            if !ct_eq_slice(&disk_blob, &mem_blob_bytes).into_bool() {
                return Err(Error::SelfTestFailed);
            }

            let computed_tag = mac.finalize();
            if !ct_eq_slice(&computed_tag, &mem_blob.hmac_sha256).into_bool() {
                return Err(Error::SelfTestFailed);
            }

            // 6. End-of-stream TOCTOU & timestamp re-verification on FD and canonical path.
            let stx_end = statx_fd(&fd).map_err(|_| Error::SelfTestFailed)?;
            let stx_path_end = statx_path(&path_nul, true).map_err(|_| Error::SelfTestFailed)?;
            if !statx_matches_full(&stx_start, &stx_end)
                || !statx_matches_full(&stx_start, &stx_path_end)
            {
                return Err(Error::SelfTestFailed);
            }
            if snapshot.dli_fname_is_absolute {
                let stx_dl_end = statx_path(&snapshot.dli_fname_nul, false)
                    .map_err(|_| Error::SelfTestFailed)?;
                if !statx_matches_full(&stx_start, &stx_dl_end) {
                    return Err(Error::SelfTestFailed);
                }
            }

            // 7. Pin immutable identity on first pass and require exact continuity on re-checks.
            let current = PinnedModuleIdentity {
                dev_major: stx_start.stx_dev_major,
                dev_minor: stx_start.stx_dev_minor,
                inode: stx_start.stx_ino,
                file_len: stx_start.stx_size,
                ctime: stx_start.stx_ctime,
                mtime: stx_start.stx_mtime,
                canonical_path_nul: path_nul,
                hmac_sha256: mem_blob.hmac_sha256,
            };
            match &self.pinned {
                None => self.pinned = Some(current),
                Some(prev) if prev == &current => {}
                Some(_) => return Err(Error::SelfTestFailed),
            }

            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integrity_blob_volatile_read_and_serialization_work() {
        let blob = read_integrity_blob_volatile();
        assert_eq!(blob.magic, INTEGRITY_BLOB_MAGIC);
        assert_eq!(blob.version, INTEGRITY_BLOB_VERSION);
        assert_eq!(blob.flags, EXPECTED_BLOB_FLAGS);
        assert_eq!(blob.file_len, 0);
        assert_eq!(blob.hmac_sha256, UNSEALED_HMAC_SENTINEL);

        let bytes = blob.to_le_bytes();
        assert_eq!(&bytes[0..16], &INTEGRITY_BLOB_MAGIC);
        assert_eq!(&bytes[32..64], &UNSEALED_HMAC_SENTINEL);
    }

    fn validate_fixture(
        mut bytes: &[u8],
        segs: &[RoLoadSegment],
        relro: Option<(usize, usize)>,
        blob: usize,
        offset: u64,
    ) -> Result<proc_maps::MappedFileIdentity> {
        validate_mapped_object(
            |out| {
                let n = out.len().min(bytes.len());
                out[..n].copy_from_slice(&bytes[..n]);
                bytes = &bytes[n..];
                Ok(n)
            },
            &mut [0; 31],
            segs,
            relro,
            blob,
            offset,
        )
    }

    #[test]
    fn maps_stream_accepts_every_split_including_non_utf8_and_unordered_ranges() {
        let maps = b"\t\r\n2000-3000 r-xp 1000 08:01 77 /test/\xff.so\r\n\
            3000-4000 r--p 2000 08:01 77 /test/\xff.so\n\
            6000-7000 rw-s 0000 08:01 99 /other\n\
            1000-2000 r--p 0000 08:01 77 /test/\xff.so";
        let seg = RoLoadSegment {
            mem_start: 0x1000,
            file_offset: 0,
            filesz: 0x2000,
        };
        for size in 1..=maps.len() {
            let mut src = &maps[..];
            let result = validate_mapped_object(
                |out| {
                    let n = out.len().min(src.len());
                    out[..n].copy_from_slice(&src[..n]);
                    src = &src[n..];
                    Ok(n)
                },
                &mut vec![0; size],
                &[seg],
                Some((0x3000, 0x4000)),
                0x1100,
                0x100,
            );
            assert!(result.is_ok_and(|id| id.pathname == b"/test/\xff.so" && id.inode == 77));
        }
    }

    #[test]
    fn maps_stream_checks_unrelated_lines_and_earlier_aliases() {
        let segs = [RoLoadSegment {
            mem_start: 0x1000,
            file_offset: 0,
            filesz: 0x1000,
        }];
        let valid = "1000-2000 r--p 0 08:01 77 /test.so\n";
        for other in [
            "9000-a000 rw-s 0 08:01 77 /test.so\n",
            "1000-2000 r--p 0 08:01 77 /other.so\n",
            "1000-2000 r--p 0 08:01 78 /test.so\n",
            "1000-2000 r--p 1 08:01 77 /test.so\n",
            "1000-2000 rw-p 0 08:01 77 /test.so\n",
            "9000-a000 not-a-valid-row\n",
        ] {
            for bytes in [format!("{other}{valid}"), format!("{valid}{other}")] {
                assert!(validate_fixture(bytes.as_bytes(), &segs, None, 0x1100, 0x100).is_err());
            }
        }
        let gap = b"1000-1700 r--p 0 08:01 77 /test.so\n1800-2000 r--p 800 08:01 77 /test.so";
        assert!(validate_fixture(gap, &segs, None, 0x1100, 0x100).is_err());
    }

    #[test]
    fn maps_stream_requires_eof_and_counts_all_bytes_toward_limit() {
        const LIMIT: usize = 16 * 1024 * 1024;
        const CHUNK: usize = 16 * 1024;
        let segs = [RoLoadSegment {
            mem_start: 0x1000,
            file_offset: 0,
            filesz: 0x1000,
        }];
        let valid = b"1000-2000 r--p 0 08:01 77 /test.so\n";
        let mut scratch = vec![0u8; CHUNK];
        let mut blank = vec![b' '; CHUNK];
        blank[CHUNK - 1] = b'\n';
        for (length, fail, accepted) in [
            (valid.len(), true, false),
            (valid.len() + 7, false, true),
            (LIMIT, false, true),
            (LIMIT, true, false),
            (LIMIT + 1, false, false),
        ] {
            let mut total = 0;
            let mut eof_attempted = false;
            let read = |out: &mut [u8]| {
                let n = out.len().min(length - total);
                if n == 0 {
                    eof_attempted = true;
                    if fail {
                        return Err(quantaegis_core::Error::SelfTestFailed);
                    }
                    return Ok(0);
                }
                out[..n].copy_from_slice(&blank[..n]);
                if total == 0 {
                    out[..valid.len()].copy_from_slice(valid);
                }
                total += n;
                Ok(n)
            };
            let result = if cfg!(miri) && length >= LIMIT {
                // Exercise the full byte budget and EOF under Miri without
                // parsing thousands of identical blank lines. Native tests
                // pass these same inputs through the entire validator.
                let mut delivered = 0;
                let result = proc_maps::read_maps_chunks(read, &mut scratch, |chunk| {
                    delivered += chunk.len();
                    Ok(())
                });
                assert_eq!(delivered, LIMIT);
                result
            } else {
                validate_mapped_object(read, &mut scratch, &segs, None, 0x1100, 0x100).map(|_| ())
            };
            assert_eq!(total, length);
            assert_eq!(eof_attempted, length <= LIMIT);
            assert_eq!(result.is_ok(), accepted);
        }
    }

    #[test]
    fn proc_maps_validator_accepts_valid_layout_relro_non_utf8_and_rejects_attacks() {
        let mut valid_maps = Vec::from(
            &b"7f0000000000-7f0000002000 r--p 00000000 08:01 123456 /usr/lib/libquantaegis_fips.so\n\
7f0000002000-7f0000005000 r-xp 00002000 08:01 123456 /usr/lib/libquantaegis_fips.so\n\
7f0000005000-7f0000006000 r--p 00005000 08:01 123456 /usr/lib/libquantaegis_fips.so\n\
7f0000006000-7f0000007000 rw-p 00006000 08:01 123456 /usr/lib/libquantaegis_fips.so\n\
7f0000080000-7f0000081000 r--p 00000000 08:01 999999 /tmp/unrelated-\xFF\xFE.dat\n"[..],
        );
        let segs = [
            RoLoadSegment {
                mem_start: 0x7f00_0000_0000,
                file_offset: 0x0000,
                filesz: 0x1800,
            },
            RoLoadSegment {
                mem_start: 0x7f00_0000_2000,
                file_offset: 0x2000,
                filesz: 0x2400,
            },
        ];
        let relro = Some((0x7f00_0000_5000, 0x7f00_0000_6000));

        // Valid layout including RELRO + unrelated non-UTF-8 mapping MUST pass!
        let id = validate_fixture(&valid_maps, &segs, relro, 0x7f00_0000_0200, 0x0200);
        assert!(id.is_ok());
        if let Ok(id) = id {
            assert_eq!(id.dev_major, 0x08);
            assert_eq!(id.dev_minor, 0x01);
            assert_eq!(id.inode, 123_456);
            assert_eq!(id.pathname, b"/usr/lib/libquantaegis_fips.so");
        }

        // Writable RELRO range MUST be rejected!
        let bad_relro = Some((0x7f00_0000_6000, 0x7f00_0000_7000));
        assert!(validate_fixture(&valid_maps, &segs, bad_relro, 0x7f00_0000_0200, 0x0200).is_err());

        // Deleted file MUST be rejected.
        let deleted = b"7f0000000000-7f0000002000 r--p 00000000 08:01 123456 /usr/lib/libquantaegis_fips.so (deleted)\n\
7f0000002000-7f0000005000 r-xp 00002000 08:01 123456 /usr/lib/libquantaegis_fips.so (deleted)\n";
        assert!(validate_fixture(deleted, &segs, None, 0x7f00_0000_0200, 0x0200).is_err());

        // Shared writable alias (`rw-s`) of the same (dev, inode) MUST be rejected!
        valid_maps.extend_from_slice(
            b"7f0000090000-7f0000091000 rw-s 00000000 08:01 123456 /usr/lib/libquantaegis_fips.so\n",
        );
        assert!(validate_fixture(&valid_maps, &segs, relro, 0x7f00_0000_0200, 0x0200).is_err());
    }
}
