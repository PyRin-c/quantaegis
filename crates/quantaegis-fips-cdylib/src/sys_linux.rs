//! Direct zero-dependency Linux `x86_64` LP64 GNU non-cancellable syscall and glibc
//! dynamic-linker bindings.
//!
//! Confined strictly to:
//! `#[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu", target_pointer_width = "64"))]`.
//!
//! All kernel I/O, socket, descriptor, and virtual-memory operations invoke `syscall(2)` directly
//! rather than glibc POSIX cancellation-point wrappers (`open`/`read`/`pread`/`close`/`accept4`),
//! preventing deferred `pthread_cancel` forced unwinds from crossing a Rust `extern "C"` boundary
//! while holding internal module locks.

#![cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64"
))]

use core::cmp::Ordering;
use core::ffi::{c_char, c_int, c_long, c_void};
use core::mem::{offset_of, size_of};
#[cfg(not(feature = "dev-os-getrandom"))]
use core::ptr;
use core::sync::atomic::AtomicU64;

#[inline]
#[allow(clippy::cast_possible_wrap)]
const fn usize_arg(v: usize) -> c_long {
    v as c_long
}

#[inline]
#[allow(clippy::cast_possible_wrap)]
const fn u64_arg(v: u64) -> c_long {
    v as c_long
}

// Linux `x86_64` (`<asm/unistd_64.h>`) syscall numbers.
const SYS_READ: c_long = 0;
const SYS_CLOSE: c_long = 3;
const SYS_MMAP: c_long = 9;
const SYS_MUNMAP: c_long = 11;
const SYS_PREAD64: c_long = 17;
const SYS_MADVISE: c_long = 28;
const SYS_GETPID: c_long = 39;
#[cfg(not(feature = "dev-os-getrandom"))]
const SYS_SOCKET: c_long = 41;
#[cfg(not(feature = "dev-os-getrandom"))]
const SYS_BIND: c_long = 49;
#[cfg(not(feature = "dev-os-getrandom"))]
const SYS_SETSOCKOPT: c_long = 54;
const SYS_FSTATFS: c_long = 138;
const SYS_OPENAT: c_long = 257;
const SYS_READLINKAT: c_long = 267;
#[cfg(not(feature = "dev-os-getrandom"))]
const SYS_ACCEPT4: c_long = 288;
const SYS_PROCESS_VM_READV: c_long = 310;
#[cfg(feature = "dev-os-getrandom")]
const SYS_GETRANDOM: c_long = 318;
const SYS_STATX: c_long = 332;
const SYS_OPENAT2: c_long = 437;

// Linux `x86_64` `AF_ALG` constants (`<linux/if_alg.h>`, `<sys/socket.h>`).
#[cfg(not(feature = "dev-os-getrandom"))]
const AF_ALG: c_long = 38;
#[cfg(not(feature = "dev-os-getrandom"))]
const SOCK_SEQPACKET: c_long = 5;
#[cfg(not(feature = "dev-os-getrandom"))]
const SOCK_CLOEXEC: c_long = 0o200_0000;
#[cfg(not(feature = "dev-os-getrandom"))]
const SOL_ALG: c_long = 279;
#[cfg(not(feature = "dev-os-getrandom"))]
const ALG_SET_KEY: c_long = 1;

// Linux `x86_64` file, procfs, `openat2`, and `statx` constants.
const O_RDONLY: u64 = 0;
const O_NONBLOCK: u64 = 0o4000;
const O_DIRECTORY: u64 = 0o200_000;
const O_NOFOLLOW: u64 = 0o400_000;
const O_CLOEXEC: u64 = 0o200_0000;

const AT_FDCWD: c_long = -100;
const AT_SYMLINK_NOFOLLOW: c_long = 0x0100;
const AT_EMPTY_PATH: c_long = 0x1000;

const RESOLVE_NO_XDEV: u64 = 0x01;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;

const PROC_SUPER_MAGIC: i64 = 0x9fa0;

// Linux `x86_64` `mmap` / `madvise` constants for `MADV_WIPEONFORK` guard page.
const PROT_READ: c_long = 0x1;
const PROT_WRITE: c_long = 0x2;
const MAP_PRIVATE: c_long = 0x02;
const MAP_ANONYMOUS: c_long = 0x20;
const MADV_WIPEONFORK: c_long = 18;
const PAGE_SIZE: usize = 4096;

pub(crate) const STATX_TYPE: u32 = 0x0001;
pub(crate) const STATX_MTIME: u32 = 0x0040;
pub(crate) const STATX_CTIME: u32 = 0x0080;
pub(crate) const STATX_INO: u32 = 0x0100;
pub(crate) const STATX_SIZE: u32 = 0x0200;
pub(crate) const STATX_REQUIRED_MASK: u32 =
    STATX_TYPE | STATX_INO | STATX_SIZE | STATX_CTIME | STATX_MTIME;

pub(crate) const S_IFMT: u16 = 0o170_000;
pub(crate) const S_IFREG: u16 = 0o100_000;

const EINTR: c_int = 4;

/// `<linux/if_alg.h>` `struct sockaddr_alg`.
#[cfg(not(feature = "dev-os-getrandom"))]
#[repr(C)]
#[allow(clippy::struct_field_names)]
struct SockAddrAlg {
    salg_family: u16,
    salg_type: [u8; 14],
    salg_feat: u32,
    salg_mask: u32,
    salg_name: [u8; 64],
}

#[cfg(not(feature = "dev-os-getrandom"))]
const _: () = assert!(size_of::<SockAddrAlg>() == 88);

/// `<linux/openat2.h>` `struct open_how`.
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

const _: () = assert!(size_of::<OpenHow>() == 24);

/// `<sys/uio.h>` `struct iovec`.
#[repr(C)]
struct IoVec {
    iov_base: *mut c_void,
    iov_len: usize,
}

const _: () = assert!(size_of::<IoVec>() == 16);

/// `<asm/statfs.h>` `struct statfs` on Linux `x86_64` (120 bytes; `f_type` at offset 0).
#[repr(C)]
struct StatFs {
    f_type: i64,
    rest: [i64; 14],
}

const _: () = assert!(size_of::<StatFs>() == 120);

/// `<linux/stat.h>` `struct statx_timestamp`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct StatxTimestamp {
    pub(crate) tv_sec: i64,
    pub(crate) tv_nsec: u32,
    pub(crate) reserved: i32,
}

/// `<linux/stat.h>` `struct statx` (256 bytes on Linux `x86_64`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct Statx {
    pub(crate) stx_mask: u32,
    pub(crate) stx_blksize: u32,
    pub(crate) stx_attributes: u64,
    pub(crate) stx_nlink: u32,
    pub(crate) stx_uid: u32,
    pub(crate) stx_gid: u32,
    pub(crate) stx_mode: u16,
    pub(crate) spare0: [u16; 1],
    pub(crate) stx_ino: u64,
    pub(crate) stx_size: u64,
    pub(crate) stx_blocks: u64,
    pub(crate) stx_attributes_mask: u64,
    pub(crate) stx_atime: StatxTimestamp,
    pub(crate) stx_btime: StatxTimestamp,
    pub(crate) stx_ctime: StatxTimestamp,
    pub(crate) stx_mtime: StatxTimestamp,
    pub(crate) stx_rdev_major: u32,
    pub(crate) stx_rdev_minor: u32,
    pub(crate) stx_dev_major: u32,
    pub(crate) stx_dev_minor: u32,
    pub(crate) stx_mnt_id: u64,
    pub(crate) stx_dio_mem_align: u32,
    pub(crate) stx_dio_offset_align: u32,
    pub(crate) spare3: [u64; 12],
}

const _: () = assert!(size_of::<Statx>() == 256);
const _: () = assert!(offset_of!(Statx, stx_mode) == 28);
const _: () = assert!(offset_of!(Statx, stx_ino) == 32);
const _: () = assert!(offset_of!(Statx, stx_size) == 40);
const _: () = assert!(offset_of!(Statx, stx_ctime) == 96);
const _: () = assert!(offset_of!(Statx, stx_mtime) == 112);
const _: () = assert!(offset_of!(Statx, stx_dev_major) == 136);
const _: () = assert!(offset_of!(Statx, stx_dev_minor) == 140);

/// `<elf.h>` `Elf64_Phdr` (56 bytes).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[allow(clippy::struct_field_names)]
pub(crate) struct Elf64Phdr {
    pub(crate) p_type: u32,
    pub(crate) p_flags: u32,
    pub(crate) p_offset: u64,
    pub(crate) p_vaddr: u64,
    pub(crate) p_paddr: u64,
    pub(crate) p_filesz: u64,
    pub(crate) p_memsz: u64,
    pub(crate) p_align: u64,
}

const _: () = assert!(size_of::<Elf64Phdr>() == 56);

/// `<link.h>` prefix of `struct dl_phdr_info`.
#[repr(C)]
#[allow(clippy::struct_field_names)]
pub(crate) struct DlPhdrInfo {
    pub(crate) dlpi_addr: usize,
    pub(crate) dlpi_name: *const c_char,
    pub(crate) dlpi_phdr: *const Elf64Phdr,
    pub(crate) dlpi_phnum: u16,
}

/// `<dlfcn.h>` `Dl_info`.
#[repr(C)]
#[allow(clippy::struct_field_names)]
pub(crate) struct DlInfo {
    pub(crate) dli_fname: *const c_char,
    pub(crate) dli_fbase: *mut c_void,
    pub(crate) dli_sname: *const c_char,
    pub(crate) dli_saddr: *mut c_void,
}

pub(crate) type DlIterateCallback =
    unsafe extern "C" fn(info: *mut DlPhdrInfo, size: usize, data: *mut c_void) -> c_int;

unsafe extern "C" {
    fn __errno_location() -> *mut c_int;
    fn syscall(number: c_long, ...) -> c_long;
    pub(crate) fn dl_iterate_phdr(callback: DlIterateCallback, data: *mut c_void) -> c_int;
    pub(crate) fn dladdr(addr: *const c_void, info: *mut DlInfo) -> c_int;
}

/// RAII Linux file descriptor guard that unconditionally closes via non-cancellable `SYS_close`.
pub(crate) struct OwnedFd {
    fd: c_int,
}

impl OwnedFd {
    #[inline]
    fn from_raw_long(rc: c_long) -> Result<Self, c_int> {
        if rc < 0 {
            Err(last_errno())
        } else {
            let fd = c_int::try_from(rc).map_err(|_| 22)?;
            Ok(Self { fd })
        }
    }

    #[inline]
    pub(crate) const fn as_raw(&self) -> c_int {
        self.fd
    }
}

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: `self.fd` is an open owned descriptor; per Linux `close(2)`, `close` is
            // called once via non-cancellable `SYS_close` and never retried after `EINTR`.
            unsafe {
                let _ = syscall(SYS_CLOSE, c_long::from(self.fd));
            }
            self.fd = -1;
        }
    }
}

#[inline]
pub(crate) fn last_errno() -> c_int {
    // SAFETY: `__errno_location()` always returns a valid thread-local `errno` pointer in glibc.
    unsafe {
        let ptr = __errno_location();
        if ptr.is_null() { 0 } else { *ptr }
    }
}

/// Returns the current process ID via non-cancellable `SYS_getpid` (uncached, zero allocation).
#[inline]
pub(crate) fn current_pid() -> i32 {
    // SAFETY: `SYS_getpid` takes no arguments and never fails.
    let rc = unsafe { syscall(SYS_GETPID) };
    i32::try_from(rc).unwrap_or(-1)
}

/// Allocates a single 4 KiB private anonymous page marked `MADV_WIPEONFORK` so any child process
/// (including across `CLONE_NEWPID` namespaces) atomically observes zeroed memory immediately on
/// `fork()`/`clone()`.
pub(crate) fn alloc_wipeonfork_page() -> Result<*mut AtomicU64, c_int> {
    // SAFETY: `SYS_mmap` with `NULL` addr, `MAP_PRIVATE | MAP_ANONYMOUS`, `fd = -1` allocates a
    // fresh 4 KiB zeroed page or returns `-1` (`MAP_FAILED`).
    let rc = unsafe {
        syscall(
            SYS_MMAP,
            0 as c_long,
            usize_arg(PAGE_SIZE),
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1 as c_long,
            0 as c_long,
        )
    };
    if rc == -1 || rc == 0 {
        return Err(last_errno());
    }
    let addr = usize::try_from(rc).map_err(|_| 12)?;
    // SAFETY: `addr` is a page-aligned 4 KiB mapping returned by `SYS_mmap`.
    let madv_rc = unsafe {
        syscall(
            SYS_MADVISE,
            usize_arg(addr),
            usize_arg(PAGE_SIZE),
            MADV_WIPEONFORK,
        )
    };
    if madv_rc != 0 {
        let err = last_errno();
        munmap_page(addr as *mut AtomicU64);
        return Err(err);
    }
    Ok(addr as *mut AtomicU64)
}

/// Unmaps a 4 KiB page previously returned by [`alloc_wipeonfork_page`].
pub(crate) fn munmap_page(ptr: *mut AtomicU64) {
    if !ptr.is_null() {
        // SAFETY: `ptr` is a 4 KiB page mapping allocated by `alloc_wipeonfork_page`.
        unsafe {
            let _ = syscall(SYS_MUNMAP, ptr as c_long, usize_arg(PAGE_SIZE));
        }
    }
}

/// Copies `dest.len()` bytes from the current process's own virtual address `remote_addr` into
/// `dest` via kernel-mediated `SYS_process_vm_readv`.
///
/// Unlike raw pointer dereference, unmapped, remapped, or truncated memory returns an error
/// (`EFAULT` or short read) instead of triggering `SIGSEGV` / `SIGBUS` or Rust UB.
pub(crate) fn read_self_memory_exact(remote_addr: usize, dest: &mut [u8]) -> Result<(), c_int> {
    if dest.is_empty() {
        return Ok(());
    }
    let pid = current_pid();
    if pid <= 0 {
        return Err(3); // ESRCH
    }
    let mut done = 0usize;
    while done < dest.len() {
        let cur_remote = remote_addr.checked_add(done).ok_or(14)?;
        let remaining = dest.len() - done;
        let local = IoVec {
            iov_base: dest[done..].as_mut_ptr().cast::<c_void>(),
            iov_len: remaining,
        };
        let remote = IoVec {
            iov_base: cur_remote as *mut c_void,
            iov_len: remaining,
        };
        // SAFETY: `local` points to valid writable slice `dest[done..]` and `remote` describes the
        // target virtual address range in our own process; the kernel validates readability safely.
        let rc = unsafe {
            syscall(
                SYS_PROCESS_VM_READV,
                c_long::from(pid),
                (&raw const local) as c_long,
                1 as c_long,
                (&raw const remote) as c_long,
                1 as c_long,
                0 as c_long,
            )
        };
        match rc.cmp(&0) {
            Ordering::Greater => {
                let n = usize::try_from(rc).map_err(|_| 5)?;
                if n > remaining {
                    return Err(5);
                }
                done += n;
            }
            Ordering::Equal => return Err(14), // EFAULT
            Ordering::Less => {
                let err = last_errno();
                if err != EINTR {
                    return Err(err);
                }
            }
        }
    }
    Ok(())
}

/// Opens a NUL-terminated path read-only with `O_CLOEXEC` (and optional `O_NOFOLLOW` /
/// `O_NONBLOCK`) via non-cancellable `SYS_openat`.
pub(crate) fn open_ro_cloexec(
    path_nul: &[u8],
    nofollow: bool,
    nonblock: bool,
) -> Result<OwnedFd, c_int> {
    if path_nul.last().copied() != Some(0) {
        return Err(22);
    }
    let mut flags = O_RDONLY | O_CLOEXEC;
    if nofollow {
        flags |= O_NOFOLLOW;
    }
    if nonblock {
        flags |= O_NONBLOCK;
    }
    loop {
        // SAFETY: `path_nul` is NUL-terminated; `SYS_openat` is non-cancellable.
        let rc = unsafe {
            syscall(
                SYS_OPENAT,
                AT_FDCWD,
                path_nul.as_ptr().cast::<c_char>() as c_long,
                u64_arg(flags),
                0 as c_long,
            )
        };
        if rc >= 0 {
            return OwnedFd::from_raw_long(rc);
        }
        let err = last_errno();
        if err != EINTR {
            return Err(err);
        }
    }
}

fn open_verified_proc_root() -> Result<OwnedFd, c_int> {
    let proc_dir = loop {
        let flags = O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW;
        // SAFETY: static NUL-terminated `"/proc\0"` string.
        let rc = unsafe {
            syscall(
                SYS_OPENAT,
                AT_FDCWD,
                c"/proc".as_ptr() as c_long,
                u64_arg(flags),
                0 as c_long,
            )
        };
        if rc >= 0 {
            break OwnedFd::from_raw_long(rc)?;
        }
        let err = last_errno();
        if err != EINTR {
            return Err(err);
        }
    };
    verify_fd_is_procfs(&proc_dir)?;
    Ok(proc_dir)
}

fn open_beneath_proc_root(proc_dir: &OwnedFd, rel_path_nul: &[u8]) -> Result<OwnedFd, c_int> {
    if rel_path_nul.last().copied() != Some(0) {
        return Err(22);
    }
    let how = OpenHow {
        flags: O_RDONLY | O_CLOEXEC | O_NONBLOCK,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV,
    };
    let entry_fd = loop {
        // SAFETY: `proc_dir` is an open verified procfs directory FD, `rel_path_nul` is
        // NUL-terminated, and `&how` is a valid 24-byte `OpenHow`.
        let rc = unsafe {
            syscall(
                SYS_OPENAT2,
                c_long::from(proc_dir.as_raw()),
                rel_path_nul.as_ptr().cast::<c_char>() as c_long,
                (&raw const how) as c_long,
                usize_arg(size_of::<OpenHow>()),
            )
        };
        if rc >= 0 {
            break OwnedFd::from_raw_long(rc)?;
        }
        let err = last_errno();
        if err != EINTR {
            return Err(err);
        }
    };
    verify_fd_is_procfs(&entry_fd)?;
    Ok(entry_fd)
}

/// Opens a relative path strictly beneath verified `procfs` (`/proc`), rejecting symlinks and
/// bind-mount crossings (`openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV`)
/// and confirming `fstatfs(fd).f_type == PROC_SUPER_MAGIC` on both `/proc` and the opened entry.
#[cfg(not(feature = "dev-os-getrandom"))]
pub(crate) fn open_verified_proc_entry(rel_path_nul: &[u8]) -> Result<OwnedFd, c_int> {
    let proc_dir = open_verified_proc_root()?;
    open_beneath_proc_root(&proc_dir, rel_path_nul)
}

/// Opens `/proc/<ns_pid>/maps` strictly beneath verified `procfs` by resolving the `"self"` link
/// relative to the verified `/proc` root via `SYS_readlinkat`, validating its numeric PID target
/// (accurate even when `/proc` belongs to a different PID namespace), and opening `<ns_pid>/maps`
/// through the same verified `/proc` descriptor with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
/// RESOLVE_NO_XDEV`.
pub(crate) fn open_verified_proc_self_maps() -> Result<OwnedFd, c_int> {
    const LINK_CAP: usize = 32;
    const SUFFIX: &[u8] = b"/maps\0";
    let proc_dir = open_verified_proc_root()?;
    let mut rel = [0u8; LINK_CAP + SUFFIX.len()];
    let link_buf = &mut rel[..LINK_CAP];
    // SAFETY: `proc_dir` is an open verified procfs directory FD, `"self\0"` is NUL-terminated,
    // and `link_buf` is writable for `link_buf.len()` bytes.
    let rc = unsafe {
        syscall(
            SYS_READLINKAT,
            c_long::from(proc_dir.as_raw()),
            c"self".as_ptr() as c_long,
            link_buf.as_mut_ptr() as c_long,
            usize_arg(link_buf.len()),
        )
    };
    if rc <= 0 {
        return Err(last_errno());
    }
    let len = usize::try_from(rc).map_err(|_| 5)?;
    // Reject truncation (`len == link_buf.len()`) and require a strictly positive decimal PID.
    if len == 0 || len >= link_buf.len() || link_buf[0] == b'0' {
        return Err(22);
    }
    let pid_bytes = &link_buf[..len];
    if !pid_bytes.iter().all(u8::is_ascii_digit) {
        return Err(22);
    }
    let end = len + SUFFIX.len();
    rel[len..end].copy_from_slice(SUFFIX);
    open_beneath_proc_root(&proc_dir, &rel[..end])
}

fn verify_fd_is_procfs(fd: &OwnedFd) -> Result<(), c_int> {
    let mut sfs = StatFs {
        f_type: 0,
        rest: [0; 14],
    };
    // SAFETY: `fd` is open and `&mut sfs` is a valid 120-byte `StatFs` buffer.
    let rc = unsafe {
        syscall(
            SYS_FSTATFS,
            c_long::from(fd.as_raw()),
            (&raw mut sfs) as c_long,
        )
    };
    if rc != 0 {
        return Err(last_errno());
    }
    if sfs.f_type != PROC_SUPER_MAGIC {
        return Err(1); // EPERM (shadowed / non-procfs mount)
    }
    Ok(())
}

/// Performs a single non-cancellable `SYS_read`, retrying ONLY on `EINTR`.
pub(crate) fn read_retry_eintr(fd: &OwnedFd, buf: &mut [u8]) -> Result<usize, c_int> {
    loop {
        // SAFETY: `fd` is open and `buf` is writable for `buf.len()` bytes.
        let rc = unsafe {
            syscall(
                SYS_READ,
                c_long::from(fd.as_raw()),
                buf.as_mut_ptr() as c_long,
                usize_arg(buf.len()),
            )
        };
        if rc >= 0 {
            return usize::try_from(rc).map_err(|_| 5);
        }
        let err = last_errno();
        if err != EINTR {
            return Err(err);
        }
    }
}

/// Reads exactly `buf.len()` bytes starting at `offset` via non-cancellable `SYS_pread64`,
/// retrying `EINTR` and short reads until full or EOF/error.
pub(crate) fn pread_exact_retry_eintr(
    fd: &OwnedFd,
    mut offset: u64,
    mut buf: &mut [u8],
) -> Result<(), c_int> {
    while !buf.is_empty() {
        let off_i64 = i64::try_from(offset).map_err(|_| 22)?;
        // SAFETY: `fd` is open and `buf` is writable for `buf.len()` bytes.
        let rc = unsafe {
            syscall(
                SYS_PREAD64,
                c_long::from(fd.as_raw()),
                buf.as_mut_ptr() as c_long,
                usize_arg(buf.len()),
                off_i64 as c_long,
            )
        };
        match rc.cmp(&0) {
            Ordering::Greater => {
                let n = usize::try_from(rc).map_err(|_| 5)?;
                if n > buf.len() {
                    return Err(5);
                }
                offset = offset.checked_add(n as u64).ok_or(75)?;
                buf = &mut buf[n..];
            }
            Ordering::Equal => return Err(5),
            Ordering::Less => {
                let err = last_errno();
                if err != EINTR {
                    return Err(err);
                }
            }
        }
    }
    Ok(())
}

/// Invokes `statx(2)` directly via `SYS_statx` on an open file descriptor (`AT_EMPTY_PATH`),
/// verifying that the kernel populated every required field in `STATX_REQUIRED_MASK`.
pub(crate) fn statx_fd(fd: &OwnedFd) -> Result<Statx, c_int> {
    const EMPTY: [u8; 1] = [0];
    let mut stx = Statx::default();
    // SAFETY: `SYS_statx` takes `(dirfd, pathname, flags, mask, *mut Statx)` with a valid
    // NUL-terminated empty path, `AT_EMPTY_PATH`, and a 256-byte `Statx` buffer.
    let rc = unsafe {
        syscall(
            SYS_STATX,
            c_long::from(fd.as_raw()),
            EMPTY.as_ptr().cast::<c_char>() as c_long,
            AT_EMPTY_PATH,
            c_long::from(STATX_REQUIRED_MASK),
            (&raw mut stx) as c_long,
        )
    };
    if rc != 0 {
        return Err(last_errno());
    }
    if (stx.stx_mask & STATX_REQUIRED_MASK) != STATX_REQUIRED_MASK {
        return Err(95);
    }
    Ok(stx)
}

/// Invokes `statx(2)` directly via `SYS_statx` on a NUL-terminated path (`AT_FDCWD`),
/// verifying that the kernel populated every required field in `STATX_REQUIRED_MASK`.
pub(crate) fn statx_path(path_nul: &[u8], nofollow: bool) -> Result<Statx, c_int> {
    if path_nul.last().copied() != Some(0) {
        return Err(22);
    }
    let flags = if nofollow { AT_SYMLINK_NOFOLLOW } else { 0 };
    let mut stx = Statx::default();
    // SAFETY: `path_nul` is NUL-terminated and `&mut stx` is a valid 256-byte `Statx` buffer.
    let rc = unsafe {
        syscall(
            SYS_STATX,
            AT_FDCWD,
            path_nul.as_ptr().cast::<c_char>() as c_long,
            flags,
            c_long::from(STATX_REQUIRED_MASK),
            (&raw mut stx) as c_long,
        )
    };
    if rc != 0 {
        return Err(last_errno());
    }
    if (stx.stx_mask & STATX_REQUIRED_MASK) != STATX_REQUIRED_MASK {
        return Err(95);
    }
    Ok(stx)
}

/// Opens and instantiates a persistent Linux `AF_ALG` `rng` transform & operation socket using
/// non-cancellable direct syscalls.
///
/// Follows upstream `crypto/algif_rng.c` strictly:
/// 1. `socket(AF_ALG, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)`
/// 2. `bind(tfm_fd, sockaddr_alg { salg_type: "rng", salg_name: alg_name })`
/// 3. `setsockopt(tfm_fd, SOL_ALG, ALG_SET_KEY, NULL, 0)` (`crypto_rng_reset(tfm, NULL, 0)`)
/// 4. `accept4(tfm_fd, NULL, NULL, SOCK_CLOEXEC)` -> `op_fd`
#[cfg(not(feature = "dev-os-getrandom"))]
pub(crate) fn af_alg_open_rng(alg_name: &[u8]) -> Result<(OwnedFd, OwnedFd), c_int> {
    if alg_name.is_empty() || alg_name.len() >= 64 || alg_name.contains(&0) {
        return Err(22);
    }

    // SAFETY: `SYS_socket` takes integer arguments only.
    let tfm_fd = OwnedFd::from_raw_long(unsafe {
        syscall(
            SYS_SOCKET,
            AF_ALG,
            SOCK_SEQPACKET | SOCK_CLOEXEC,
            0 as c_long,
        )
    })?;

    let mut addr = SockAddrAlg {
        salg_family: u16::try_from(AF_ALG).map_err(|_| 22)?,
        salg_type: [0u8; 14],
        salg_feat: 0,
        salg_mask: 0,
        salg_name: [0u8; 64],
    };
    addr.salg_type[..3].copy_from_slice(b"rng");
    addr.salg_name[..alg_name.len()].copy_from_slice(alg_name);

    // SAFETY: `tfm_fd` is an open AF_ALG socket and `addr` is a properly initialized `SockAddrAlg`.
    let bind_rc = unsafe {
        syscall(
            SYS_BIND,
            c_long::from(tfm_fd.as_raw()),
            (&raw const addr) as c_long,
            usize_arg(size_of::<SockAddrAlg>()),
        )
    };
    if bind_rc != 0 {
        return Err(last_errno());
    }

    // Mandatory zero-length reset (`crypto_rng_reset(tfm, NULL, 0)` in `crypto/algif_rng.c`).
    // SAFETY: `tfm_fd` is bound to an `rng` transform; `optval = NULL, optlen = 0` is explicitly
    // required by `crypto/algif_rng.c` for zero-seed DRBG instantiation.
    let opt_rc = unsafe {
        syscall(
            SYS_SETSOCKOPT,
            c_long::from(tfm_fd.as_raw()),
            SOL_ALG,
            ALG_SET_KEY,
            ptr::null::<c_void>() as c_long,
            0 as c_long,
        )
    };
    if opt_rc != 0 {
        return Err(last_errno());
    }

    let op_fd = loop {
        // SAFETY: `tfm_fd` is bound & reset; null peer address pointers are valid for `SYS_accept4`.
        let rc = unsafe {
            syscall(
                SYS_ACCEPT4,
                c_long::from(tfm_fd.as_raw()),
                0 as c_long,
                0 as c_long,
                SOCK_CLOEXEC,
            )
        };
        if rc >= 0 {
            break OwnedFd::from_raw_long(rc)?;
        }
        let err = last_errno();
        if err != EINTR {
            return Err(err);
        }
    };

    Ok((tfm_fd, op_fd))
}

/// Fills all of `dest` using non-cancellable Linux `SYS_getrandom` (`dev-os-getrandom` ONLY).
#[cfg(feature = "dev-os-getrandom")]
pub(crate) fn getrandom_exact(mut dest: &mut [u8]) -> Result<(), c_int> {
    while !dest.is_empty() {
        // SAFETY: `SYS_getrandom` writes at most `dest.len()` bytes into `dest`.
        let rc = unsafe {
            syscall(
                SYS_GETRANDOM,
                dest.as_mut_ptr() as c_long,
                usize_arg(dest.len()),
                0 as c_long,
            )
        };
        match rc.cmp(&0) {
            Ordering::Greater => {
                let n = usize::try_from(rc).map_err(|_| 5)?;
                if n > dest.len() {
                    return Err(5);
                }
                dest = &mut dest[n..];
            }
            Ordering::Equal => return Err(5),
            Ordering::Less => {
                let err = last_errno();
                if err != EINTR {
                    return Err(err);
                }
            }
        }
    }
    Ok(())
}
