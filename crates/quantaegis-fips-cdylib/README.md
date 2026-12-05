# `quantaegis-fips-cdylib` (`libquantaegis_fips.so`)

Linux `x86_64` LP64 GNU FIPS 140-3 Level 1 cryptographic module shared-library boundary wrapping [`quantaegis-fips`](../quantaegis-fips/README.md).

> **Certification Status Notice:** This crate implements the Phase 3 engineering cryptographic boundary (ELF64 integrity sealing/verification, Linux `AF_ALG` IG D.U Case 4 parent RBGC adapter, dual `MADV_WIPEONFORK` + PID pre-lock fork guard, `-Wl,-z,nodelete` process-lifetime residency, and the 26-symbol C11 ABI). It is **not** CMVP-validated until Phase 4 CST lab testing, pinned-OE on-target acceptance probes, and ACVTS/CMVP certification complete.

---

## 1. Fixed Target Operating Environment (Single OE Profile)

| Property | Target Configuration |
| :--- | :--- |
| **Target Triple** | `x86_64-unknown-linux-gnu` (`target_pointer_width = "64"`, LP64; GNU x32 excluded) |
| **Primary OE Candidates** | Ubuntu 24.04 LTS Pro FIPS (`6.8.0-38-fips`, CMVP `#5215`) **or** Red Hat Enterprise Linux 9.4 FIPS (`5.14.0-427.124.1.el9_4`, CMVP `#5445`) |
| **Kernel Boot Mode** | `fips=1` verified beneath genuine `procfs` (`fstatfs == PROC_SUPER_MAGIC` + `openat2(RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS \| RESOLVE_NO_XDEV)` on `sys/crypto/fips_enabled == "1"`) |
| **Parent Root RBGC Interface** | Linux kernel `AF_ALG` (`salg_type = "rng"`, `salg_name = "drbg_nopr_hmac_sha256"`) with mandatory zero-length `setsockopt(SOL_ALG, ALG_SET_KEY, NULL, 0)` instantiation (`crypto_rng_reset`) and persistent single-parent session across startup (48 B) and reseeds (32 B) |
| **Linker Hardening** | `-Wl,-z,now -Wl,-z,relro -Wl,-z,noexecstack -Wl,-z,nodelete` (`BIND_NOW`, full RELRO, process-lifetime residency) |
| **External Crate Dependencies** | **0** (`quantaegis-core`, `quantaegis-drbg`, `quantaegis-fips` workspace crates only; zero `hazmat`; zero `libssl`/`libcrypto`) |
| **Exported Dynamic Symbols** | Exact 26 `quantaegis_fips_*` C11 symbols (`include/quantaegis_fips.h`) verified by `xtask fips-verify` |

---

## 2. Build Profiles & Feature Contract

| Profile | Cargo Build Command | `fips_submission_build` | `approved_mode` when Operational | Intended Use |
| :--- | :--- | :---: | :---: | :--- |
| **Production (default)** | `cargo build --release --locked -p quantaegis-fips-cdylib --target-dir target/fips-submission` | `1` | `1` | FIPS 140-3 submission candidate (`AF_ALG` Case 4 parent RBGC; fails closed when `fips_enabled != 1`) |
| **Dev / CI Testing** | `cargo build --release --locked -p quantaegis-fips-cdylib --features dev-os-getrandom --target-dir target/fips-dev` | `0` | **`0` (always, per IG 2.4.C)** | Non-submission CI & developer testing on standard Linux hosts (`SYS_getrandom`) |

Sealing & release verification:

```bash
# 1. Seal isolated production artifact atomically
cargo run --release -p xtask -- fips-seal \
  target/fips-submission/release/libquantaegis_fips.so \
  --require-production

# 2. Verify ELF64 layout, BIND_NOW, DF_1_NODELETE, HMAC-SHA-256, 26-symbol .dynsym allowlist,
#    bare-SONAME DT_NEEDED allowlist, and workspace-only resolved Cargo graph
cargo run --release -p xtask -- fips-verify \
  target/fips-submission/release/libquantaegis_fips.so \
  --production
```

---

## 3. Runtime Safety & Operational Rules

- **Immutable Installation Path:** Deploy `libquantaegis_fips.so` at a stable, root-owned, read-only absolute path (e.g., `/usr/lib/x86_64-linux-gnu/libquantaegis_fips.so`). In-place overwriting, path swaps, or `MAP_SHARED | PROT_WRITE` aliases cause integrity verification to fail closed and latch permanent `ErrorState`.
- **Process-Lifetime Residency (`-Wl,-z,nodelete`):** `dlclose()` will not unmap the singleton or reset terminal `ErrorState`. Before process exit, call `quantaegis_fips_zeroize_all()` after quiescing worker threads.
- **Post-`fork()` Rejection & Supported Process Model:** Every entry point that accesses the process-wide singleton (including `quantaegis_fips_show_status()`) checks a dual `MADV_WIPEONFORK` page sentinel + `SYS_getpid` guard **before** acquiring the module mutex, rejecting forked children (including across `CLONE_NEWPID` namespaces) with `QUANTAEGIS_FIPS_ERR_FORK_DETECTED`. Pre-init `fork()` (before any thread initializes/claims the module) allows the child to initialize independently. The two pure static metadata queries (`quantaegis_fips_abi_version()` and `quantaegis_fips_show_version()`) are lock-free and bypass singleton/fork state. Only standard POSIX `fork()` and `pthread_create()` are supported (shared-address-space `clone(CLONE_VM)` without `CLONE_THREAD` is unsupported). Parent `AF_ALG` sockets are opened with `SOCK_CLOEXEC` so `exec()` closes them automatically; callers that perform a non-`exec` `fork()` after initialization MUST quiesce all threads calling module APIs and invoke `quantaegis_fips_zeroize_all()` beforehand so no concurrent re-initialization reopens parent `AF_ALG` descriptors prior to `fork()`.
- **POSIX Thread Cancellation:** All internal Linux I/O uses non-cancellable direct `syscall(2)` invocations. Callers must not deliver `pthread_cancel` to threads executing inside the module.

---

## 4. Phase 4 Certification & On-Target OE Acceptance Checklist

The following items are explicit **Phase 4 CST lab / vendor OE gates** (not claimed as complete by Phase 3 CI):

1. **Single-OE Selection & Unprivileged On-Target Probe:** Execute an unprivileged probe on the pinned FIPS kernel (`Ubuntu 24.04 Pro FIPS #5215` or `RHEL 9.4 FIPS #5445`, booted with `fips=1`) recording exact OS/kernel package versions, `CONFIG_CRYPTO_USER_API_RNG`, `/proc/crypto` entry for `drbg_nopr_hmac_sha256`, successful `bind` -> `ALG_SET_KEY(NULL, 0)` -> `accept4` -> 48 B / 32 B draws, parent failure handling, and separate startup / first-use CAST / warm operation latencies.
2. **CMVP IG D.U Case 4 & `TRNS.1` Lab Confirmation:** Obtain CST lab confirmation that the pinned kernel's `AF_ALG` `drbg_nopr_hmac_sha256` endpoint satisfies SP 800-90C Case 4 direct `Generate` requirements at fixed 256-bit effective security strength and track IG D.U `TRNS.1` (May 20, 2028) pre-transition vs `G#` status.
3. **ACVTS & Formal CMVP Submission:** Run official NIST ACVTS test harnesses against `libquantaegis_fips.so`, finalize Security Policy / Finite State Model / Entropy Architecture documentation, and submit through an accredited CST lab.
