# `quantaegis-fips-cdylib` (`libquantaegis_fips.so`)

Linux `x86_64` LP64 GNU FIPS 140-3 Level 1 cryptographic module shared-library boundary wrapping [`quantaegis-fips`](../quantaegis-fips/src/lib.rs).

> **Certification Status Notice:** This crate implements the Phase 3 engineering cryptographic boundary (ELF64 integrity sealing/verification, Linux `AF_ALG` IG D.U Case 4 parent RBGC adapter, dual `MADV_WIPEONFORK` + PID pre-lock fork guard, `-Wl,-z,nodelete` process-lifetime residency, and the 26-symbol C11 ABI). It is **not** CMVP-validated until Phase 4 CST lab testing, pinned-OE on-target acceptance probes, and ACVTS/CMVP certification complete.

---

## 1. Fixed Target Operating Environment (Single OE Profile)

| Property | Target Configuration |
| :--- | :--- |
| **Target Triple** | `x86_64-unknown-linux-gnu` (`target_pointer_width = "64"`, LP64; GNU x32 excluded) |
| **Primary OE Candidates** | Ubuntu 24.04 LTS Pro FIPS (`6.8.0-38.38+fips4` + `libkcapi1`/`kcapi-tools` `1.4.0-1ubuntu4`, kernel module CMVP `#5215`) **or** Red Hat Enterprise Linux 9.4 FIPS (`5.14.0-427.124.1.el9_4`, kernel module CMVP `#5445`) — *note: parent SP 800-90C root RBGC (`G#`) qualification or lab-supported pre-transition basis remains a Phase 4 gate* |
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
# 3. Compile the C11 compliance harness and run the production probe on a pinned FIPS-enabled host
#    (`/proc/sys/crypto/fips_enabled == 1`)
cc -std=c11 -O2 -Wall -Wextra -Werror -pthread \
  -I crates/quantaegis-fips-cdylib/include \
  crates/quantaegis-fips-cdylib/examples/fips_compliance.c \
  -ldl -o target/fips_compliance
./target/fips_compliance --mode=production-fips-host \
  target/fips-submission/release/libquantaegis_fips.so
```

---

## 3. Runtime Safety & Operational Rules

- **Authenticated Distribution vs. Runtime Integrity Seal:** The compiled-in `HMAC-SHA-256` key in [`quantaegis-fips/src/lib.rs`](../quantaegis-fips/src/lib.rs) is public source code. The `.quantaegis_fips_hmac` seal verifies **runtime integrity at verification checkpoints** (startup, on-demand self-test, and periodic self-test); it **cannot** authenticate vendor provenance. Crypto Officers MUST verify release authenticity (signed release artifact / SHA-256 digest over an authenticated channel) before deploying `libquantaegis_fips.so`.
- **Immutable Installation Path & Tamper-Detection Timing:** Deploy `libquantaegis_fips.so` at a stable, root-owned, read-only absolute path (e.g., `/usr/lib/x86_64-linux-gnu/libquantaegis_fips.so`). In-place overwriting, path swaps, or `MAP_SHARED | PROT_WRITE` aliases are detected at startup, on-demand, and periodic self-test checkpoints, causing integrity verification to fail closed and latch permanent `ErrorState`.
- **Process-Lifetime Residency (`-Wl,-z,nodelete`):** `dlclose()` will not unmap the singleton or reset terminal `ErrorState`. Before process exit, call `quantaegis_fips_zeroize_all()` after quiescing worker threads.
- **Caller SSP Handling & Ephemeral KEM Consumption:** Plaintext ML-KEM shared secrets exported into caller buffers are owned by the caller, who MUST wipe them after use. Under `SP 800-227 §4.2`, `quantaegis_fips_ml_kem_decaps_ephemeral()` consumes and destroys the single-use ephemeral handle on **both** valid decapsulation and malformed ciphertext/argument attempts (while preserving caller output buffers on failure).
- **Post-`fork()` Rejection & Supported Process Model:** Every entry point that accesses the process-wide singleton (including `quantaegis_fips_show_status()`) checks a dual `MADV_WIPEONFORK` page sentinel + `SYS_getpid` guard **before** acquiring the module mutex, rejecting forked children (including across `CLONE_NEWPID` namespaces) with `QUANTAEGIS_FIPS_ERR_FORK_DETECTED`. Pre-init `fork()` (before any thread initializes/claims the module) allows the child to initialize independently. The two pure static metadata queries (`quantaegis_fips_abi_version()` and `quantaegis_fips_show_version()`) are lock-free and bypass singleton/fork state. Only standard POSIX `fork()` and `pthread_create()` are supported (shared-address-space `clone(CLONE_VM)` without `CLONE_THREAD` is unsupported). Parent `AF_ALG` sockets are opened with `SOCK_CLOEXEC` so `exec()` closes them automatically; callers that perform a non-`exec` `fork()` after initialization MUST quiesce all threads calling module APIs and invoke `quantaegis_fips_zeroize_all()` beforehand so no concurrent re-initialization reopens parent `AF_ALG` descriptors prior to `fork()`.
- **POSIX Thread Cancellation:** All internal Linux I/O uses non-cancellable direct `syscall(2)` invocations. Callers must not deliver `pthread_cancel` to threads executing inside the module.

---

## 4. Phase 4 Certification & On-Target OE Acceptance Checklist

The following items are explicit **Phase 4 CST lab / vendor OE gates** (not claimed as complete by Phase 3 CI):

1. **CMVP IG D.U Case 4 Parent Root RBGC (`G#`) Qualification (Resolve First Before Release Freeze):** Kernel module certificates CMVP `#5215` (Ubuntu) and `#5445` (RHEL) do **not** by themselves establish an SP 800-90C validated *root RBGC* (`G#`) certificate. Under current CMVP IG D.U (`RBGC.5` prohibits substituting RBG2/RBG3/ESV, and the `G#` rule applies both after `TRNS.1` May 20, 2028 and for earlier voluntary SP 800-90C claims), obtain the qualifying parent root `G#` certificate and scope—or obtain CST lab confirmation of a defensible pre-transition submission basis and required caveats—before freezing the release or RBG architecture.
2. **Single-OE Selection & Unprivileged On-Target Probe:** Execute `./target/fips_compliance --mode=production-fips-host` as an unprivileged user on the pinned FIPS OE (matching the exact validated package set, e.g., Ubuntu `6.8.0-38.38+fips4` + `libkcapi1`/`kcapi-tools` `1.4.0-1ubuntu4`, or RHEL 9.4 FIPS `#5445`, booted with `fips=1`), recording exact OS/kernel/package versions, `CONFIG_CRYPTO_USER_API_RNG`, `/proc/crypto` entry for the externally callable `drbg_nopr_hmac_sha256` endpoint, `fips_submission_build == 1` (`show_version`), `approved_mode == 1` (`show_status`), all 26 services, >16,384 B mandatory parent reseed (plus independent confirmation of 48 B startup / 32 B reseed draws on the same `AF_ALG` operation FD and a separate parent-failure/lockout observation without logging seed bytes), and cold/warm latencies.
3. **ACVTS Implementation Identity & Formal CMVP Submission:** Agree with the CST lab on how ACVTS supplies specified keys, seeds, and DRBG inputs and verifies identical algorithm paths without exposing `_derand` on the production ABI; execute official NIST ACVTS, finalize SP 800-140B Rev.1 Security Policy / ISO 24759 Vendor Evidence / formal FSM / IG D.U / CO & User Guidance documentation, and submit through an accredited CST lab.
