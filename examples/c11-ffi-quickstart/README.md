# QuantAegis C11 <-> Python Cross-Language Quickstart

[English](README.md) · [日本語](README.ja.md)

A practical, zero-external-dependency C11 <-> Python template built against the **packaged `quantaegis-ffi` release archive** (`quantaegis.h` + shared library + Windows import library) and the `quantaegis` Python wheel. Unlike the single-language smoke test in [`crates/quantaegis-ffi/examples/smoke.c`](../../crates/quantaegis-ffi/examples/smoke.c), this example exercises real cross-language ABI boundaries in both directions.

> [!NOTE]
> **Pre-`1.0.0` (`0.2.0`) — External Audit Not Yet Completed.** An independent third-party cryptographic audit has not yet been completed. The packaged `quantaegis-ffi` runtime uses Rust `std` and the OS CSPRNG; it is **not** a bare-metal `no_std` library and **not** a CMVP-validated FIPS 140-3 module. Track maturity and verification scope in [`SECURITY.md`](../../SECURITY.md#maturity--production-readiness-status).

---

## What This Example Demonstrates

### Flow 1 — Offline Distribution Manifest + Real File Verification (Python signs -> C11 verifies)

- **Canonical binary manifest (`QAMG` v1)**:
  ```text
  magic            (4 B)  = "QAMG"
  format_version   (1 B)  = 0x01
  product_len      (4 B)  = uint32 big-endian (1..=128)
  product          (N B)  = UTF-8 bytes, no control or NUL bytes
  version_len      (4 B)  = uint32 big-endian (1..=64)
  version          (M B)  = UTF-8 bytes, no control or NUL bytes
  payload_sha3_256 (32 B) = SHA3-256 digest of the candidate payload file
  ```
  Trailing bytes after `payload_sha3_256` are strictly rejected.
- **Python producer (`python/release_signer.py`)**: Computes `quantaegis.sha3_256` over the payload file, encodes the canonical manifest, and signs it with RFC 10073 `MlDsa65Ed25519` (`ctx = b"quantaegis-example-manifest-v1"`, raw verifying key `1,984 B`, raw signature `3,373 B`).
- **C11 verifier (`c/quantaegis_quickstart.c`, `verify-manifest`)**: Succeeds **only** when all five stages pass in order:
  1. **Bounded reads before crypto**: Enforces hard caps on the manifest (`<= 512 B`) and candidate payload (`<= 1 MiB` for one-shot `quantaegis_sha3_256`) during streaming `fread`, before calling signature verification or hashing.
  2. **Composite signature verification**: Verifies `quantaegis_mldsa65_ed25519_verify` under a **pre-pinned trusted verifying key** and `ctx`.
  3. **Strict bounded canonical parse**: Validates magic, format version `0x01`, length bounds, control/NUL byte absence, and **zero trailing bytes**.
  4. **Metadata match**: Requires exact match of `product` and `version` against the caller's expected values.
  5. **Payload digest verification**: Recomputes `quantaegis_sha3_256` over the candidate payload file and compares it with `payload_sha3_256`.

### Flow 2 — Cross-Language Hybrid Key Exchange (C11 `X-Wing` <-> Python `XWing.encaps`)

- **Normal protocol boundary (`xwing-responder`)**: C11 generates an ephemeral `X-Wing` keypair (`quantaegis_xwing_keygen`), sends **only** the public encapsulation key (`ek`, `1,216 B`) to Python, receives **only** the public ciphertext (`ct`, `1,120 B`) produced by `XWing.encaps(ek)`, and runs `quantaegis_xwing_decaps` inside C11. Neither `dk` (`32 B`) nor the derived shared secret (`32 B`) leaves C11 memory, and both are wiped at the single `cleanup:` label via `quantaegis_zeroize`.
- **Automated verification harness (`xwing-harness`, test-only)**: Restricts shared-secret `memcmp` strictly to the automated test suite (`tests/test_quickstart.py`) to confirm shared-secret equality on valid ciphertexts, **implicit rejection** on 1-bit ML-KEM ciphertext tampering (`QUANTAEGIS_OK` + mismatched shared secret), and `QUANTAEGIS_ERR_INVALID_LENGTH` (`-2`) on wrong-length `ct` / `ek` inputs.

---

## Quick Start (Packaged C ABI Archive + Published PyPI Wheel)

No Rust toolchain is required when using a published release archive and PyPI wheel.

### 1. Download and Extract the `quantaegis-ffi` Release Archive

Download the archive for your platform from [GitHub Releases](https://github.com/PyRin-c/quantaegis/releases) (for example `quantaegis-ffi-0.2.0-<target>.tar.gz` or `.zip`) and extract it to a directory `<FFI_DIR>`.

### 2. Install the Hash-Locked Python Dependency (`quantaegis==0.2.0`)

From `examples/c11-ffi-quickstart/`:

- **Linux / macOS**:
  ```sh
  python3 -m venv .venv
  .venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements.txt
  ```
- **Windows (PowerShell)**:
  ```powershell
  python -m venv .venv
  .venv\Scripts\python.exe -m pip install --require-hashes --only-binary=:all: -r requirements.txt
  ```

### 3. Build the C11 Binary Against `<FFI_DIR>`

The compiler, rpath, DLL, and MSVC stack flags match [`crates/quantaegis-ffi/README.md`](../../crates/quantaegis-ffi/README.md):

- **Linux (glibc x86-64)**:
  ```sh
  cc -std=c11 -Wall -Wextra -Werror -Wpedantic \
    -I "<FFI_DIR>/include" c/quantaegis_quickstart.c \
    -L "<FFI_DIR>/lib" -lquantaegis_ffi \
    -Wl,-rpath,"<FFI_DIR>/lib" \
    -o quantaegis_quickstart
  ```
  *(When placing the binary directly inside `<FFI_DIR>`, use `-Wl,-rpath,'$ORIGIN/lib'`.)*

- **macOS (Apple Silicon)**:
  ```sh
  cc -std=c11 -Wall -Wextra -Werror -Wpedantic \
    -I "<FFI_DIR>/include" c/quantaegis_quickstart.c \
    -L "<FFI_DIR>/lib" -lquantaegis_ffi \
    -Wl,-rpath,"<FFI_DIR>/lib" \
    -o quantaegis_quickstart
  ```
  *(When placing the binary directly inside `<FFI_DIR>`, use `-Wl,-rpath,@loader_path/lib`.)*

  > [!IMPORTANT]
  > **Published `v0.2.0` macOS archive note (`LC_ID_DYLIB`)**: The initially published `quantaegis-ffi-0.2.0-aarch64-apple-darwin.tar.gz` archive embedded a build-runner path in `libquantaegis_ffi.dylib`'s `LC_ID_DYLIB` (fixed on `main` for subsequent releases). Before compiling against that published `v0.2.0` macOS archive, make the dylib relocatable once:
  > ```sh
  > install_name_tool -id @rpath/libquantaegis_ffi.dylib "<FFI_DIR>/lib/libquantaegis_ffi.dylib"
  > codesign --force --sign - "<FFI_DIR>/lib/libquantaegis_ffi.dylib"
  > ```
  > Prefer fixing `LC_ID_DYLIB` with `install_name_tool` over setting `DYLD_LIBRARY_PATH` (macOS SIP strips `DYLD_*` across protected executables and `DYLD_LIBRARY_PATH` affects all dynamically loaded libraries in the process).

- **Windows (x64 Native Tools Command Prompt / MSVC)**:
  ```bat
  cl /nologo /std:c11 /utf-8 /W4 /WX /I"<FFI_DIR>\include" c\quantaegis_quickstart.c ^
     "<FFI_DIR>\lib\quantaegis_ffi.dll.lib" /Fe:quantaegis_quickstart.exe /link /STACK:8388608
  copy "<FFI_DIR>\lib\quantaegis_ffi.dll" .
  ```

### 4. Run Both Flows Manually

```sh
# Flow 1: Python signs a manifest for a payload file.
# Keep the verifying key (`trust/pinned_pk.bin`) separate from the untrusted distribution bundle!
mkdir -p trust bundle
printf 'release payload bytes\n' > bundle/payload.bin
.venv/bin/python python/release_signer.py sign-manifest \
  --payload bundle/payload.bin --product quantaegis-agent --version 0.2.0 \
  --out-dir bundle --pk-out trust/pinned_pk.bin

# C11 verifies all 5 stages using the out-of-band pinned verifying key (`trust/pinned_pk.bin`):
./quantaegis_quickstart verify-manifest \
  --pk trust/pinned_pk.bin --manifest bundle/manifest.bin --sig bundle/manifest.sig \
  --payload bundle/payload.bin --expected-product quantaegis-agent --expected-version 0.2.0

# Flow 2: Normal-mode X-Wing exchange (public ek and ct only)
.venv/bin/python python/release_signer.py xwing-exchange --c-binary ./quantaegis_quickstart
```

> [!IMPORTANT]
> **Trust anchor boundary**: Never verify a manifest using a public key bundled inside the same untrusted download archive. In production, provision `pinned_pk.bin` out-of-band (baked into the verifier binary, firmware image, or OS trust store) and ship only `manifest.bin`, `manifest.sig`, and the payload in the distribution bundle.

### 5. Run the Full Automated Positive + Negative Test Suite

`tests/test_quickstart.py` requires only Python's standard library (`unittest`) and `quantaegis`. It extracts the archive (or uses `--ffi-dir`), compiles `c/quantaegis_quickstart.c` with strict warnings-as-errors, and exercises every positive and stage-specific negative test case:

```sh
# Directly against a relocatable .tar.gz / .zip archive (Linux, Windows, or macOS post-v0.2.0)
.venv/bin/python tests/test_quickstart.py --archive /path/to/quantaegis-ffi-0.2.0-<target>.tar.gz

# Or against an already-extracted archive directory
.venv/bin/python tests/test_quickstart.py --ffi-dir /path/to/quantaegis-ffi-0.2.0-<target>
```

*(For the initially published `v0.2.0` macOS arm64 archive, passing `--archive` directly re-extracts the unmodified dylib and is rejected by the relocation check; extract the archive first, run `install_name_tool -id @rpath/libquantaegis_ffi.dylib "<FFI_DIR>/lib/libquantaegis_ffi.dylib"` and `codesign --force --sign - "<FFI_DIR>/lib/libquantaegis_ffi.dylib"`, and then pass `--ffi-dir "<FFI_DIR>"`. On Windows, run from an x64 Native Tools Command Prompt or after running `vcvars64.bat` so `cl.exe` is on `PATH`, using `.venv\Scripts\python.exe`.)*

---

## C11 Implementation Rules & Security Boundaries

- **Header Buffer Contract (`quantaegis.h`)**:
  - Check `quantaegis_abi_version() == QUANTAEGIS_ABI_VERSION` on startup and inspect every `quantaegis_status_t` return code before reading any output buffer.
  - Pass exact documented `QUANTAEGIS_*_LEN` lengths (`QUANTAEGIS_ERR_INVALID_LENGTH` otherwise), keep output buffers non-overlapping with inputs and other outputs (`QUANTAEGIS_ERR_BUFFER_OVERLAP`; SHA-3/SHAKE are the sole documented exception), pass `NULL` only where `quantaegis.h` explicitly allows `len == 0` (`msg`, `ctx`, `input`), and ensure no concurrent thread modifies inputs or accesses outputs during a call.
  - Wipe every caller-owned secret buffer (`dk`, `ss`, test harness intermediates) along a single `cleanup:` path via `quantaegis_zeroize`.
- **X-Wing Implicit Rejection vs. Sender Authentication (two distinct properties)**:
  - **Shared-secret consistency**: `quantaegis_xwing_decaps` returns `QUANTAEGIS_OK` even for tampered 1,120-byte ciphertexts, yielding an unpredictable mismatched shared secret. Never treat `QUANTAEGIS_OK` from decapsulation as key confirmation — derive symmetric keys with a KDF and verify an AEAD tag or MAC to confirm that both sides derived the same shared secret.
  - **Sender / peer identity authentication**: Even when an AEAD tag verifies under the derived shared secret, that proves only key consistency with whoever encapsulated to `ek` — **not** who that sender is. Neither raw `X-Wing` nor `QAEN` v1 envelopes authenticate the sender (anyone knowing the recipient's public key can encapsulate or seal). Add a digital signature under a pre-trusted verifying key (such as `MLDSA65-Ed25519-SHA512`) or an authenticated transport channel when peer/sender authentication is required.
- **`QAEN` v1 Scope**: The high-level `QAEN` v1 `Envelope` API lives in Rust (`quantaegis-sdk`), Python (`quantaegis`), and WebAssembly (`@quantaegis/wasm`) — it is **not** part of `quantaegis.h`. Use the C ABI for primitive KEM, signature, and SHA-3/SHAKE operations.
- **Freshness & Anti-Rollback Protection**: Flow 1 verifies cryptographic authenticity, integrity, and expected `product`/`version` strings, but a valid signature over an older release remains valid forever. Preventing replay or downgrade attacks requires **trusted local state** (such as a securely persisted minimum allowed version or monotonic release counter).
- **Python Immutable `bytes` Memory Hygiene**: The Rust native layer zeroizes its own copies of secret material, but Python `bytes` objects (`sk`, `ss`) are immutable and managed by the Python allocator, so neither QuantAegis nor application code can explicitly zeroize them. Keep secret lifetimes short in Python.
- **Runtime & Certification Scope**: The general-purpose `quantaegis-ffi` archive links Rust `std` and the OS CSPRNG; it is not intended for bare-metal `no_std` targets and is not CMVP FIPS 140-3 validated. See [`SECURITY.md`](../../SECURITY.md) for details.
