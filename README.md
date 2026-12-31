<div align="center">
  <img src="assets/banner.svg" alt="QuantAegis — Post-Quantum Cryptography Toolkit" width="100%" />
</div>

<p align="center">
  <strong>QuantAegis</strong> — Pure-Rust Post-Quantum Cryptography Toolkit (Rust · C ABI · Python · WebAssembly)<br />
  <a href="README.md">English</a> · <a href="README.ja.md">日本語</a> · <a href="SECURITY.md">Security Policy</a> · <a href="RELEASING.md">Releasing</a> · <a href="CHANGELOG.md">Changelog</a> · <a href="CONTRIBUTING.md">Contributing</a> · <a href="LICENSE">Apache-2.0</a>
</p>

<p align="center">
  <a href="https://github.com/PyRin-c/quantaegis/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/PyRin-c/quantaegis/ci.yml?branch=main&style=flat-square&label=CI&labelColor=0B1124" alt="CI" /></a>
  <a href="https://github.com/PyRin-c/quantaegis/actions/workflows/nightly-security.yml"><img src="https://img.shields.io/github/actions/workflow/status/PyRin-c/quantaegis/nightly-security.yml?style=flat-square&label=Security%20Checks&labelColor=0B1124" alt="Security Checks" /></a>
  <a href="https://pyrin-c.github.io/quantaegis/en/"><img src="https://img.shields.io/github/actions/workflow/status/PyRin-c/quantaegis/docs.yml?branch=main&style=flat-square&label=Docs&labelColor=0B1124" alt="Documentation" /></a>
  <a href="https://github.com/PyRin-c/quantaegis/releases"><img src="https://img.shields.io/github/v/release/PyRin-c/quantaegis?include_prereleases&style=flat-square&label=Release&color=22D3EE&labelColor=0B1124" alt="GitHub Release" /></a>
  <a href="https://pypi.org/project/quantaegis/"><img src="https://img.shields.io/pypi/v/quantaegis?style=flat-square&logo=pypi&logoColor=white&label=PyPI&color=38BDF8&labelColor=0B1124" alt="PyPI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-22D3EE?style=flat-square&labelColor=0B1124" alt="License: Apache-2.0" /></a>
  <a href="https://www.bestpractices.dev/projects/17514"><img src="https://www.bestpractices.dev/projects/17514/badge" alt="OpenSSF Best Practices" /></a>
  <br />
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.88%2B-6366F1?style=flat-square&logo=rust&logoColor=white&labelColor=0B1124" alt="Rust MSRV 1.88+" /></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/Python-3.10%2B-38BDF8?style=flat-square&logo=python&logoColor=white&labelColor=0B1124" alt="Python 3.10+" /></a>
  <a href="wasm/package.json"><img src="https://img.shields.io/badge/WebAssembly-wasm32-818CF8?style=flat-square&logo=webassembly&logoColor=white&labelColor=0B1124" alt="WebAssembly wasm32" /></a>
  <a href="crates/quantaegis-ffi/include/quantaegis.h"><img src="https://img.shields.io/badge/C%20ABI-C99%2FC11-C084FC?style=flat-square&logo=c&logoColor=white&labelColor=0B1124" alt="C ABI C99/C11" /></a>
  <br />
  <a href="#implemented-standards--status"><img src="https://img.shields.io/badge/NIST-FIPS%20202%20%C2%B7%20203%20%C2%B7%20204%20%C2%B7%20205-22D3EE?style=flat-square&labelColor=0B1124" alt="NIST FIPS 202, 203, 204, 205" /></a>
  <a href="SECURITY.md#evidence-for-the-current-stage"><img src="https://img.shields.io/badge/Core-no__std-818CF8?style=flat-square&labelColor=0B1124" alt="Core no_std" /></a>
  <a href="SECURITY.md#evidence-for-the-current-stage"><img src="https://img.shields.io/badge/unsafe-forbidden-C084FC?style=flat-square&labelColor=0B1124" alt="unsafe forbidden" /></a>
  <a href="SECURITY.md#evidence-for-the-current-stage"><img src="https://img.shields.io/badge/Layer%201%20Deps-0-38BDF8?style=flat-square&labelColor=0B1124" alt="Layer 1 external dependencies: 0" /></a>
</p>

[User guide](https://pyrin-c.github.io/quantaegis/en/) · [日本語ガイド](https://pyrin-c.github.io/quantaegis/ja/) · [API coverage by language](https://pyrin-c.github.io/quantaegis/en/api.html) · [Build the documentation site](docs/README.md)

> [!NOTE]
> **Pre-`1.0.0` (`0.3.1`) — External Audit Not Yet Completed.** An independent third-party cryptographic audit has not yet been completed; please keep this in mind when evaluating or using QuantAegis. The current maturity stage, and exactly which checks are enforced in CI versus run on a schedule/manually, are tracked in one place: [SECURITY.md](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#maturity--production-readiness-status).

## Why QuantAegis

- **Migrate stored data in stages.** Keep your existing reader for RSA-protected records while you switch new writes to X-Wing. For records already in QuantAegis envelopes, use the SDK keyring to keep earlier records readable during the switch. Once that migration is complete, use `HybridRequired` to reject non-hybrid envelopes. [Classical migration guide](https://pyrin-c.github.io/quantaegis/en/legacy-migration.html) · [SDK migration guide](https://pyrin-c.github.io/quantaegis/en/sdk.html#migrate-stored-envelopes-to-x-wing)
- **Exchange keys in standard formats.** CI tests bidirectional SPKI and PKCS#8 exchange in DER and PEM for ML-KEM and ML-DSA with OpenSSL and RustCrypto, and for SLH-DSA-SHAKE with OpenSSL. The Go standard library also checks ML-KEM shared secrets and ML-DSA signatures. [Key codecs](crates/quantaegis-sdk/src/lib.rs) · [Interoperability tests](tests/interop)
- **Use the same cryptographic core across environments.** Rust, C, Python, and WebAssembly share a Layer 1 core built with `no_std`, `forbid(unsafe_code)`, zero heap allocation, and zero external runtime dependencies. [Core verification](SECURITY.md#evidence-for-the-current-stage)
- **Check for secret residue after WebAssembly calls.** The JavaScript binding wipes the secret buffers it allocates in WASM and scrubs up to 128 KiB of the shadow stack. A regression test scans the entire WASM linear memory for selected secret byte sequences. [WASM regression test](wasm/test/quantaegis.test.mjs)

## Vision

With global governments (U.S. NSA/CISA/ONCD, NIST IR 8547, Japan CRYPTREC) and major technology companies accelerating the migration away from RSA and Elliptic Curve Cryptography (ECC), **QuantAegis** provides a **pure-Rust Post-Quantum Cryptography toolkit** engineered from first principles:

1. **From-Scratch, Specification-Faithful Core Implementation**: NIST FIPS 180-4 (`SHA-256`), FIPS 198-1 (`HMAC-SHA-256`), SP 800-90A Rev. 1 (`HMAC_DRBG(SHA-256)` with SP 800-90B §4.4 RCT/APT health tests and SP 800-90C RBG2 initialization/reseed rules), and NIST PQC standards (FIPS 202, 203, 204, 205) implemented directly from their specifications with `#![no_std]`, `#![forbid(unsafe_code)]`, and **zero external runtime dependencies** (not yet CAVP/CMVP-validated; see [SECURITY.md](SECURITY.md#fips-140-3-validation-status-three-tier-distinction)).
2. **Cryptographic Engineering Discipline**: 6,499 official NIST ACVP (FIPS 180-4/198-1/202/203/204/205 & SP 800-90A), C2SP Wycheproof v1, X-Wing (`draft-11`), and `RFC 10073` test vectors, division-free arithmetic checked in release assembly across 4 architectures (`x86_64`, `aarch64`, `wasm32`, `thumbv7em` in CI), automatic secret zeroization (including full WASM shadow-stack scrubbing verified to 0-byte residue across linear memory), weekly `dudect` timing checks (10 experiments) and Valgrind `ctgrind` taint verification, opt-in `hazmat` isolation across Rust/C/Python/JS, fuzzing targets, per-artifact CycloneDX 1.5 SBOMs with full third-party license texts, and strict interoperability tests against Go, OpenSSL, and RustCrypto. The scope of each check is recorded in [SECURITY.md](SECURITY.md#evidence-for-the-current-stage).
3. **Commercial Migration, Crypto-Agility & Multi-Language Delivery**: Cleanly separating Layer 1 primitives from Layer 2 hybrids (`X-Wing`, `MLDSA65-Ed25519-SHA512`) and crypto-agile SDK (policy enforcement, AEAD envelopes, RFC 9935/9881/9909 PEM/DER), exposed via Layer 3 runtimes (C ABI, Python PyO3, WebAssembly).

## Layered Architecture

```mermaid
flowchart TB
    subgraph L3["Layer 3: Multi-Language Runtimes & Bindings"]
        FFI["quantaegis-ffi (C ABI: cdylib / staticlib + quantaegis.h)"]
        PY["quantaegis-python (PyO3 0.30 + maturin: import quantaegis)"]
        WASM["quantaegis-wasm (Standalone wasm32 + @quantaegis/wasm ESM/TS)"]
    end

    subgraph L2["Layer 2: Commercial Migration & Crypto-Agility SDK"]
        SDK["quantaegis-sdk (Crypto-Agility, QAEN v1/v2 & Stream, HPKE, CMS, Policy, RFC 9935/9881/9909)"]
        HYB["quantaegis-hybrid (CFRG X-Wing, LAMPS MLDSA65-Ed25519-SHA512)"]
    end

    subgraph FIPS["FIPS 140-3 Module Boundary (Not Yet CMVP-Validated)"]
        FIPS_SO["quantaegis-fips-cdylib (Linux x86_64 libquantaegis_fips.so + ELF HMAC)"]
        FIPS_CORE["quantaegis-fips (FSM, HandleTable, CASTs, PCTs, 0 External Deps)"]
    end

    subgraph L1["Layer 1: Core Cryptographic Primitives (no_std, forbid(unsafe_code), 0 External Deps)"]
        MLKEM["quantaegis-ml-kem (FIPS 203)"]
        MLDSA["quantaegis-ml-dsa (FIPS 204)"]
        SLHDSA["quantaegis-slh-dsa (FIPS 205)"]
        SHA3["quantaegis-sha3 (FIPS 202: Keccak / SHA-3 / SHAKE)"]
        DRBG["quantaegis-drbg (FIPS 180-4 / 198-1 / SP 800-90A-C)"]
        CORE["quantaegis-core (Traits, Secret Types, CT Utilities)"]
    end

    FFI --> HYB
    FFI --> SLHDSA
    WASM --> SDK
    PY --> SDK
    SDK --> HYB
    SDK --> MLKEM
    SDK --> MLDSA
    SDK --> SLHDSA
    HYB --> MLKEM
    HYB --> MLDSA
    FIPS_SO --> FIPS_CORE
    FIPS_CORE --> DRBG
    FIPS_CORE --> MLKEM
    FIPS_CORE --> MLDSA
    FIPS_CORE --> SLHDSA
    FIPS_CORE --> SHA3
    DRBG --> CORE
    MLKEM --> SHA3
    MLDSA --> SHA3
    SLHDSA --> SHA3
    MLKEM --> CORE
    MLDSA --> CORE
    SLHDSA --> CORE
    SHA3 --> CORE
```

## Implemented Standards & Status

| Standard | Algorithm | Math Foundation | Role | Status |
| :--- | :--- | :--- | :--- | :--- |
| **FIPS 180-4 / 198-1 / SP 800-90A (Rev. 1) + 90B (§4.4) / 90C (RBG2)** | SHA-256, HMAC-SHA-256, `HMAC_DRBG(SHA-256)` (+ RCT/APT & RBG2 rules) | Merkle–Damgård / HMAC | Hash / MAC / DRBG (`quantaegis-drbg`, unvalidated) | Implemented |
| **FIPS 202** | SHA3-256 / 512, SHAKE128 / 256 | Keccak sponge | Hash / XOF foundation | Implemented |
| **FIPS 203** | **ML-KEM** (512 / 768 / 1024) | Module-Lattice (MLWE) | Key Encapsulation (KEM) | Implemented |
| **CFRG Draft (`-11`)** | **X-Wing** (`ML-KEM-768` + `X25519`) | Classical ECDH + Lattice | Hybrid KEM | Implemented |
| **FIPS 204** | **ML-DSA** (44 / 65 / 87) | Module-Lattice | Digital Signature | Implemented |
| **FIPS 205** | **SLH-DSA** (`SHAKE-128/192/256 s/f`) | Stateless Hash-Based | Backup Digital Signature | Implemented |
| **RFC 10073** | **`MLDSA65-Ed25519-SHA512`** | Lattice + Ed25519 | Composite Hybrid Signature | Implemented |
| **RFC 5958 / 9935 / 9881 / 9909** | SPKI / PKCS#8 DER & PEM | ASN.1 / OIDs | Standard Key Interchange | Implemented |
| **RFC 9180 / `draft-ietf-hpke-pq-05`** | **HPKE Base** (`ML-KEM-768`, `MLKEM768-X25519` + `HKDF-SHA256` + `AES-256-GCM`) | KEM + HKDF + AEAD | One-shot Standard Interop (`hpke` feature, experimental) | Implemented |
| **RFC 9629 / 9936 / 5083 / 5084 / 3394** | **CMS `AuthEnvelopedData`** (`KEMRecipientInfo` ML-KEM-512/768/1024 + `HKDF-SHA256` + `AES-KW` + `AES-GCM`) | ASN.1 / KEM + AEAD | Multi-Recipient PKI/CMS Files (`cms` feature) | Implemented |
| **FIPS 206 / HQC** | **FN-DSA**, **HQC** | NTRU-Lattice / Code-Based | Compact Sig / Backup KEM | Planned |

All implemented components share a single maturity stage, tracked in [SECURITY.md](SECURITY.md#maturity--production-readiness-status).

## Documentation & Policy

| Document | Topic |
| :--- | :--- |
| [SECURITY.md](SECURITY.md) | Maturity lifecycle, security posture, and vulnerability disclosure policy |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Engineering standards, constant-time guidelines, and pull request checklist |
| [deny.toml](deny.toml) | Supply-chain license, advisory, and source-pinning policy |
| [tests/vectors/PROVENANCE.md](tests/vectors/PROVENANCE.md) | Pinned upstream commits & SHA-256 inventory for all 6,499 official test vectors |

## Quick Start (Rust / C ABI / Python / WebAssembly)

[Rust package installation](https://pyrin-c.github.io/quantaegis/en/rust.html) · [C ABI archives](https://pyrin-c.github.io/quantaegis/en/c.html) · [Wasm package installation](https://pyrin-c.github.io/quantaegis/en/wasm.html) · [API coverage by language](https://pyrin-c.github.io/quantaegis/en/api.html)

Rust and Python expose the full primitive, hybrid, and migration SDK surface (including `QAEN` v1/v2 one-shot and streaming envelopes, indexed `KemKeyring` O(1) `kid` lookup, experimental one-shot IETF `HpkeBase`, standards-track multi-recipient `CmsAuthEnvelopedData` for `RFC 9629`/`RFC 9936`, and SPKI/PKCS#8 DER/PEM codecs); WebAssembly exposes primitives plus native `QAEN` v1/v2 one-shot & streaming `Envelope` (with indexed `createKeyring()` handles and Web Streams), `HpkeBase`, `Cms`, `AgileKem`, and `SecurityPolicy`; the C ABI exposes Layer 1 and Layer 2 raw primitives.

### Rust Workspace & Verification Gates
```bash
cargo test --all-targets
cargo test --release -- --ignored         # 30,000-cycle FIPS 203 accumulated + full 396 SLH-DSA ACVP vectors
cargo run --release -p xtask -- asm-audit # Layer 1 release assembly audit (divisions + zeroize stores)
cargo run --release -p xtask -- interop   # Live Go stdlib ML-KEM & ML-DSA interop
cargo run --locked --release -p xtask -- interop --backend openssl --strict  # OpenSSL key exchange and operations
cargo test --locked --release --manifest-path tests/interop/rustcrypto/Cargo.toml  # RustCrypto interop
cargo run --release -p xtask -- sbom      # Supply-chain gates + CycloneDX 1.5 SBOM
cargo run --release -p xtask -- ct-check  # dudect timing check (weekly in nightly-security.yml & manual)
```

Layer 1 signing uses no heap allocation (`#![no_std]`). By default, ML-DSA streams matrix `A` row by row. In a release build for `x86_64-pc-windows-msvc`, the ML-DSA-44 / 65 / 87 signing core (`sign_mu_internal_into`) reserved about 31 / 40 / 52 KiB per frame. These figures exclude callers and nested calls. Measure the entire call path on your target before sizing the thread stack.

For ML-DSA and SLH-DSA, `sign_into` and `sign_deterministic_into` write to a caller-provided buffer and `verify_bytes` borrows a signature slice. These methods avoid staging an owned signature, which can be as large as 49,856 bytes for SLH-DSA-SHAKE-256f.

### C ABI Runtime (`crates/quantaegis-ffi`)
Builds `quantaegis_ffi.dll` / `libquantaegis_ffi.so` / `libquantaegis_ffi.dylib` and static library alongside [`crates/quantaegis-ffi/include/quantaegis.h`](crates/quantaegis-ffi/include/quantaegis.h):
```bash
cargo build -p quantaegis-ffi --release
```
See [`crates/quantaegis-ffi/examples/smoke.c`](crates/quantaegis-ffi/examples/smoke.c) for a single-language C11 smoke test covering SHA3-256, ML-KEM-768, X-Wing, ML-DSA-65, Composite `MLDSA65-Ed25519-SHA512`, and SLH-DSA-SHAKE-128f, and [`examples/c11-ffi-quickstart/`](examples/c11-ffi-quickstart/README.md) for a cross-language C11 <-> Python template built against the packaged `quantaegis-ffi` release archive (offline `MLDSA65-Ed25519-SHA512` manifest + `SHA3-256` payload verification and `X-Wing` hybrid key exchange).

### Python Package (`quantaegis` via `PyO3` + `maturin`)
```bash
uv venv .venv
uv pip install --python .venv maturin pytest cffi
maturin develop --release
pytest -v
```
```python
from quantaegis import MlKem768, MlDsa65

ek, dk = MlKem768.keygen()
ct, ss_sender = MlKem768.encaps(ek)
assert MlKem768.decaps(dk, ct) == ss_sender

pk, sk = MlDsa65.keygen()
sig = MlDsa65.sign(sk, b"release-artifact", ctx=b"v1")
MlDsa65.verify(pk, b"release-artifact", sig, ctx=b"v1")
```

Secrets returned to Python (keys, seeds, shared secrets, decrypted plaintexts, PEM text) live in immutable `bytes` / `str` objects, which the library cannot zeroize. The native side wipes its own copies; keep the lifetime of Python-side secret objects short.

### WebAssembly (`crates/quantaegis-wasm` + `wasm/`)
Builds a single self-contained `quantaegis_wasm.wasm` binary (including native `QAEN` v1/v2 one-shot & streaming `Envelope` with `AES-256-GCM` & `ChaCha20-Poly1305`, indexed `createKeyring()` handles, Web Streams transforms, experimental `HpkeBase`, standards-track `Cms`, `AgileKem`, and `SecurityPolicy`) with zero JS runtime dependencies for Browsers, Node.js 20+, Deno, Bun, and Cloudflare Workers:
```bash
rustup target add wasm32-unknown-unknown
cargo build -p quantaegis-wasm --target wasm32-unknown-unknown --release
node --test wasm/test/quantaegis.test.mjs
```
```js
import { readFile } from "node:fs/promises";
import { initQuantAegisWasm, SecurityPolicy } from "./wasm/quantaegis.mjs";

const qa = await initQuantAegisWasm(
  await readFile("./target/wasm32-unknown-unknown/release/quantaegis_wasm.wasm"),
);
const { publicKey, secretKey } = qa.Envelope.generateKeypair({
  algorithm: "x-wing",
  policy: SecurityPolicy.HYBRID_REQUIRED,
});
const packet = qa.Envelope.seal(publicKey, "confidential payload", {
  aad: "order=42",
  aead: "aes-256-gcm",
  policy: SecurityPolicy.HYBRID_REQUIRED,
});
const plaintext = qa.Envelope.open(secretKey, packet, {
  aad: "order=42",
  policy: SecurityPolicy.HYBRID_REQUIRED,
});
```

### Runnable Examples
See the [Examples by use case](https://pyrin-c.github.io/quantaegis/en/examples.html) guide for a full index, or jump directly to:
- **Pure-Rust Crypto Migration Toolkit (`tools/migrate/`)**: [`tools/migrate/README.md`](tools/migrate/README.md) — standalone pure-Rust CLI (`quantaegis-migrate`, zero OpenSSL, outside the root workspace) covering `cert-check` (offline Chrome 2027-03-15 P-256 CA & CNSA/NIST/CRYPTREC audit), `tls-probe` (live TLS 1.3 `X25519MLKEM768` probe via `quantaegis-ml-kem` + chain audit), `scan` (static repo scanner → SARIF 2.1.0 / CycloneDX 1.7 CBOM), `rehearse` (`quantaegis-usage-v1` → [`tools/cbom`](tools/cbom/README.md)), and `migrate` (`KemKeyring` no-clobber `QAEN` v1 re-sealing).
- [Rust vault CLI](examples/rust-vault-cli/README.md) signs small files before X-Wing encryption. Try a disposable round trip and verify that migration from ML-KEM-768 preserves the original signature.
- **OpenSSL 3.5+ ML-DSA-65 X.509 PKI Interop**: [`examples/openssl-x509-interop/`](examples/openssl-x509-interop/README.md) — Python + OpenSSL 3.5 LTS (`default` provider) local CA, CSR verification, leaf issuance without CSR extension copying, strict chain validation, RFC 9881 SPKI extraction, and domain-separated QuantAegis application signing (with automated negative tests).
- **RFC 9964 Pure ML-DSA-65 Backchannel JWT & Key Rotation**: [`examples/pqc-jwt-backchannel/`](examples/pqc-jwt-backchannel/README.md) — zero-extra-dependency Python example covering RFC 9964 Appendix A.1 Figure 4 JWS verification, a strict RFC 8725 backchannel JWT verifier (`typ: "quantaegis-backchannel+jwt"`, duplicate-key & `b64`/`crit`/`jwk` rejection, fixed local trust table), 3-stage zero-downtime key rotation, BFF 4 KB opaque `__Host-session` cookie boundary sizing, and conditional Node.js `>= 24.6` interop.
- **C11 <-> Python FFI Quickstart**: [`examples/c11-ffi-quickstart/`](examples/c11-ffi-quickstart/README.md) — zero-external-C-dependency template built against the packaged `quantaegis-ffi` release archive covering offline 5-stage `MLDSA65-Ed25519-SHA512` canonical manifest (`QAMG` v1) + `SHA3-256` payload verification and `X-Wing` hybrid key exchange across Linux, macOS, and Windows.
- **Browser Wasm <-> Python FastAPI Demo**: [`examples/web-wasm-fastapi/`](examples/web-wasm-fastapi/README.md) — zero-bundler browser `@quantaegis/wasm` <-> Python FastAPI (`quantaegis`) demo covering `X-Wing` / `ML-KEM-768` `QAEN` v1 envelopes, `MLDSA65-Ed25519-SHA512` binary-framed signatures, live `SecurityPolicy` cutover (`CRYPTREC_CATEGORY3_PLUS` -> `HYBRID_REQUIRED`), and an isolated 32-byte WASM linear-memory pattern probe.

## Toolchain

* **Language**: Rust (MSRV: Rust 1.88+ / Edition 2024, as declared by `rust-version` in `Cargo.toml`; verified locally on Rust 1.93.1, Go 1.27.4, Node.js 24.14.0, Python 3.15.2)

## License

Licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE) or https://www.apache.org/licenses/LICENSE-2.0).
