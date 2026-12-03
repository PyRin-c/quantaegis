<div align="center">
  <img src="assets/banner.svg" alt="QuantAegis — Post-Quantum Cryptography Toolkit" width="100%" />
</div>

<p align="center">
  <strong>QuantAegis</strong> — Pure-Rust Post-Quantum Cryptography Toolkit (Rust · C ABI · Python · WebAssembly)<br />
  <a href="README.md">English</a> · <a href="README.ja.md">日本語</a> · <a href="SECURITY.md">Security Policy</a> · <a href="CONTRIBUTING.md">Contributing</a> · <a href="LICENSE">Apache-2.0</a>
</p>

> [!CAUTION]
> **Current Status: Stage 3 (`pre-audit`) — NOT YET EXTERNALLY AUDITED / DO NOT USE IN PRODUCTION**
>
> All Layer 1 primitives (`quantaegis-core`, `quantaegis-sha3`, `quantaegis-ml-kem`, `quantaegis-ml-dsa`, `quantaegis-slh-dsa`), Layer 2 commercial migration crates (`quantaegis-hybrid`, `quantaegis-sdk`), and Layer 3 bindings (`quantaegis-ffi`, `quantaegis-python`, `quantaegis-wasm`) have completed pre-audit gates: NIST FIPS 202/203/204/205 KAT & Go `crypto/mlkem`/`crypto/mldsa` interop tests, Layer 1 release assembly audit (**0 hardware divisions across 51,670 instructions**, 5/5 `zeroize_*` DSE-resistant), `dudect` timing checks, Node.js WebAssembly & Python/C11 cross-binding tests, `deny.toml`, and reproducible CycloneDX 1.5 SBOM generation (`xtask sbom`). However, **no independent third-party cryptographic audit has been completed yet**; do not deploy to protect production data until Stage 4 (`audited`). See [SECURITY.md](SECURITY.md).

## Vision

With global governments (U.S. NSA/CISA/ONCD, NIST IR 8547, Japan CRYPTREC) and major technology companies accelerating the migration away from RSA and Elliptic Curve Cryptography (ECC), **QuantAegis** provides a **pure-Rust Post-Quantum Cryptography toolkit** engineered from first principles:

1. **From-Scratch, Specification-Faithful Core Implementation**: NIST PQC standards (FIPS 202, 203, 204, 205) implemented directly from their specifications with `#![no_std]`, `#![forbid(unsafe_code)]`, and **zero external runtime dependencies**.
2. **Production-Grade Cryptographic Rigor**: Constant-time division-free arithmetic verified in release assembly, automatic secret zeroization (DSE-verified), statistical timing checks (`dudect`), fuzzing targets, and cross-implementation interoperability tests against Go stdlib.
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
        SDK["quantaegis-sdk (Crypto-Agility, Envelope AEAD, Policy, RFC 9935/9881/9909)"]
        HYB["quantaegis-hybrid (CFRG X-Wing, LAMPS MLDSA65-Ed25519-SHA512)"]
    end

    subgraph L1["Layer 1: Core Cryptographic Primitives (no_std, forbid(unsafe_code), 0 External Deps)"]
        MLKEM["quantaegis-ml-kem (FIPS 203)"]
        MLDSA["quantaegis-ml-dsa (FIPS 204)"]
        SLHDSA["quantaegis-slh-dsa (FIPS 205)"]
        SHA3["quantaegis-sha3 (FIPS 202: Keccak / SHA-3 / SHAKE)"]
        CORE["quantaegis-core (Traits, Secret Types, CT Utilities)"]
    end

    FFI --> HYB
    FFI --> SLHDSA
    WASM --> HYB
    WASM --> SLHDSA
    PY --> SDK
    SDK --> HYB
    SDK --> MLKEM
    SDK --> MLDSA
    SDK --> SLHDSA
    HYB --> MLKEM
    HYB --> MLDSA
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
| **FIPS 202** | SHA3-256 / 512, SHAKE128 / 256 | Keccak sponge | Hash / XOF foundation | `Stage 3: pre-audit` |
| **FIPS 203** | **ML-KEM** (512 / 768 / 1024) | Module-Lattice (MLWE) | Key Encapsulation (KEM) | `Stage 3: pre-audit` |
| **CFRG Draft** | **X-Wing** (`ML-KEM-768` + `X25519`) | Classical ECDH + Lattice | Hybrid KEM | `Stage 3: pre-audit` |
| **FIPS 204** | **ML-DSA** (44 / 65 / 87) | Module-Lattice | Digital Signature | `Stage 3: pre-audit` |
| **FIPS 205** | **SLH-DSA** (`SHAKE-128/192/256 s/f`) | Stateless Hash-Based | Backup Digital Signature | `Stage 3: pre-audit` |
| **IETF LAMPS** | **`MLDSA65-Ed25519-SHA512`** | Lattice + Ed25519 | Composite Hybrid Signature | `Stage 3: pre-audit` |
| **RFC 9935 / 9881 / 9909** | SPKI / PKCS#8 DER & PEM | ASN.1 / OIDs | Standard Key Interchange | `Stage 3: pre-audit` |
| **FIPS 206 / HQC** | **FN-DSA**, **HQC** | NTRU-Lattice / Code-Based | Compact Sig / Backup KEM | Planned |

## Documentation & Policy

| Document | Topic |
| :--- | :--- |
| [SECURITY.md](SECURITY.md) | Maturity lifecycle, security posture, and vulnerability disclosure policy |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Engineering standards, constant-time guidelines, and pull request checklist |
| [deny.toml](deny.toml) | Supply-chain license, advisory, and source-pinning policy |

## Quick Start (Rust / C ABI / Python / WebAssembly)

### Rust Workspace & Pre-Audit Gates
```bash
cargo test --all-targets
cargo test --release -- --ignored         # 30,000-cycle FIPS 203 accumulated tests
cargo run --release -p xtask -- asm-audit # Layer 1 release assembly audit (0 divisions)
cargo run --release -p xtask -- interop   # Live Go stdlib ML-KEM & ML-DSA interop
cargo run --release -p xtask -- sbom      # Supply-chain gates + CycloneDX 1.5 SBOM
```

### C ABI Runtime (`crates/quantaegis-ffi`)
Builds `quantaegis_ffi.dll` / `libquantaegis_ffi.so` / `libquantaegis_ffi.dylib` and static library alongside [`crates/quantaegis-ffi/include/quantaegis.h`](crates/quantaegis-ffi/include/quantaegis.h):
```bash
cargo build -p quantaegis-ffi --release
```
See [`crates/quantaegis-ffi/examples/smoke.c`](crates/quantaegis-ffi/examples/smoke.c) for a full C11 smoke test covering SHA3-256, ML-KEM-768, X-Wing, ML-DSA-65, Composite `MLDSA65-Ed25519-SHA512`, and SLH-DSA-SHAKE-128f.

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

### WebAssembly (`crates/quantaegis-wasm` + `wasm/`)
Builds a single self-contained `quantaegis_wasm.wasm` binary (~397 KiB) with zero JS runtime dependencies for Browsers, Node.js 20+, Deno, Bun, and Cloudflare Workers:
```bash
rustup target add wasm32-unknown-unknown
cargo build -p quantaegis-wasm --target wasm32-unknown-unknown --release
node --test wasm/test/quantaegis.test.mjs
```
```js
import { readFile } from "node:fs/promises";
import { initQuantAegisWasm } from "./wasm/quantaegis.mjs";

const qa = await initQuantAegisWasm(
  await readFile("./target/wasm32-unknown-unknown/release/quantaegis_wasm.wasm"),
);
const { ek, dk } = qa.XWing.keygen();
const { ct, sharedSecret } = qa.XWing.encaps(ek);
const recovered = qa.XWing.decaps(dk, ct);
```

## Toolchain

* **Language**: Rust (MSRV target: Rust 1.85+ / Edition 2024; verified locally on Rust 1.93.1, Go 1.27.4, Node.js 24.14.0, Python 3.15.2)

## License

Licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE) or https://www.apache.org/licenses/LICENSE-2.0).
