# Security Policy

## Maturity & Production Readiness Status

This section is the **single source of truth** for the project's maturity stage. The READMEs, crate-level rustdoc and the Python package docstring link here instead of restating the stage.

> [!WARNING]
> **Current Maturity Stage: Stage 1 (`experimental`), working towards Stage 2 (`hardened`) — NOT EXTERNALLY AUDITED / DO NOT USE IN PRODUCTION**
>
> The stage applies to every crate and binding in this repository at version `0.1.0-alpha.0`: Layer 1 (`quantaegis-core`, `quantaegis-sha3`, `quantaegis-ml-kem`, `quantaegis-ml-dsa`, `quantaegis-slh-dsa`), Layer 2 (`quantaegis-hybrid`, `quantaegis-sdk`) and Layer 3 (`quantaegis-ffi`, `quantaegis-python`, `quantaegis-wasm`). Stage 1 is claimed with one of its criteria still open: the known-answer tests are cross-checked against independent implementations, but the NIST ACVP vector sets named in the Stage 1 definition have not been ingested yet (see the evidence table below). The public API is not frozen and no independent third-party cryptographic audit has been performed. Do not use it to protect real production data until Stage 4 (`audited`) is reached.

This project tracks maturity explicitly so commercial adopters always know what guarantees hold:

| Stage | Label | Guarantees | Production Use |
| :--- | :--- | :--- | :--- |
| **Stage 0** | `design` | Architecture, threat model, and specifications under review | **No** |
| **Stage 1** | `experimental` | From-scratch reference implementation passing NIST ACVP KATs | **No** (education & prototyping only) |
| **Stage 2** | `hardened` | Constant-time verified (`dudect`/`ctgrind`), zeroization verified, fuzzing & OpenSSL interop passing | **Staging / Eval only** |
| **Stage 3** | `pre-audit` | API frozen, traceability matrix complete, undergoing independent security audit | **No** |
| **Stage 4** | `audited` | Independent cryptographic audit completed and all critical/high findings resolved | **Yes** (within documented threat model) |

### Evidence for the Current Stage

Each criterion lists what is actually enforced today. **CI** means a job in `.github/workflows/ci.yml` that fails the build; **manual** means a command, given in the table, that is not run automatically.

| Stage | Criterion | Status | Evidence |
| :--- | :--- | :--- | :--- |
| 1 | From-scratch, specification-faithful implementation | Met | Layer 1 crates are `no_std`, `#![forbid(unsafe_code)]` and have zero external runtime dependencies (`xtask sbom`, CI job `hardening`). |
| 1 | Known-answer tests | Partial | **ML-KEM**: accumulated test vectors whose digests were cross-checked against Go `crypto/mlkem` (ML-KEM-768/1024) and a Python reference (ML-KEM-512) — CI job `test`, which also runs the `#[ignore]`d 10,000-cycle accumulated vectors through `cargo test --release -- --ignored`. **ML-DSA**: KATs cross-checked against Go `crypto/mldsa` — CI `test`. **SLH-DSA**: one official NIST ACVP vector (`SLH-DSA-SHAKE-128s` `KeyGen`, `tcId=11`); 128f/192f/256f expected values come from the project's own Python reference; s-variant signing is round-trip tested only (CI `test`, `--ignored` step). **X-Wing / `MLDSA65-Ed25519-SHA512`**: expected values reproduced by the project from Go primitives, not the drafts' published vectors. Ingesting the full NIST ACVP and Wycheproof vector sets is still open. |
| 2 | Constant-time verification | Partial | No hardware division instructions or compiler runtime division calls in the Layer 1 release assembly across four CI-enforced targets: `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `wasm32-unknown-unknown` and `thumbv7em-none-eabihf` (`xtask asm-audit`, CI `hardening`). `dudect` Welch t-tests (`xtask ct-check`, `QUANTAEGIS_CT_SAMPLES` samples per class, default 100,000; fails if either the full-sample or any percentile-cropped t-statistic exceeds 4.5) run on a weekly schedule in `.github/workflows/nightly-security.yml` (and manually), timing three experiments: ML-KEM-768 decapsulation of valid versus tampered ciphertexts, ML-KEM-768 decapsulation under two secret vectors that share one public key and ciphertext, and the `quantaegis-core` `ct_eq_slice` / `ct_select_array` primitives. ML-KEM-512/1024, ML-DSA, SLH-DSA, X-Wing and `MLDSA65-Ed25519-SHA512` are not timed. `ctgrind` is not used. |
| 2 | Zeroization verified | Partial | `xtask asm-audit` checks that the codegen of each `zeroize_*` helper in `quantaegis-core` contains a store of zero to non-stack memory across `x86_64`, `aarch64`, `wasm32` and `thumbv7em` (CI `hardening`). It does not cover dead-store elimination after a helper is inlined into a caller. Secret intermediates in the SDK and the bindings are wiped by drop guards and `finally` blocks. This is established by code review, not machine-checked: tests observe the wipe only for the SDK's `SecretVec` buffer and for the WebAssembly glue (every secret allocation is released through the zeroizing free, including when a later allocation fails). Copies that the compiler leaves on the stack when secret arrays are moved are not wiped. |
| 2 | Fuzzing | Partial | Six `libfuzzer-sys` targets in `fuzz/` cover ML-KEM key/ciphertext parsing and decapsulation, the SDK PKCS#8/SPKI DER and PEM decoders, envelope header parsing and decryption, ML-DSA and SLH-DSA signature verification, and `MLDSA65-Ed25519-SHA512` verification. CI job `fuzz-smoke` compiles all six targets on nightly with `--locked` and runs a short smoke pass (`-runs=200` per target), `cargo-deny` audits `fuzz/Cargo.lock`, and `.github/workflows/nightly-security.yml` runs longer weekly fuzzing. Deep continuous fuzzing and a committed seed corpus are still open. |
| 2 | Interoperability with independent implementations | Partial | Go standard library `crypto/mlkem` and `crypto/mldsa` (`xtask interop --strict` on pinned Go `1.27.4`, CI `hardening` — every `[SKIP]` fails the build). No OpenSSL interoperability tests. |
| 3 | API frozen, traceability matrix, independent audit underway | Not met | — |
| 4 | Independent audit completed, critical/high findings resolved | Not met | — |

## Supported Versions

Security patches will be issued according to the table below once releases begin:

| Version | Supported |
| :--- | :--- |
| `0.1.0-alpha.0` (Stage 1 `experimental`) | No (awaiting external cryptographic audit prior to `v1.0.0`) |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Once this repository is hosted publicly:
1. Use **GitHub Private Vulnerability Reporting (Security Advisories)** on this repository to submit findings privately.
2. If you require encrypted communication, maintainers will publish a dedicated security contact email and PGP key prior to the first tagged pre-release (`v0.1.0`).

### What to Include in a Report

* Affected crate, module, algorithm, and version/commit hash
* Threat category (e.g., spec non-compliance, timing side-channel, invalid input handling, memory zeroization failure, API misuse hazard)
* Minimal proof-of-concept (PoC), failing test vector, or reproduction steps
* Suggested mitigation or patch, if available

### Response Targets (Once Publicly Released)

* **Acknowledgement**: Within 48 hours
* **Initial Triage & Severity Assessment**: Within 5 business days
* **Coordinated Disclosure**: Standard 90-day disclosure window (adjustable by mutual agreement for complex cryptographic fixes)

## Security Scope

### In Scope
* Cryptographic correctness deviations from NIST FIPS 202 / 203 / 204 / 205 or IETF hybrid drafts
* Failure to validate malformed encapsulation keys, decapsulation keys, ciphertexts, or signatures
* Secret-dependent control flow, memory access patterns, or variable-time arithmetic (timing & cache side-channels)
* Secret material remaining in heap/stack buffers without zeroization or leaking through `Debug`/`Display`/error messages
* Memory safety violations, panics on untrusted input, or integer overflow in parsing/decoding paths
* Weak randomness handling or misuse-prone high-level SDK defaults

### Out of Scope (Current Roadmap)
* Physical side-channel attacks (Differential Power Analysis, electromagnetic analysis, laser/voltage fault injection) on untrusted hardware
* Compromised host operating system, hypervisor, or broken OS CSPRNG
* Denial-of-service via legitimate cryptographic computation cost when callers fail to apply rate limiting
