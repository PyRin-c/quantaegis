# Security Policy

## Maturity & Production Readiness Status

> [!WARNING]
> **Current Maturity Stage: Stage 3 (`pre-audit`) — NOT YET EXTERNALLY AUDITED / DO NOT USE IN PRODUCTION**
>
> All Layer 1 primitives (`quantaegis-core`, `quantaegis-sha3`, `quantaegis-ml-kem`, `quantaegis-ml-dsa`, `quantaegis-slh-dsa`), Layer 2 commercial migration crates (`quantaegis-hybrid`, `quantaegis-sdk`), and Layer 3 runtimes (`quantaegis-ffi`, `quantaegis-python`, `quantaegis-wasm`) have completed pre-audit gates:
> - **Specification Compliance**: NIST FIPS 202 / 203 (30,000-cycle Go/Python accumulated tests) / 204 (Go 1.27.4 `crypto/mldsa` KAT & 120 live signatures) / 205 (official NIST ACVP `SLH-DSA-SHAKE-128s` `tcId=11` + Python/OpenSSL ref `128f/192f/256f`), CFRG X-Wing, IETF LAMPS Composite `MLDSA65-Ed25519-SHA512`, and RFC 9935 / 9881 / 9909 PEM/DER.
> - **Hardening & Constant-Time Gates**: Release assembly audit across all 5 Layer 1 crates (**51,670 instructions / 0 hardware divisions**, 5/5 `zeroize_*` DSE-resistant), `dudect` Welch t-tests (`|t| < 4.5`), adversarial stress & `cargo-fuzz` targets.
> - **Supply-Chain & SBOM**: `deny.toml` policy, reproducible CycloneDX 1.5 SBOM & Layer 1 zero-external-dependency gate (`xtask sbom`).
>
> However, **no independent third-party cryptographic audit has been completed yet**; do not deploy to protect real production data until Stage 4 (`audited`) is reached.

This project tracks maturity explicitly so commercial adopters always know what guarantees hold:

| Stage | Label | Guarantees | Production Use |
| :--- | :--- | :--- | :--- |
| **Stage 0** | `design` | Architecture, threat model, and specifications under review | **No** |
| **Stage 1** | `experimental` | From-scratch reference implementation passing NIST ACVP KATs | **No** (education & prototyping only) |
| **Stage 2** | `hardened` | Constant-time verified (`dudect`/`ctgrind`), zeroization verified, fuzzing & OpenSSL interop passing | **Staging / Eval only** |
| **Stage 3** | `pre-audit` | API frozen, traceability matrix complete, undergoing independent security audit | **No** |
| **Stage 4** | `audited` | Independent cryptographic audit completed and all critical/high findings resolved | **Yes** (within documented threat model) |

## Supported Versions

Security patches will be issued according to the table below once releases begin:

| Version | Supported |
| :--- | :--- |
| `0.1.0-alpha.0` (Stage 3 `pre-audit`) | No (awaiting external cryptographic audit prior to `v1.0.0`) |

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
