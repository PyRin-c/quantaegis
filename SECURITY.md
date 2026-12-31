# Security Policy

## Maturity & Production Readiness Status

This section is the **single source of truth** for the project's maturity stage. The READMEs, crate-level rustdoc and the Python package docstring link here instead of restating the stage.

> [!NOTE]
> **Current Maturity Stage: Stage 1 (`experimental`), working towards Stage 2 (`hardened`) — External Audit Not Yet Completed**
>
> The stage applies to every crate and binding in this repository at version `0.4.0`: Layer 1 (`quantaegis-core`, `quantaegis-sha3`, `quantaegis-drbg`, `quantaegis-ml-kem`, `quantaegis-ml-dsa`, `quantaegis-slh-dsa`), Layer 2 (`quantaegis-hybrid`, `quantaegis-sdk`), FIPS boundary crates (`quantaegis-fips`, `quantaegis-fips-cdylib`), and Layer 3 (`quantaegis-ffi`, `quantaegis-python`, `quantaegis-wasm`). All Stage 1 (`experimental`) criteria are met — including official NIST ACVP (FIPS 180-4/198-1/202/203/204/205 & SP 800-90A), C2SP Wycheproof v1, X-Wing (`draft-connolly-cfrg-xwing-kem-11`), and IETF LAMPS Composite (`RFC 10073`) known-answer tests — while Stage 2 (`hardened`) criteria remain in progress (see the evidence table below). Releases remain below `1.0.0` until an independent third-party cryptographic audit is completed (Stage 4); please keep in mind that the external audit is not yet complete and public APIs are not yet frozen when evaluating or using this software. See [RELEASING.md](RELEASING.md) for the versioning and release policy.

This project tracks maturity explicitly so adopters always know what guarantees hold:

| Stage | Label | Guarantees | Audit / Usage Note |
| :--- | :--- | :--- | :--- |
| **Stage 0** | `design` | Architecture, threat model, and specifications under review | Design review only |
| **Stage 1** | `experimental` | From-scratch reference implementation passing NIST ACVP KATs | Pre-`1.0.0`, external audit not yet completed — take this into account when using |
| **Stage 2** | `hardened` | Constant-time verified (`dudect`/`ctgrind`), zeroization verified, fuzzing & interop passing | Pre-`1.0.0`, hardened, external audit not yet completed — take this into account when using |
| **Stage 3** | `pre-audit` | API frozen, traceability matrix complete, undergoing independent security audit | Audit in progress (`rc`); await completion before `1.0.0` |
| **Stage 4** | `audited` | Independent cryptographic audit completed and all critical/high findings resolved | Externally audited (`>= 1.0.0`, within documented threat model) |

### Evidence for the Current Stage

Each criterion lists what is actually enforced today. **CI** means a job in `.github/workflows/ci.yml` that fails the build; **manual** means a command, given in the table, that is not run automatically.

| Stage | Criterion | Status | Evidence |
| :--- | :--- | :--- | :--- |
| 1 | From-scratch, specification-faithful implementation | Met | Layer 1 crates are `no_std`, `#![forbid(unsafe_code)]` and have zero external runtime dependencies (`xtask sbom`, CI job `hardening`). |
| 1 | Known-answer tests | Met | 6,499 official test cases across the full repository ingested verbatim from pinned upstream commits ([`tests/vectors/PROVENANCE.md`](tests/vectors/PROVENANCE.md)), including 2,388 NIST ACVP vectors, 2,863 PQC Wycheproof v1 vectors, and 1,248 boundary-external hybrid/classical/DER vectors, enforced across CI jobs `ubuntu-test`, `windows`, `macos`, and `python-ubuntu` (60 ML-KEM and 9 ML-DSA malformed seed lengths exercise the variable-length Python APIs): **FIPS 180-4 / 198-1 & SP 800-90A (`quantaegis-drbg`)** — 513 SHA2-256 (byte-aligned AFT + MCT), 150 HMAC-SHA2-256, and 60 HMAC_DRBG(SHA-256) NIST ACVP vectors; **FIPS 202 (SHA-3/SHAKE)** — 549 NIST ACVP vectors including 2 × 100×1,000-round Monte Carlo tests; **FIPS 203 (ML-KEM-512/768/1024)** — 240 NIST ACVP + 1,725 C2SP Wycheproof v1 vectors + 30,000-cycle accumulated vectors (`--release -- --ignored`); **FIPS 204 (ML-DSA-44/65/87)** — 480 NIST ACVP (KeyGen and non-preHash SigGen/SigVer across external pure, internal, and `externalMu`, deterministic and hedged) + 1,138 C2SP Wycheproof v1 vectors; **FIPS 205 (SLH-DSA-SHAKE-128/192/256 s/f)** — all 396 NIST ACVP SHAKE non-preHash vectors (168 SigVer + smoke KeyGen/SigGen on default `cargo test`; full 60 KeyGen + 84 fast SigGen + 84 small SigGen via `cargo test --release -- --ignored`); **Hybrids (boundary-external)** — all 3 official X-Wing (`draft-connolly-cfrg-xwing-kem-11`) vectors and both official `id-MLDSA65-Ed25519-SHA512` (`RFC 10073` / `draft-ietf-lamps-pq-composite-sigs-19`, empty and non-empty context) vectors; **Classical & SDK (boundary-external)** — 518 X25519, 210 Ed25519, 66 AES-256-GCM-96, 316 ChaCha20-Poly1305-96, and 133 RFC 9881 SPKI/PKCS#8 DER valid/invalid Wycheproof v1 vectors, alongside strict RFC 5958 §2 PKCS#8 `v1`/`v2` `publicKey` enforcement. On regular PR and `main` pushes, Ubuntu always executes the full `--release -- --ignored` suite while Windows (`x86_64`) and macOS (`arm64`) execute the default workspace suite plus fast `--release` Thin LTO smoke tests (100-cycle ML-KEM-512/768/1024 KATs, `SLH-DSA-SHAKE-128s/192s/256s` signing roundtrips under the default thread stack, and full release C ABI + PyO3 suites). On every release workflow run (`.github/workflows/release.yml` via `full_native_kats: true`), the full `--release -- --ignored` suite is mandatory across all three OSes (Ubuntu, Windows `x86_64`, and macOS `arm64`) before any distribution wheel is built or published. |
| 2 | Constant-time verification | Partial | No hardware division instructions or compiler runtime division calls in the Layer 1 release assembly across four CI-enforced targets: `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `wasm32-unknown-unknown` and `thumbv7em-none-eabihf` (`xtask asm-audit`, CI `hardening`). Weekly scheduled (`schedule` on `main`, default parameters) & manually dispatchable `.github/workflows/nightly-security.yml` (logging commit SHA, event type, and actual inputs so shortened manual dispatches are distinguishable from full scheduled runs) runs both: (1) `dudect` Welch t-tests (`xtask ct-check`, `QUANTAEGIS_CT_SAMPLES`, default 100,000; fails if full-sample or any percentile-cropped `|t| >= 4.5`) across 10 experiments covering `ML-KEM-512/768/1024` decapsulation (valid vs tampered & different secret vectors with shared `rho`), `X-Wing` decapsulation (valid vs tampered ML-KEM & valid vs all-zero X25519 ephemeral point), `SLH-DSA-SHAKE-128f` signing across distinct secret keys with randomized messages, and `quantaegis-core` `ct_eq_slice`/`ct_select_array`; and (2) deterministic Valgrind Memcheck taint tracking (`xtask ctgrind`, zero secret-dependent branches or memory accesses) covering `quantaegis-core`, `ML-KEM-512/768/1024` encaps/decaps, `X-Wing` encaps (valid & all-zero X25519 peer point, including `x25519-dalek`), and `SLH-DSA-SHAKE-128f` keygen (`SK.seed` + `SK.prf`; `SLH-DSA` signing is covered by `dudect` because verifier-reconstructed public roots `R`/`pk_fors`/XMSS roots drive public base-16 WOTS+ chain lengths). `ML-DSA` rejection-sampling iteration counts are spec-defined public abort loops and are not timed as fixed-iteration operations. |
| 2 | Zeroization verified | Partial | Layer 1 preserves `#![forbid(unsafe_code)]` and verifies zeroization empirically on release codegen in CI (`xtask asm-audit`, CI `hardening`) across `x86_64`, `aarch64`, `wasm32` and `thumbv7em`: (1) every `zeroize_*` helper in `quantaegis-core` contains a store of zero to non-stack memory; (2) a pre-link cross-crate Fat-LTO (`-C lto=fat -C codegen-units=1`, `opt-level = 3`) `#![no_std]` probe on all four targets verifies that surviving `quantaegis_core::zeroize::zeroize_*` callees still store zero, that `SecretBytes<32>` normal-exit drops execute an entry-reachable `zeroize_bytes(len=32)`, and that the two branching probes (`qa_probe_secret_drop_error_branch` and `qa_probe_ml_kem_768_decaps`) execute an unconditional `zeroize_bytes(len=32)` on every reachable non-trap return path (with `MlKem768::decaps_bytes_into` transitively reaching `zeroize_bytes`/`zeroize_u16s`/`zeroize_u64s`), alongside a negative plain-`fill(0)` control; and (3) pre-link Fat-LTO assembly audits of `quantaegis-ffi` (`staticlib` on `x86_64`/`aarch64`) and `quantaegis-wasm` (`cdylib` on `wasm32`) verify that surviving LTO `zeroize_*` callees still store zero, all audited exported entry points reach verified `zeroize_*` routines (plus direct zero-store verification on `quantaegis_zeroize`), and entry-reachable `zeroize_bytes(len=32)` calls survive in exported ML-KEM (`512`/`768`/`1024`) decapsulation on both targets plus `quantaegis_xwing_decaps` on `quantaegis-ffi` (`quantaegis_wasm_xwing_decaps` is covered by call-graph reachability rather than a direct length check). Because Layer 1 uses safe Rust (`black_box` + `compiler_fence`) without `unsafe` volatile writes, this is an empirical pre-link Fat-LTO assembly check distinct from default ThinLTO-linked release distributions and downstream rebuilds on untested compilers; it does not prove destination pointer aliasing after final use, nor can it eliminate transient copies left in registers or on the native stack when Rust moves secret arrays, or skipped drops on `abort`/`mem::forget`. Envelope buffers for the derived key and nonce, Wasm-side transient secret vectors, and Python buffers for temporary SHAKE output and opened plaintext use drop guards. The AEAD implementations enable their `zeroize` features. Python owns the immutable bytes returned to callers. The Wasm wrapper wipes secret input and output buffers via `freeSecret` (covering `Envelope` plaintext/secret keys, `AgileKem`, KEMs, signatures, `validateDk`, SHA-3, and SHAKE) and runs a 128 KiB shadow-stack scrub after every secret-handling call. `wasm/test/quantaegis.test.mjs` scans the full Wasm linear memory for selected key, shared-secret, plaintext, and SHA-3/SHAKE input and output byte sequences after calls, asserting 0-byte residue. On native targets, tests observe the wipe for the SDK's `SecretVec` buffer. Hazardous caller-randomness (`*_derand` / `*_internal`) APIs are isolated behind Cargo feature `hazmat` (default off), C `#ifdef QUANTAEGIS_HAZMAT`, Python `quantaegis.hazmat`, and JS `qa.hazmat`. |
| 2 | C ABI write-only outputs | Tested | Strict-provenance Miri tests pass uninitialized outputs to C ABI v1 hash and KEM calls, exercise overlapping hash buffers and wipe unwritten output after errors. Native tests also verify signatures written to uninitialized SLH-DSA outputs. |
| 2 | Fuzzing | Partial | Six `libfuzzer-sys` targets in `fuzz/` cover ML-KEM key/ciphertext parsing and decapsulation, the SDK PKCS#8/SPKI DER and PEM decoders, QAEN v1/v2 one-shot and streaming envelope header parsing, `EnvelopeOptions` / `StreamOptions`, and indexed `KemKeyring` decryption, ML-DSA and SLH-DSA signature verification, and `MLDSA65-Ed25519-SHA512` verification. CI job `fuzz-smoke` compiles all six targets on nightly with `--locked` and runs a short smoke pass (`-runs=200` per target), `cargo-deny` audits `fuzz/Cargo.lock`, and `.github/workflows/nightly-security.yml` runs longer weekly fuzzing. The envelope target starts from committed AES-GCM and ChaCha20-Poly1305 v1 envelopes with a known recipient and plaintext. Deep continuous fuzzing remains open. |
| 2 | Interoperability with independent implementations | Partial | CI `hardening` runs bidirectional operations against Go 1.27.4, OpenSSL 3.5 LTS and pinned RustCrypto releases. OpenSSL and RustCrypto exchange SPKI and PKCS#8 in DER and PEM. RustCrypto also exchanges raw X-Wing keys and ciphertexts. Experimental `HpkeBase` (`ML-KEM-768` `0x0041` and `MLKEM768-X25519` `0x647A` with `HKDF-SHA256` and `AES-256-GCM`, behind the opt-in `hpke` Cargo feature in Rust and exposed in Python/JS-WASM) is verified bidirectionally against Go 1.27.4 stdlib `crypto/hpke` (committed fixtures + live helper `tests/interop/go_hpke_interop.go`). Standards-track CMS `AuthEnvelopedData` + `KEMRecipientInfo` (`CmsAuthEnvelopedData` behind the opt-in `cms` Cargo feature in Rust and exposed in Python/JS-WASM) is verified against the verbatim official RFC 9936 Appendix C test vector, RFC 3394 §4.1/§4.6 AES-KW vectors, and live bidirectional OpenSSL 3.6+/4.x `openssl cms` interoperability (`QUANTAEGIS_CMS_OPENSSL_INTEROP_STRICT=1`). An opt-in local Bouncy Castle test covers RFC 10073 raw composite signatures. See [interop coverage and commands](tests/interop/README.md). |
| 3 | API frozen, traceability matrix, independent audit underway | Not met | — |
| 4 | Independent audit completed, critical/high findings resolved | Not met | — |

### FIPS 140-3 Validation Status (Three-Tier Distinction)

QuantAegis strictly separates engineering verification from formal NIST certification:

1. **Official Test Vectors & Engineering Boundary (Completed — Phases 0–3):** All 6,499 ingested vectors (including 2,388 NIST ACVP vectors covering FIPS 180-4/198-1/202/203/204/205 and SP 800-90A), the zero-external-dep `quantaegis-fips` FSM/CAST/PCT core, and the Linux `x86_64` `libquantaegis_fips.so` shared-library boundary (`crates/quantaegis-fips-cdylib` + `xtask fips-seal` / `fips-verify`, CI-verified under both LLD and GNU BFD on `ubuntu-24.04`) are implemented.
2. **CAVP / ACVTS Algorithm Validation (Not Completed — Phase 4):** No official NIST CAVP algorithm certificate (`A#`) has been issued yet.
3. **CMVP Module Certification (Not Completed — Phase 4):** `libquantaegis_fips.so` is **not** FIPS 140-3 CMVP-validated. Formal certification requires NVLAP-accredited CST lab engagement, parent RBGC qualification under IG D.U, on-target FIPS OE verification, official ACVTS execution, and CMVP review. See [`crates/quantaegis-fips-cdylib/README.md`](crates/quantaegis-fips-cdylib/README.md).

## Supported Versions

Security patches are issued on a best-effort basis for pre-`1.0.0` releases; formal security-patch backport guarantees begin at `1.0.0` (Stage 4):

| Version | Supported |
| :--- | :--- |
| `0.4.x` / `0.3.x` / `0.2.x` / `0.1.x` (Stage 1 `experimental` → Stage 2 `hardened`) | Best-effort fixes on `main` / next `0.x` release (awaiting external cryptographic audit prior to `v1.0.0`) |
| `0.1.0-alpha.0` (`0.1.0a0`) | No (superseded by `0.1.0`) |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

1. Use [GitHub Private Vulnerability Reporting (Security Advisories)](https://github.com/PyRin-c/quantaegis/security/advisories/new) to submit findings privately and coordinate fixes in a private GitHub thread.
2. For non-security bugs, build issues, or general questions, use public [GitHub Issues](https://github.com/PyRin-c/quantaegis/issues).
3. As the project grows (for example, ahead of `1.0.0`), maintainers may additionally establish a dedicated security contact email, mailing list, and PGP key.

### What to Include in a Report

* Affected crate, module, algorithm, and version/commit hash
* Threat category (e.g., spec non-compliance, timing side-channel, invalid input handling, memory zeroization failure, API misuse hazard)
* Minimal proof-of-concept (PoC), failing test vector, or reproduction steps
* Suggested mitigation or patch, if available

### Response Targets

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
