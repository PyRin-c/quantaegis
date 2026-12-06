# Contributing Guidelines / コントリビューションガイドライン

Thank you for your interest in contributing to **QuantAegis**. Because this repository aims to provide a specification-faithful, institutional-grade Post-Quantum Cryptography toolkit in Rust (with C ABI, Python, and WebAssembly bindings), every contribution must prioritize **correctness, clarity, and cryptographic safety** over cleverness or premature optimization.

---

## 1. Core Engineering Principles / 開発の基本原則

### 1.1 Specification Fidelity (仕様準拠とトレーサビリティ)
* Every cryptographic algorithm and helper function MUST reference its exact source specification, revision, and algorithm number in Rustdoc comments (e.g., `FIPS 203, Section 7.1, Algorithm 19: ML-KEM.KeyGen()`, `draft-connolly-cfrg-xwing-kem-11`, `RFC 10073`).
* Variable names and mathematical notation in comments should stay faithful to the specification so auditors and reviewers can read the code alongside the standard.

### 1.2 Constant-Time Discipline (定数時間実装規約)
All code touching secret data (private keys, seeds, shared secrets, secret polynomials, signing intermediates) MUST adhere to strict constant-time rules:
* **NO** secret-dependent branches (`if`, `match`, `while`, short-circuit `&&` / `||`).
* **NO** secret-dependent array indexing or lookup tables.
* **NO** secret-dependent integer division or modulo operators (`/` or `%`), which execute in variable time on many CPUs. Use Montgomery/Barrett reduction or reciprocal multiplication instead.
* **USE** constant-time primitives (`quantaegis_core::ct::{Choice, ct_eq_slice, ct_select_*}` in Layer 1) for selection and comparison, especially in ML-KEM's implicit rejection and key validation paths.

### 1.3 Memory Safety & Hygiene (メモリ安全性とゼロ化)
* Layer 1 core crates MUST declare `#![forbid(unsafe_code)]`.
* Future hardware SIMD optimizations (AVX2, NEON, etc.) MUST live behind explicit feature flags / isolated modules, maintain a scalar fallback, and pass differential testing against the scalar reference implementation.
* All secret types MUST implement `Zeroize` / zeroize on drop and MUST NOT leak secret bytes via `Debug`, `Display`, or error formatting.
* Untrusted external inputs (public keys, ciphertexts, signatures, DER/PEM blobs, envelopes) MUST NEVER panic; return structured `Result<T, Error>` values instead.
* Hazardous caller-randomness (`*_derand`, `*_internal`) APIs MUST stay isolated behind Cargo feature `hazmat` (default off), C `#ifdef QUANTAEGIS_HAZMAT`, Python `quantaegis.hazmat`, and JS `qa.hazmat`.

### 1.4 `#![no_std]` First & Minimal Dependencies
* Layer 1 primitive crates MUST compile cleanly under `#![no_std]` without requiring `alloc` unless gated behind an explicit `alloc` feature, and MUST maintain **zero external runtime dependencies**.
* Do not add third-party dependencies to any workspace crate without checking license compatibility (`deny.toml`) and regenerating `THIRD_PARTY_NOTICES.txt` via `cargo run --locked --release -p xtask -- sbom`.

---

## 2. Branching Model & Naming Convention / ブランチ運用と命名規約

QuantAegis uses **Trunk-Based Development**:
* **`main` is the single permanent branch** (no `develop` branch).
* Develop each feature, fix, optimization, or audit change on a short-lived branch (ideally in its own `git worktree`) branched from `main`, and merge via Pull Request.
* Release maintenance branches (`release/<major>.<minor>`) are created only when security backports are needed after `1.0.0` (see [RELEASING.md](RELEASING.md)).

### Branch Naming Format
```text
<type>/<kebab-case-topic>
<type>/<issue-number>-<kebab-case-topic>   # when linked to an Issue
```

* Use lowercase ASCII letters, digits, and hyphens (`-`) only, with a single `/`.

| Prefix | Purpose | Examples |
| :--- | :--- | :--- |
| `feat/` | New features, algorithms, or specification additions | `feat/xwing-draft-12`, `feat/42-rfc9909-pem` |
| `fix/` | Bug fixes and specification compliance fixes | `fix/pkcs8-strict-v2`, `fix/ctgrind-slh-dsa` |
| `perf/` | Performance optimizations (NTT, Keccak, memory/stack) | `perf/keccak-f1600-unroll`, `perf/mldsa-ntt` |
| `sec/` | Security hardening, constant-time fixes, zeroization | `sec/ml-kem-ct-modulus`, `sec/wasm-stack-scrub` |
| `docs/` | Documentation, specifications, and brand assets | `docs/branch-pr-governance`, `docs/releasing-policy` |
| `ci/` | GitHub Actions, release automation, supply chain | `ci/release-hardening`, `ci/per-artifact-sbom` |
| `test/` | Test vectors, fuzz targets, interop tests | `test/acvp-fips205-vectors` |
| `refactor/` | Behavior-preserving code restructuring | `refactor/xtask-sbom-dedup` |
| `chore/` | Maintenance, dependency updates, housekeeping | `chore/bump-dalek-3` |

---

## 3. Commit Message Convention / コミット規約

Follow **Conventional Commits 1.0.0**:

```text
<type>(<scope>): <imperative lowercase summary>

[optional body explaining motivation, cryptographic impact, or benchmark numbers]

[optional footer(s), e.g., BREAKING CHANGE: ..., Closes #123]
```

* **Allowed types**: `feat`, `fix`, `perf`, `sec`, `docs`, `ci`, `test`, `refactor`, `style`, `chore`, `assets`
* **Recommended scopes**: `core`, `sha3`, `ml-kem`, `ml-dsa`, `slh-dsa`, `hybrid`, `sdk`, `ffi`, `python`, `wasm`, `xtask`, `fuzz`, `ci`, `release`, `deps`, `governance`, `assets`
* **Breaking changes**: Append `!` after the type/scope (e.g., `feat(ffi)!: ...`) and explain the migration path in a `BREAKING CHANGE:` footer and [CHANGELOG.md](CHANGELOG.md).
* **Examples**:
  * `perf(sha3): unroll Keccak-f1600 rounds for 1.4x throughput`
  * `fix(ml-kem,xtask): branchless 12-bit key modulus check and clean ctgrind taint scope`
  * `docs(release): add RELEASING.md, CHANGELOG.md, and lockstep version check`

---

## 4. Pull Request Process & Merge Strategy / PR 運用とマージ戦略

* Open PRs against `main` using the repository template ([`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md)).
* **PR title**: MUST follow Conventional Commits (`<type>(<scope>): <summary>`), because it becomes the final squashed commit title on `main`.
* **Merge strategy**: **Squash and merge** by default (automatically deleting the source branch after merge) so `main` retains a clean, auditable linear history. Use *Rebase and merge* only for curated multi-commit series where each commit builds and passes tests independently.
* **Performance PRs (`perf/`)**: MUST include before/after benchmark numbers AND confirm zero regressions in `xtask asm-audit` (0 divisions, 6/6 zeroize stores) and constant-time checks (`dudect` / Valgrind `ctgrind`).
* **Changelog**: User-visible additions, fixes, security hardening, or breaking changes MUST add an entry under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md).

---

## 5. Pre-PR Verification Checklist / PR チェックリスト

Before marking a PR ready for review, verify:

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `cargo test --workspace --all-targets --locked` (including official ACVP / Wycheproof / hybrid KATs)
- [ ] `#![no_std]` (`thumbv7em-none-eabihf` and `wasm32-unknown-unknown`) and per-crate feature matrix checks (`hazmat` on `thumbv7em-none-eabihf`; `std` and `std,hazmat` on host) pass for Layer 1 + `quantaegis-hybrid` crates
- [ ] `cargo run --release --locked -p xtask -- asm-audit` reports **0 divisions** and **6/6 zeroize stores** when touching Layer 1 code
- [ ] Constant-time & zeroization review completed for any code touching secret data (`dudect` / `ctgrind` if secret-handling paths changed)
- [ ] Dependency changes verified with `cargo deny check` and `cargo run --release --locked -p xtask -- sbom` (`THIRD_PARTY_NOTICES.txt` clean)
- [ ] For changes to public behavior or security guarantees, follow [Keeping the guides current](#keeping-the-guides-current) and describe the documentation impact in the PR.

### 5.1 Optional Local Inspection & Coverage Tools / ローカル開発・検査向け補助ツール

These tools are optional locally (not required to contribute) and complement CI:

* **Miri (UB & strict-provenance check on FFI/WASM/core)** — also enforced weekly in [`.github/workflows/nightly-security.yml`](.github/workflows/nightly-security.yml):
  ```bash
  rustup toolchain install nightly-2026-12-05 --component miri,rust-src --profile minimal
  MIRIFLAGS="-Zmiri-strict-provenance" cargo +nightly-2026-12-05 miri test --locked -p quantaegis-core --lib
  MIRIFLAGS="-Zmiri-strict-provenance" cargo +nightly-2026-12-05 miri test --locked -p quantaegis-ffi --lib
  MIRIFLAGS="-Zmiri-strict-provenance" cargo +nightly-2026-12-05 miri test --locked -p quantaegis-wasm --lib
  ```
* **Native Rust line/region coverage (`cargo-llvm-cov`)** — inspect uncovered error and guard paths locally (stable reports line and region coverage; branch coverage requires nightly with `--branch`; C, Python, Node/WASM, and doctest coverage require separate collection):
  ```bash
  rustup component add llvm-tools-preview
  cargo +stable llvm-cov --locked -p quantaegis-ffi -p quantaegis-wasm --html
  ```
* **Interactive assembly inspection (`cargo-show-asm`)** — inspect generated release assembly for a single function while optimizing (use `xtask asm-audit` for enforced release evidence):
  ```bash
  cargo asm --locked -p quantaegis-core --lib zeroize_bytes
  ```
* **Background watch loop (`bacon`)** — run package-scoped `cargo check --locked` or targeted tests automatically on save during local iteration.

### 5.2 Interoperability tests

Run the [interop commands](tests/interop/README.md) from the repository root when changing a primitive or a key codec. The `hardening` CI job runs Go, OpenSSL and RustCrypto on pull requests. The test matrix records each peer's versions, key formats and algorithms.

---

## 6. Language & Documentation Policy / ドキュメント言語方針

* **Top-level README**: Maintained in both English ([README.md](README.md)) and Japanese ([README.ja.md](README.ja.md)).
* **Governance & Policies** (`SECURITY.md`, `RELEASING.md`, `CHANGELOG.md`, `CONTRIBUTING.md`): Written in clear English (with Japanese section titles where helpful) for global OSS & audit readiness.
* **Rustdoc & Code Comments**: Written in clear English for global OSS publication (`docs.rs`).

### Keeping the guides current

When changing behavior that a caller can observe, update the affected documentation in the same PR. A change in the exceptions raised by `Envelope.open`, for example, affects the Python error-handling guide even if the function signature and successful decryption example still work.

1. Search for the **previous** public name, value, error or behavior in `docs/ja/`, `docs/en/`, `README.md` and `README.ja.md`. Check the affected binding's declarations and rustdoc as well. For changes to security guarantees or verification coverage, check [SECURITY.md](SECURITY.md).
2. Update the affected chapters and their existing translations together. For a changed default or supported algorithm, check the binding support tables and policy tables in both languages. Edit the source declaration or shared example when the guides include it directly.
3. Run each changed example through its normal entry point. For a change in failure behavior, verify the documented error using the affected public API. Build the guides and check the affected pages using the [documentation build instructions](docs/README.md).

---

## 7. Security Issues / セキュリティ上の問題を発見した場合

Do **not** open a public GitHub issue, discussion, or PR for suspected cryptographic flaws, side-channel leaks, or memory safety vulnerabilities. Follow the private reporting process in [SECURITY.md](SECURITY.md) via **GitHub Private Vulnerability Reporting**.
