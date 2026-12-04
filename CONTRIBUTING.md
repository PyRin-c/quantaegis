# Contributing Guidelines / コントリビューションガイドライン

Thank you for your interest in contributing to this project. Because this repository aims to grow from a clean, from-scratch conceptual implementation into a commercial-grade Post-Quantum Cryptography OSS in Rust, every contribution must prioritize **correctness, clarity, and security** over cleverness or premature optimization.

---

## 1. Core Engineering Principles / 開発の基本原則

### 1.1 Specification Fidelity (仕様準拠とトレーサビリティ)
* Every cryptographic algorithm and helper function MUST reference its exact source specification and algorithm number in Rustdoc comments (e.g., `FIPS 203, Section 7.1, Algorithm 19: ML-KEM.KeyGen()`).
* Variable names and mathematical notation in comments should stay faithful to the FIPS specification so auditors and learners can read the code alongside the standard.

### 1.2 Constant-Time Discipline (定数時間実装規約)
All code touching secret data (private keys, seeds, shared secrets, secret polynomials, rejection-sampling internals) MUST adhere to strict constant-time rules:
* **NO** secret-dependent branches (`if`, `match`, `while`, short-circuit `&&` / `||`).
* **NO** secret-dependent array indexing or lookup tables.
* **NO** secret-dependent integer division or modulo operators (`/` or `%`), which execute in variable time on many CPUs. Use Montgomery or Barrett reduction instead.
* **USE** constant-time primitives (`subtle::Choice`, `ConditionallySelectable`, bitwise masking) for selection and comparison (especially in ML-KEM's implicit rejection path).

### 1.3 Memory Safety & Hygiene (メモリ安全性とゼロ化)
* Core scalar crates MUST declare `#![forbid(unsafe_code)]`.
* Future hardware SIMD optimizations (AVX2, NEON, etc.) MUST live behind explicit feature flags / isolated modules, maintain a scalar fallback, and pass differential testing against the scalar reference implementation.
* All secret types MUST implement `Zeroize` / `ZeroizeOnDrop` and MUST NOT leak secret bytes via `Debug`, `Display`, or error formatting.
* Untrusted external inputs (public keys, ciphertexts, signatures, serialized blobs) MUST NEVER cause panics; return structured `Result<T, Error>` values instead.

### 1.4 `#![no_std]` First & Minimal Dependencies
* Layer 1 primitive crates MUST compile cleanly under `#![no_std]` without requiring `alloc` unless gated behind an explicit `alloc` feature.
* Do not add third-party dependencies to Layer 1 core crates without an architectural review documenting supply-chain and audit impact.

---

## 2. Language & Documentation Policy / ドキュメント言語方針

* **Top-level README**: Maintained in both English ([README.md](README.md)) and Japanese ([README.ja.md](README.ja.md)).
* **Design & Learning Docs (`docs/`)**: Primarily written in Japanese with exact English standard terminology and spec identifiers.
* **Rustdoc & Code Comments**: Written in clear English so generated API documentation is ready for global OSS publication (`docs.rs`).

---

## 3. Pull Request Verification Checklist / PRチェックリスト

Once Rust workspace crates are active (Phase 1+), every PR must pass:

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace` (including the known-answer test vectors; see SECURITY.md for their provenance)
- [ ] `#![no_std]` compilation check for all Layer 1 primitive crates
- [ ] Constant-time & zeroization review for any code touching secret data
- [ ] Documentation updated (`docs/`, Rustdoc, or `README*.md`) when public APIs or architecture change

---

## 4. Security Issues / セキュリティ上の問題を発見した場合

Do **not** open a public issue or PR for suspected cryptographic flaws or side-channel leaks. Follow the private reporting process in [SECURITY.md](SECURITY.md).
