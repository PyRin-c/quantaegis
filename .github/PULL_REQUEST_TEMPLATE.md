## Summary / Motivation

<!-- Describe what this PR changes and why. Link related issues (e.g., Closes #123). -->

## Documentation impact

<!-- Describe what changes for users and link the updated documentation. If the guides need no update, explain why in one sentence. -->

## Affected Layers & Components

- [ ] Layer 1 — Core Primitives (`quantaegis-core`, `sha3`, `ml-kem`, `ml-dsa`, `slh-dsa`)
- [ ] Layer 2 — Hybrids & Migration SDK (`quantaegis-hybrid`, `quantaegis-sdk`)
- [ ] Layer 3 — Multi-Language Bindings (`quantaegis-ffi`, `quantaegis-python`, `quantaegis-wasm`)
- [ ] Tooling / Verification (`xtask`, `fuzz`, test vectors)
- [ ] CI / Release / Supply Chain (`.github/workflows/`, `deny.toml`, SBOM)
- [ ] Documentation / Governance / Assets

## Cryptographic & Security Impact

<!-- Mark N/A for pure docs/chore PRs; explain every applicable item for code changes. -->

- [ ] **Layer 1 invariants preserved**: `#![no_std]`, `#![forbid(unsafe_code)]`, zero external runtime dependencies
- [ ] **Constant-time & division-free**: No secret-dependent branches, indexing, or divisions (`xtask asm-audit` passes; `dudect` / Valgrind `ctgrind` checked if secret paths changed)
- [ ] **Zeroization & redaction**: Secret intermediates are zeroized and redacted in `Debug` / errors (including WASM linear memory if applicable)
- [ ] **Specification traceability**: References exact FIPS / RFC / Internet-Draft revision and algorithm numbers
- [ ] **API / `hazmat` / ABI boundaries**: Caller-randomness APIs stay inside `hazmat`; breaking changes or `QUANTAEGIS_ABI_VERSION` impact documented below

> **Security / Compatibility Notes** (breaking changes, C ABI impact, `hazmat` changes, or `None`):
> - None

## Verification & Benchmarks

<!-- Paste exact commands run and observed results. For `perf/` PRs, include before/after benchmark numbers. -->

```text
# Example:
# cargo fmt --all -- --check
# cargo clippy --workspace --all-targets --locked -- -D warnings
# cargo test --workspace --all-targets --locked
# cargo run --release --locked -p xtask -- asm-audit
```

## Checklist

- [ ] PR title follows Conventional Commits (`<type>(<scope>): <summary>`)
- [ ] `cargo fmt`, `cargo clippy -D warnings`, and relevant test suites pass locally
- [ ] If dependencies changed: `cargo deny check` passes and `THIRD_PARTY_NOTICES.txt` is synced via `xtask sbom`
- [ ] [CHANGELOG.md](CHANGELOG.md) `[Unreleased]` updated (or N/A for internal-only changes)
