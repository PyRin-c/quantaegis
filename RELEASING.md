# Release & Versioning Policy

This document defines QuantAegis's versioning rules, multi-language synchronization policy, distribution roadmap, and release promotion gates.

> [!NOTE]
> QuantAegis is currently pre-`1.0.0` (`0.x`). An independent third-party cryptographic audit has not yet been completed — users should take this into account when evaluating or deploying pre-`1.0.0` releases. Verification evidence for each maturity stage is tracked in [SECURITY.md](SECURITY.md#maturity--production-readiness-status).

---

## 1. Versioning Strategy & Maturity Mapping

QuantAegis follows **Semantic Versioning 2.0.0** (SemVer) for Rust / WebAssembly and **PEP 440** for Python, tied directly to the security maturity stages in [SECURITY.md](SECURITY.md#maturity--production-readiness-status):

- **Pre-audit releases stay strictly below `1.0.0`** (`0.x.y`, including `a` / `b` / `rc` pre-releases). QuantAegis will **not** release `1.0.0` until an independent third-party cryptographic audit (Stage 4) is completed and all critical/high findings are resolved.
- Pre-release tags (`a`, `b`, `rc`) act as an explicit opt-in boundary on PyPI (installed only when passing `pip install --pre` or pinning an exact pre-release version).

| Maturity Stage | Rust / npm (SemVer) | Python / PyPI (PEP 440) | Git Tag | API & Compatibility Guarantee |
| :--- | :--- | :--- | :--- | :--- |
| **Stage 1–2** (`experimental` → `hardened`, pre-`1.0.0`) | `0.x.y`, `0.x.0-alpha.N`, `0.x.0-beta.N` | `0.x.y`, `0.x.0aN`, `0.x.0bN` | `v0.x.y`, `v0.x.0aN`, `v0.x.0bN` | Pre-`1.0.0` evaluation releases while Stage 2 hardening progresses (verified status tracked in [SECURITY.md](SECURITY.md#maturity--production-readiness-status)); breaking changes may occur on `0.x` minor bumps with migration notes in [CHANGELOG.md](CHANGELOG.md). |
| **Stage 3** (`pre-audit`) | `0.x.0-rc.N` / `1.0.0-rc.N` | `0.x.0rcN` / `1.0.0rcN` | `v1.0.0rcN` | Public API frozen; undergoing external security audit; only audit/bug fixes accepted. |
| **Stage 4** (`audited`) | `1.0.0`+ | `1.0.0`+ | `v1.0.0` | External cryptographic audit completed. Strict SemVer guarantees and security-patch backport policy begin. |

---

## 2. Multi-Language Lockstep Synchronization

All language manifests share a **single lockstep version** per release so that every Rust crate, Python wheel/sdist, WebAssembly bundle, C ABI build, and CycloneDX 1.5 SBOM traces back to the exact same cryptographic core and test-vector suite:

| Manifest | Format | Example (`alpha.0`) | Example (`beta.1`) | Example (`1.0.0`) |
| :--- | :--- | :--- | :--- | :--- |
| [`Cargo.toml`](Cargo.toml) (`[workspace.package].version`) | SemVer 2.0 | `0.1.0-alpha.0` | `0.2.0-beta.1` | `1.0.0` |
| [`wasm/package.json`](wasm/package.json) (`version`) | SemVer 2.0 | `0.1.0-alpha.0` | `0.2.0-beta.1` | `1.0.0` |
| [`pyproject.toml`](pyproject.toml) (`[project].version`) | PEP 440 | `0.1.0a0` | `0.2.0b1` | `1.0.0` |
| Git release tag | `v` + PEP 440 | `v0.1.0a0` | `v0.2.0b1` | `v1.0.0` |

### C ABI Version (`QUANTAEGIS_ABI_VERSION`)

- [`QUANTAEGIS_ABI_VERSION`](crates/quantaegis-ffi/include/quantaegis.h) tracks compatibility of the published `libquantaegis_ffi` ABI independently of the package version.
- Increment it when an already-published symbol is removed or renamed, or when its calling convention, signature, public layout, required buffer size, buffer contract, or status semantics change incompatibly. Change both the header constant and the Rust constant returned by `quantaegis_abi_version()`. Update the smoke test and document the migration in the changelog.
- Keep the ABI version for compatible fixes and additive symbols. Applications that need an added symbol can check for it or require the package version that introduced it.
- Wasm has its own ABI version. For an incompatible Wasm change, update the raw version export and the ESM loader's expected version together.

### Automated Verification
- Both [`.github/workflows/ci.yml`](.github/workflows/ci.yml) and [`.github/workflows/release.yml`](.github/workflows/release.yml) automatically verify that:
  1. `Cargo.toml`, every internal `quantaegis-*` dependency version in `crates/*/Cargo.toml`, and `wasm/package.json` declare the exact same SemVer string (`X.Y.Z` or `X.Y.Z-{alpha,beta,rc}.N`).
  2. `pyproject.toml` declares the exact PEP 440 equivalent (`X.Y.Z`, `X.Y.ZaN`, `X.Y.ZbN`, or `X.Y.ZrcN`).
  3. On `v*` tag pushes, the tag version matches `pyproject.toml` verbatim.

---

## 3. Phased Distribution Roadmap

Distribution channels expand incrementally as each ecosystem's packaging and verification pipeline matures:

- **Phase A (Active)**:
  - **PyPI / TestPyPI (`quantaegis`)**: Automated OIDC Trusted Publishing with PEP 740 attestations via [`.github/workflows/release.yml`](.github/workflows/release.yml) covering `manylinux` (`x86_64`, `aarch64`), `musllinux` (`x86_64`, `aarch64`), `macOS` (`x86_64`, `aarch64`), `Windows` (`x64`, `aarch64`), `cp310-abi3`, `3.14t`, `3.15t` (`abi3t`), `PyPy 3.11`, and source distribution (`sdist`).
  - **GitHub Releases**: Publishes all verified wheels, `sdist`, per-artifact CycloneDX 1.5 SBOMs (`artifacts/*.cdx.json`), consolidated `quantaegis-release-artifacts.cdx.json`, workspace `quantaegis-workspace.cdx.json`, `THIRD_PARTY_NOTICES.txt`, `SHA256SUMS.txt`, and `SHA3-256SUMS.txt`.
- **Phase B (Ready for registry setup)**:
  - **crates.io**: CI runs a joint dry run and `cargo-semver-checks` for seven crates. Cargo publishes `quantaegis-core` and then `quantaegis-sha3`. ML-KEM, ML-DSA and SLH-DSA follow SHA-3. Hybrid follows ML-KEM and ML-DSA, and the SDK follows hybrid and SLH-DSA.
  - The DRBG, FIPS, FIPS cdylib, C ABI, Python and Wasm workspace crates have `publish = false`.
- **Phase C (Packaging and verification configured)**:
  - **npm (`@quantaegis/wasm`)**: CI packs the wrapper, declarations, Wasm binary, license and third-party notices. Node.js tests run from a clean installation of the resulting tarball. A protected tag job stages that same tarball with npm provenance.
  - **Standalone C ABI archives**: The first release targets Ubuntu 24.04 x86_64 and macOS arm64 with tarballs and Windows x64 MSVC with a ZIP. Each archive contains the shared library, `quantaegis.h`, a C11 example and license notices. The Windows archive includes the DLL import library. CI extracts each archive, compiles the example, and checks the runtime version and ABI. The GitHub Release includes the archives, npm tarball, corresponding SBOMs and both checksum files.

### Local distribution checks

Run from the repository root. Use Bash (Git Bash on Windows), Cargo 1.93.1 for the checks below, and `cargo-semver-checks` 0.51.0. The workspace MSRV is 1.88.

```bash
git fetch --tags
rustup toolchain install 1.93.1
cargo +1.93.1 install --locked cargo-semver-checks --version 0.51.0
RUSTUP_TOOLCHAIN=1.93.1 bash .github/scripts/release-crates.sh dry-run
RUSTUP_TOOLCHAIN=1.93.1 bash .github/scripts/release-crates.sh semver
rustup target add wasm32-unknown-unknown
python .github/scripts/package-release.py wasm dist
python .github/scripts/package-release.py ffi dist x86_64-unknown-linux-gnu
```

Pass `--allow-dirty` to `dry-run` when checking worktree changes. Cargo verifies all seven normalized packages together using a temporary registry for unpublished internal dependencies. Repository-wide vector tests run in CI from the source tree. The affected test sources stay in the repository alongside their fixtures.

SemVer checks enable all crate features and compare with the newest reachable stable `vX.Y.Z` tag, starting at `v0.1.0`. Tagged CI runs exclude their own tag. The check uses Cargo's pre-1.0 compatibility rules. For an incompatible `0.x` minor release, bump the lockstep version and document the migration in the changelog.

Phase C packaging uses Python 3.12+ and the Wasm check uses Node.js 20+. On Apple Silicon pass `aarch64-apple-darwin` in the C ABI command. In an x64 Visual Studio Developer Command Prompt pass `x86_64-pc-windows-msvc`. Install the Rust target and native C compiler for the selected build.

### Registry bootstrap and owner controls

The candidate for the first crates.io, npm and standalone C ABI release is lockstep version `0.1.1` (tag `v0.1.1`). Prepare the version bump using the [pre-release checklist](#pre-release-checklist) and complete Gates 1 and 2 before promotion.

| Channel | First release | Subsequent releases |
| :--- | :--- | :--- |
| crates.io | The owner publishes the seven crates from the approved clean tag after its release checks pass. Set `CARGO_REGISTRY_TOKEN` locally to a short-lived crates.io token scoped to the seven names with `publish-new`, then run `bash .github/scripts/release-crates.sh publish`. Revoke the token after bootstrap. | Configure [Trusted Publishing](https://crates.io/docs/trusted-publishing) for each crate with repository `PyRin-c/quantaegis`, workflow `release.yml`, and environment `crates-io`. Create the GitHub environment with required reviewers and release-tag restrictions, then set repository variable `PUBLISH_CRATES_IO=true`. The workflow exchanges OIDC for a short-lived registry token. |
| npm | Confirm publish rights for `@quantaegis`. Create the protected `npm` GitHub environment with required reviewers and release-tag restrictions. Add a short-lived, scoped npm stage-only token with access to create the package as environment secret `NPM_BOOTSTRAP_TOKEN`. Set repository variable `PUBLISH_NPM=true` to stage on a release tag. Review the tarball and provenance on npm and approve the stage with 2FA. | Configure the [npm trusted publisher](https://docs.npmjs.com/trusted-publishers/) for `PyRin-c/quantaegis`, `release.yml` and environment `npm`, with permission to stage. Revoke the bootstrap token and delete the environment secret. Approve each [staged release](https://docs.npmjs.com/staged-publishing/) with 2FA. Stable releases use `latest` and prereleases use `next`. |

Cargo publishes incrementally. After a partial upload, check crates.io for the exact versions and let the index catch up. Then run `cargo publish --locked --registry crates-io` with one `-p` flag per remaining crate from the same tagged checkout and with credentials authorized for those packages. If npm reports a stage already exists, inspect and approve that stage through npm.

---

## 4. Draft-Standard Compatibility Policy

QuantAegis distinguishes finalized standards from evolving Internet-Drafts:

- **Finalized standards**: NIST FIPS 202 / 203 / 204 / 205, RFC 5958, RFC 9881, RFC 9909, RFC 9935, RFC 10073 (`id-MLDSA65-Ed25519-SHA512`). Wire formats and KATs follow the published specifications strictly.
- **Internet-Drafts**. X-Wing currently implements `draft-connolly-cfrg-xwing-kem-11`. The wire ID `0x0201` is already stored in Agile KEM keys and `QAEN` v1 envelopes.
  - Before adopting the final RFC, verify key and ciphertext encodings, the combiner and derived shared secrets, and relevant OIDs and key containers. Keep `0x0201` if the RFC is interoperable with draft-11 for the data carried by that ID. Record the evidence and vector provenance.
  - If the formats or cryptographic behavior are incompatible, assign a new wire ID to the RFC and retain `0x0201` for reading draft-11 Agile keys and opening draft-11 envelopes. Use distinct raw APIs and C/Wasm symbols for incompatible formats. Document the steps for new issuance, re-encryption of archived data, and retirement of legacy keys in the changelog and migration guides.
  - Run the [archived v1 envelope test](crates/quantaegis-sdk/tests/rotation_and_envelope_v1.rs) as a release gate for the transition.

---

## 5. Release Promotion Procedure (3-Stage Gate)

Every release MUST pass through all three gates in order.

> [!IMPORTANT]
> **PyPI / TestPyPI Version Immutability**: Neither PyPI nor TestPyPI allows re-uploading a version string once published (even after deletion). If a post-upload issue occurs, bump to a new version (e.g., `0.1.0a1` or `0.1.0a0.post1`) before retrying.

### Pre-Release Checklist
1. Update versions in lockstep across `Cargo.toml`, internal `quantaegis-*` dependency versions in `crates/*/Cargo.toml`, `wasm/package.json`, and `pyproject.toml`, then refresh `Cargo.lock`, `fuzz/Cargo.lock`, and `tests/interop/rustcrypto/Cargo.lock` (so `--locked` CI, interop, and fuzz checks stay in sync).
2. Update [CHANGELOG.md](CHANGELOG.md) (move items from `[Unreleased]` under the new version heading with release date).
3. Regenerate and verify third-party notices & workspace SBOM:
   ```bash
   cargo run --locked --release -p xtask -- sbom
   git diff --exit-code THIRD_PARTY_NOTICES.txt
   ```
4. Confirm the latest `CI` run and `Scheduled Security Checks` (`dudect`, Valgrind `ctgrind`, extended fuzzing) are 100% GREEN on `main`.

### Gate 1 — Release Dry-Run (`publish_target=none`)
Trigger **Release** (`release.yml`) via GitHub Actions `workflow_dispatch` on `main` with `publish_target = none`:
- Passes the full `CI Quality Gate` (`full_native_kats: true`: static analysis/lint/`no_std`/rustdoc, MSRV 1.88, full Rust + C11 + `--release -- --ignored` KAT suites across Ubuntu, Windows `x86_64`, and macOS `arm64`, full Python PyO3 + C ABI + `mypy --strict`/`stubtest` coverage, WebAssembly, 4-target assembly audit/Go interop/SBOM/`cargo-deny`, and nightly libFuzzer smoke).
- Builds and smoke-tests all wheels (`manylinux`, `musllinux`, `macOS`, `Windows`) and `sdist`.
- Verifies the Rust packages, npm tarball and three standalone C ABI archives. The dry run leaves the verified bundle as a workflow artifact.
- Passes `twine check --strict` on Python files and generates per-artifact CycloneDX 1.5 SBOMs for all files. Each SBOM identifies the artifact and its binding crate in the workspace dependency inventory. The workflow verifies both `SHA256SUMS.txt` and `SHA3-256SUMS.txt` across the complete file set.
- Confirms the TestPyPI, PyPI, crates.io, npm and GitHub Release jobs are skipped.

### Gate 2 — TestPyPI Trial Publish (`publish_target=testpypi`)
Trigger **Release** (`release.yml`) via `workflow_dispatch` on `main` with `publish_target = testpypi`:
- Publishes all verified wheels + `sdist` to TestPyPI via OIDC (`testpypi` GitHub Environment).
- Verify installation in a clean virtual environment (add `--pre` only when testing an `a` / `b` / `rc` pre-release):
  ```bash
  python -m venv .venv-testpypi && .venv-testpypi/bin/python -m pip install -i https://test.pypi.org/simple/ "quantaegis==<version>"
  .venv-testpypi/bin/python -c "import quantaegis as qa; ek, dk = qa.MlKem768.keygen(); ct, ss1 = qa.MlKem768.encaps(ek); ss2 = qa.MlKem768.decaps(dk, ct); assert ss1 == ss2; print('OK', qa.__version__)"
  ```

### Gate 3 — Production PyPI & GitHub Release
Once Gate 2 is verified:
1. Create and push an annotated tag matching `pyproject.toml`:
   ```bash
   git tag -a "v<pep440-version>" -m "Release v<pep440-version>"
   git push origin "v<pep440-version>"
   ```
2. Approve the protected `pypi` GitHub Environment deployment review.
3. Approve the `crates-io` and `npm` environment deployments for channels enabled for this tag. Complete the applicable registry bootstrap steps. For npm, approve the staged version with 2FA.
4. Verify the PyPI package and PEP 740 attestations, the enabled registry versions and npm provenance, and the GitHub Release assets against both checksum files.
