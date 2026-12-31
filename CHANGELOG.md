# Changelog

All notable changes to **QuantAegis** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
(Rust / WebAssembly) and [PEP 440](https://peps.python.org/pep-0440/) (Python)
as defined in [RELEASING.md](RELEASING.md).

---

## [Unreleased]

---

## [0.4.0] — 2026-12-31

This release introduces the **QAEN v2** authenticated envelope format (one-shot and streaming) with O(1) `kid`-indexed keyrings, adds experimental one-shot IETF **HPKE Base** and standards-track multi-recipient **CMS `AuthEnvelopedData`** (`RFC 9629` / `RFC 9936`) adapters across Rust, Python, and WebAssembly with zero new crates in `Cargo.lock`, and expands `xtask asm-audit` with cross-crate Fat-LTO caller-side zeroization checks. Existing C ABI v1, Wasm ABI v2, QAEN v1 wire format, and public Rust/Python/Wasm APIs remain backwards-compatible.

### Added

- **Standards-track CMS `AuthEnvelopedData` + `KEMRecipientInfo` adapter for ML-KEM (`RFC 9629`, `RFC 9936`, `RFC 5083`, `RFC 5084`, `RFC 3394`)** across Rust (`quantaegis-sdk` opt-in `cms` feature, zero new crates in `Cargo.lock`), Python (`CmsAuthEnvelopedData`), and WebAssembly (`qa.Cms`):
  - Supports multi-recipient `ML-KEM-512` / `ML-KEM-768` / `ML-KEM-1024` with `HKDF-SHA256`, pure-Rust constant-time RFC 3394 `AES-128-KW` / `AES-256-KW`, `AES-128-GCM` / `AES-256-GCM`, both `subjectKeyIdentifier` and `issuerAndSerialNumber` recipient identifiers, optional `ukm`, optional RFC 5083 `authAttrs` AAD, strict canonical DER & `-----BEGIN CMS-----` PEM, and `SecurityPolicy` enforcement (blocking 128-bit symmetric suites under `CryptrecCategory3Plus`).
  - Verified against the verbatim official RFC 9936 Appendix C test vector (Rust, Python, and WASM), official RFC 3394 §4.1/§4.6 AES-KW vectors, and live bidirectional OpenSSL 4.1 `openssl cms` multi-recipient interoperability.
- **QAEN v2 streaming authenticated encryption (`FLAG_STREAM = 0x02`)** across Rust (`quantaegis-sdk`), Python (`quantaegis`), and WebAssembly (`@quantaegis/wasm`):
  - Wire format `H | C[32]` followed by sequential authenticated records `R_i (i:u32 | final:u8 | n:u32) | ct[n] | tag[16]` with per-record nonce `base_nonce XOR (0[8] || i_be)`, per-record AAD `H || C || T || R_i`, fixed `1 MiB` non-final records, mandatory single `final = 1` record (`0 <= n < 1 MiB`), default `4 GiB` / hard `64 GiB` total plaintext cap (`StreamOptions`), O(1) `KemKeyring::open_stream` support, and poison-on-error zeroization.
  - Rust: `EnvelopeStreamSealer`, `EnvelopeStreamOpener`, `StreamOptions`, `OpenStreamOutcome`, `Envelope::{inspect_stream_header, stream_prefix_len, stream_sealer*, stream_opener*}`, `KemKeyring::open_stream`.
  - Python: `EnvelopeStreamSealer`, `EnvelopeStreamOpener` (context managers + `KemKeyring.open_stream`) and `seal_stream_iter` / `open_stream_iter` iterator helpers.
  - JS/WASM: `Envelope.createStreamSealer`, `Envelope.createStreamOpener`, `ring.openStream`, `Envelope.streamPrefixLen`, `Envelope.inspectStreamHeader`, and Web Streams `Envelope.createSealTransformStream` / `Envelope.createOpenTransformStream`.
- **QAEN v2 one-shot envelope encryption & O(1) `kid`-indexed keyrings** across Rust (`quantaegis-sdk`), Python (`quantaegis`), and WebAssembly (`@quantaegis/wasm`):
  - Preserves frozen **QAEN v1** compatibility (pinned 4-KEM × 2-AEAD vectors and error precedence in `crates/quantaegis-sdk/tests/envelope_v1_freeze.rs`).
  - Adds **QAEN v2** (`Envelope::seal_v2*`, `Envelope::open_auto*`, `Envelope::inspect_detailed`, `Envelope::derive_kid*`, `KidMode::{Omit, Derived, Explicit}`, `EnvelopeOptions` enforcing version/AEAD/`kid`/size limits prior to allocation or decapsulation) with explicit recipient public-key binding (`P = SHA3-256("QAEN2/pk" || kem_be || raw_ek)`), transcript hash `T`, SHAKE256 labeled derivation, and constant-time 32-byte commitment tag `C` verified before AEAD decryption.
  - Extends `KemKeyring` with `try_add_with_kid` / `try_add_with_derived_kid` / `open_with_options`, duplicate `(kem, kid)` rejection, cached recipient `pk_hash`, and strict average-O(1) single-key lookup (no linear-scan fallback on unknown or mismatched `kid`); adds `version()` and `has_kid()` to `OpenOutcome` without exposing raw `kid` bytes in telemetry. Adds indexed WASM `Envelope.createKeyring()` handles with explicit `close()` linear-memory zeroization.
- **Experimental IETF HPKE Base one-shot (`HpkeBase`)** conforming to `RFC 9180` (`mode_base = 0x00`, `seq = 0`), `draft-ietf-hpke-pq-05`, and `draft-connolly-cfrg-xwing-kem-11` for `ML-KEM-768 / HKDF-SHA256 / AES-256-GCM` (`0x0041 / 0x0001 / 0x0002`) and `MLKEM768-X25519 / HKDF-SHA256 / AES-256-GCM` (`0x647A / 0x0001 / 0x0002`): opt-in `hpke` Cargo feature in `quantaegis-sdk` (zero new crates added to `Cargo.lock`; reuses locked `sha2`), exposed in Python (`HpkeBase`) and JS/WASM (`qa.HpkeBase`), verified bidirectionally against Go 1.27.4 stdlib `crypto/hpke` (`tests/interop/go_hpke_interop.go` and `crates/quantaegis-sdk/tests/hpke_base.rs`).
- Extended `xtask asm-audit` (`xtask/src/asm_audit/caller_zeroize.rs`) with pre-link cross-crate Fat-LTO (`-C lto=fat -C codegen-units=1`, `opt-level = 3`) caller-side zeroization verification while preserving `#![forbid(unsafe_code)]` across Layer 1 and Layer 2: audits a `#![no_std]` probe on all four CI targets (`x86_64`, `aarch64`, `wasm32`, `thumbv7em`) checking normal and early-return error paths on two branching probes, exact call-length arguments (`len=32`), transitive `zeroize_*` reachability, and a negative plain-`fill(0)` control, plus pre-link Fat-LTO assemblies of `quantaegis-ffi` (`staticlib` on `x86_64`/`aarch64`) and `quantaegis-wasm` (`cdylib` on `wasm32`) with validated per-target audit output directories. Updated [SECURITY.md](SECURITY.md) and bilingual verification guides (`docs/{en,ja}/verification.md`).

### Changed

- Updated `README.md`, `README.ja.md`, and bilingual architecture/Python guides (`docs/{en,ja}/architecture.md`, `docs/{en,ja}/python.md`) to reflect `quantaegis-wasm`'s dependency on `quantaegis-sdk` (`QAEN` v1 `Envelope` / `AgileKem` / `SecurityPolicy`), the `0.3.1` Wasm binary size (`~395 KiB` / `404,221 B`), per-language binding scope, and the Python PKCS#8 seed-export workflow.
- Improved Python `InvalidKeyError` diagnostics on `ml_kem_seed_to_pkcs8_{pem,der}` and `ml_dsa_seed_to_pkcs8_{pem,der}` to explain the seed-only requirement when an expanded private key from `keygen()` is passed.

---

## [0.3.1] — 2026-12-27

This release reduces buffer copies, temporary heap allocations and stack usage across the primitives, SDK, FIPS module and language bindings while keeping the C ABI v1, Wasm ABI v2, QAEN v1 wire format and existing public Rust APIs backwards-compatible. It also adds the standalone `quantaegis-migrate` CLI toolkit under [`tools/migrate/`](https://github.com/PyRin-c/quantaegis/tree/v0.3.1/tools/migrate) for source-tree migration workflows.

### Added

- The [Rust SDK](docs/en/sdk.md) can verify a borrowed `AgileSignatureRef` with a single key or a keyring, including metadata checks. KEM keys now support `parse_wire_bytes` and `checked_wire_header`. The new `wire_header` methods let callers write headers and payloads separately.
- [ML-KEM](docs/en/ml-kem.md) adds `EncapsulationKeyRef`, key validation without retaining a copy, and `decaps_bytes_into` and `decaps_ciphertext_into` for caller-owned outputs. The deterministic `keygen_internal_into` and `encaps_internal_into` variants require `hazmat`. [X-Wing](docs/en/x-wing.md) adds key validation and `XWing::decaps_bytes` for borrowed ciphertext.
- [ML-DSA](docs/en/ml-dsa.md) adds `from_seed_into`, `mu_hasher_from_bytes`, `sign_deterministic_into`, `verify_bytes`, and `verify_encoded`. [ML-DSA-65 + Ed25519](docs/en/composite.md) also supports `verify_encoded` for borrowed public keys and signatures.
- The workspace FIPS module adds callbacks for ML-KEM key generation and encapsulation and ML-DSA key generation. The new `ml_dsa_sign_staged` and [`slh_dsa_sign_staged`](docs/en/slh-dsa.md) methods accept preallocated signature storage.
- Standalone pure-Rust crypto migration toolkit CLI ([`tools/migrate/`](tools/migrate/README.md), `quantaegis-migrate`, independent Cargo workspace outside the root workspace, `#![forbid(unsafe_code)]`, zero OpenSSL, `deny.toml`-compliant) unifying Discover, Inventory, Rehearse, and Migrate workflows:
  - `cert-check`: offline X.509 v3 PEM/DER chain parser & auditor covering Chrome 164 / Edge 2027-03-15 ECDSA P-256 CA deprecation (distinguishing CA vs leaf keys and failing closed as `UNKNOWN` on unresolved off-wire roots unless resolved via `--root-store`), CNSA 1.0/2.0, NIST IR 8547, and CRYPTREC, rejecting private-key PEM blocks immediately.
  - `tls-probe`: pure-Rust TLS 1.3 handshake prober using `quantaegis-ml-kem` (`ML-KEM-768`) + `x25519-dalek` for live `X25519MLKEM768` (`0x11EC`) key exchange, encrypted `Certificate` flight decryption, secondary HRR PQC group probing (`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519Kyber768Draft00`), TLS 1.2 plaintext fallback, bounded batch concurrency, and `--deny-private-ip` SSRF guard.
  - `scan`: offline static repository scanner covering X.509 certs, SPKI/OpenSSH public keys, Nginx/Apache/Envoy/HAProxy/OpenSSL/YAML TLS configs, Python/Rust/Go/JS/TS classical crypto usage, dependency manifests, and repo private-key boundary exposure (emitting constant non-secret diagnostics without decoding or echoing key material).
  - `rehearse` & `migrate`: offline SDK `SecurityPolicy` transition dry-run emitting `quantaegis-usage-v1` JSON directly compatible with `tools/cbom/cbom.py`, plus safe no-clobber (`create_new`) `QAEN` v1 envelope inspection and `KemKeyring`-backed re-encryption (`ML-KEM-768` → `X-Wing`).
  - Table, versioned JSON (`quantaegis-cert-audit-v1`, `quantaegis-scan-v1`), OASIS SARIF 2.1.0, and OWASP CycloneDX 1.7 CBOM (`certificate`, `algorithm`, `protocol` assets using non-deprecated 1.7.2 schema fields) exporters, bilingual READMEs, updated user guides, and dedicated 3-OS CI workflow (`.github/workflows/migrate-tool.yml`).

### Changed

- [`Shake128::finalize_xof_into` and `Shake256::finalize_xof_into`](docs/en/rust.md) now clear the internal sponge state after writing the output so the next `update` starts a new message. Use the reader returned by `finalize_xof` to continue squeezing the same stream.

### Fixed

- FIPS hash and SHAKE routines now zeroize hash intermediates and stream SHAKE output only after module state checks succeed.
- Python RFC 9935 / 9881 / 9909 DER/PEM codecs now validate the algorithm family before checking key lengths.
- The Wasm wrapper passes a non-null sentinel pointer for empty required `Uint8Array` inputs.

---

## [0.3.0] — 2026-12-12

This release adds tools for rehearsing a policy change and checking interoperability. Run the examples and CBOM tool from the [source tree](https://github.com/PyRin-c/quantaegis/tree/v0.3.0) with disposable data. Installing a library package does not install these commands. Some standalone examples pin published 0.2.0 dependencies for reproducibility.

The public library APIs, C ABI v1, Wasm ABI v2 and QAEN v1 wire format are unchanged.

### Added

- Standalone [Rust vault CLI](examples/rust-vault-cli/README.md) for signed small files. It verifies an inner composite signature and the expected record ID before writing plaintext or migrating a signed ML-KEM-768 envelope to X-Wing. Windows, macOS and Linux CI test both the pinned crates.io release and the checkout SDK.
- Standalone Python (`quantaegis` + stdlib) RFC 9964 pure `ML-DSA-65` service-to-service backchannel JWT, zero-downtime key rotation, and BFF 4 KB cookie boundary example in `examples/pqc-jwt-backchannel/`: separates Layer 1 pure RFC 9964 JWS verification (verified verbatim against RFC 9964 Appendix A.1 Figure 4 and 1-byte tamper checks) from a strict Layer 2 RFC 8725 / RFC 7797 backchannel JWT verifier (`typ: "quantaegis-backchannel+jwt"`, unpadded canonical Base64url, duplicate JSON key, `NaN`/`Infinity`, and non-finite number rejection across headers/claims/JWKs, `b64`/`crit`/`jku`/`jwk`/`x5u` rejection, pre-lookup string validation on `(iss, kid)` into a fixed local trust table resolving a single unique key, consistent `SecurityPolicy` enforcement across direct and `AgileSignature` paths, and post-signature claim verification rejecting explicit `nbf: null`), demonstrates 3-stage key rotation across the `max_lifetime + clock_skew + cache_ttl` wait window distinguishing retired `kid` (`UnknownKeyError`) from expiration (`TokenExpiredError`) at the same timestamp, measures same-fixture ASCII byte lengths against the RFC 6265 §6.1 4,096-byte user-agent interoperability baseline (showing opaque 98 B `__Host-session` cookies vs 4,821 B ML-DSA-65 JWT cookies), includes conditional bidirectional Node.js `>= 24.6` interop tests, hash-pinned `requirements.txt` (`quantaegis==0.2.0`), Dependabot registration, bilingual guides, and conditional `python-ubuntu` CI smoke + `mypy --strict` execution against the local checkout wheel.
- Cross-language C11 <-> Python quickstart in `examples/c11-ffi-quickstart/` built against the packaged `quantaegis-ffi` release archive (`quantaegis.h` + shared library + Windows import library) with zero external C dependencies: Flow 1 demonstrates Python `MlDsa65Ed25519` canonical binary manifest (`QAMG` v1) signing and strict 5-stage C11 verification (pre-verification manifest/payload read caps, pinned-key composite verification, bounded canonical parsing with trailing-byte rejection, exact `product`/`version` matching, and one-shot `quantaegis_sha3_256` payload verification); Flow 2 demonstrates C11 `X-Wing` keygen -> Python `XWing.encaps` -> C11 `decaps` with `quantaegis_zeroize` cleanup, implicit-rejection testing, and invalid-length checks. Verified across Linux, macOS, and Windows in CI's `c-abi-archives` job against the real packaged C ABI archives and freshly built checkout Python wheel, with bilingual guides and a hash-locked `requirements.txt` (`quantaegis==0.2.0`).
- Standalone Python + OpenSSL 3.5 LTS ML-DSA-65 X.509 PKI interoperability example in `examples/openssl-x509-interop/` covering separate 32-byte OS CSPRNG seeds (`MlDsa65.from_seed` + `ml_dsa_seed_to_pkcs8_pem`), local CA / CSR / leaf issuance with a dedicated `openssl.cnf` (`-provider default`, `-copy_extensions none`), strict trust-anchor chain verification (`-x509_strict`), RFC 9881 SPKI extraction (`ml_dsa_public_from_spki_pem`), domain-separated application-layer signing, automated positive and negative tests, hash-pinned `requirements.txt` (`quantaegis==0.2.0`), and `hardening` CI smoke execution on `ubuntu-26.04`.
- Standalone [offline signature verifier](examples/external-key-interop/README.md) for pinned ML-DSA-65 SPKI DER/PEM and detached signatures. Python and OpenSSL 3.5+ tests cover Pure signing, external μ and ML-KEM-768 in both directions while each peer retains its private keys.
- Bilingual `Examples by use case` guide chapter (`docs/en/examples.md` and `docs/ja/examples.md`) linked from `SUMMARY.md`, `index.md`, and the top-level `README{,.ja}.md`.
- [Offline usage comparison and CycloneDX 1.7 CBOM export](tools/cbom/README.md) for migration reports. Current and candidate inventories include only verified, policy-allowed algorithm observations.
- Standalone [offline migration check](examples/migration-check/README.md) for comparing two SDK policies on disposable vault and QAEN v1 records, with aggregate usage JSON and Rust, Python and Wasm regression checks.

### Changed

- The [Web/Wasm and FastAPI demo](examples/web-wasm-fastapi/README.md) now uses the published 0.2.0 Python and npm packages by default and exercises native Wasm envelopes.
- Timing checks interleave randomized pairs of samples. Valgrind taint checks now cover X-Wing encapsulation with an all-zero X25519 peer point.
- Updated `getrandom` to 0.4.4, the RustCrypto `ml-kem` test dependency to 0.3.7, and pinned CI and fuzzing dependencies.
- Separated the PyPI `sdist` `examples/` exclusion check in `.github/workflows/ci.yml` (`python-ubuntu`) into an independent always-running step.

### Fixed

- The macOS arm64 C archive now uses `@rpath/libquantaegis_ffi.dylib` as its install name. Packaging checks the extracted example's link target so it can run away from the build directory.

---

## [0.2.0] — 2026-12-07

### Added

- **Native `@quantaegis/wasm` `QAEN` v1 `Envelope`, `AgileKem`, and `SecurityPolicy` (Wasm ABI v2)**: `crates/quantaegis-wasm`, `wasm/quantaegis.mjs`, and `wasm/quantaegis.d.ts` now expose synchronous native `Envelope` (`generateKeypair`, `seal`, `open`, `openWithKeyring`, `inspect` supporting both `AES-256-GCM` and `ChaCha20-Poly1305`), `AgileKem` (`QAPK`/`QASK` key generation, encapsulation, decapsulation, inspection, and raw conversion), `SecurityPolicy`, standalone KEM validation (`validateEk` on ML-KEM/X-Wing and `validateDk` on ML-KEM), and `Response` / `Promise<Response>` loading in `initQuantAegisWasm` with streaming instantiation and `arrayBuffer()` fallback. All secret-handling paths use `freeSecret` + 128 KiB shadow-stack scrubbing, verified by 0-byte linear-memory residue regression tests and archived `QAEN` v1 compatibility tests.
- **Indexed, attempt-bounded keyrings (`KemKeyring`, `SignatureKeyring`)**: Added structured keyring types in Rust (`quantaegis-sdk`) and Python (`quantaegis`) partitioned by algorithm wire ID with configurable `max_attempts_per_algorithm` (default: 64), match metadata (`open_with_metadata` / `verify_with_metadata`), and diagnostic skipping of structurally valid unknown-algorithm wire frames (`add_wire_bytes_ignoring_unknown` / `ignore_unknown_algorithm=True`). `Envelope.open_with_keyring` and `AgileSignature.verify_with_keyring` also accept `ignore_unknown_algorithms=True` and enforce the default attempt cap.
- `quantaegis-sdk` adds `os-rng` (enabled by default) and `*_with_rng` methods (`AgileKeyPair::generate_with_rng`, `AgilePublicKey::encaps_with_rng`, `Envelope::seal_with_rng`, `AgileSigningKeyPair::generate_with_rng`, `AgileSigningKey::sign_with_rng`) plus `KemAlgorithm` / `AeadAlgorithm` length accessors, enabling `wasm32-unknown-unknown` builds without `getrandom`.
- Python raw import and export for Agile signature keys and signatures, raw KEM key export, and `MlDsa65Ed25519.SEED_LEN`. The Rust SDK adds `AgileSignature::from_raw` and `AgileSignature::wire_algorithm`.
- Zero-bundler Browser WebAssembly (`@quantaegis/wasm`) <-> Python FastAPI (`quantaegis`) mini-app demo in `examples/web-wasm-fastapi/` demonstrating `QAEN` v1 hybrid encryption (preferring native `qa.Envelope` + `qa.AgileKem` on `0.2.0` / `QUANTAEGIS_DEMO_LOCAL=1` with WebCrypto `AES-256-GCM` fallback for published `0.1.1`), u32-BE length-prefixed `MLDSA65-Ed25519-SHA512` signatures, live `SecurityPolicy` cutover (`CRYPTREC_CATEGORY3_PLUS` -> `HYBRID_REQUIRED`), strict CSP/Same-Origin/admin guards, isolated 32-byte WASM linear-memory pattern probing, automated Python + Node.js E2E CI smoke tests, and a dedicated `.github/ISSUE_TEMPLATE/demo_feedback.yml` issue template.

### Changed

- **BREAKING (v0.2.0 API)**:
  - **Extensible enums and `EnvelopeHeader` accessors (W01)**: Marked `KemAlgorithm`, `AeadAlgorithm`, `SignatureAlgorithm`, `SecurityPolicy`, and `quantaegis_ffi::PqcStatus` as `#[non_exhaustive]` (`quantaegis_core::Error` was already `#[non_exhaustive]`). Made `EnvelopeHeader` fields private and `#[non_exhaustive]`, exposing `version()`, `kem()`, `aead()`, and `kem_ct_len()` accessors. *Migration*: add wildcard arms (`_ => ...`) to external `match` expressions on these enums and replace `hdr.kem` / `hdr.aead` / `hdr.kem_ct_len` field access with method calls. (`AgileKeyPair` and `AgileSigningKeyPair` keep public fields.)
  - **Separated error contracts across all four languages (E01)**: Added `Error::UnsupportedAlgorithm`, `Error::UnsupportedVersion`, `Error::AuthenticationFailed`, and `Error::EncryptionFailed` to `quantaegis-core`. Unknown wire IDs, unknown/unsupported RFC 9935/9881/9909 OIDs, and non-ML-DSA `from_seed` now return `UnsupportedAlgorithm` (`UnsupportedAlgorithmError` in Python, code `-12` in WASM); unsupported wire versions return `UnsupportedVersion` (`DecryptionError`/`InvalidKeyError`/`VerificationError` in Python, code `-13` in WASM); AEAD tag/AAD verification failures and keyring decryption exhaustion return `AuthenticationFailed` (`DecryptionError` in Python, code `-14` in WASM); and `Envelope::seal` encryption failures return `EncryptionFailed` (`QuantAegisError` in Python, code `-15` in WASM). *Migration*: update matches on `Error::InvalidCiphertext` for AEAD decryption failures to `Error::AuthenticationFailed`, and catch `UnsupportedAlgorithmError` for unknown OIDs or wire IDs in Python.
  - **Unified policy validation order (FN-2 / FN-4)**: `AgileVerifyingKey::verify`, `AgileVerifyingKey::verify_with_keyring`, `Envelope::open`, and `Envelope::open_with_keyring` (across Rust, Python, and WASM) now validate the incoming signature/envelope algorithm against `policy` before checking the single key's policy and algorithm match.
  - **Policy-linked defaults in Python (A02)**: `AgileSignature.generate_keypair`, `Envelope.generate_keypair`, and `AgileKem.generate_keypair` now default `algorithm=None` to `policy.default_signature()` / `policy.default_kem()` (so `AgileSignature.generate_keypair(policy=SecurityPolicy.HYBRID_REQUIRED)` generates `MLDSA65-Ed25519-SHA512` instead of failing on `"ml-dsa-65"`, while explicitly passing a forbidden algorithm still raises `PolicyViolationError`).
  - **Wasm ABI v2**: Bumped `quantaegis_wasm_abi_version()` and `wasm/quantaegis.mjs` expected ABI version from `1` to `2` to cover native `Envelope`/`AgileKem`/`validateEk`/`validateDk` exports and extended status codes `-11..-15`.
- SDK policies explicitly enumerate the algorithms they admit. Existing policy decisions, defaults and wire IDs are preserved.
- Documented the compatibility rules for X-Wing draft-11 wire ID `0x0201` and the published C ABI.

### Fixed

- C ABI v1 writes to caller-owned output buffers without assuming initialization. Regression tests cover write-only output, overlapping hash input and output, and zeroization after a failed call.
- Wasm validates the module ABI at initialization and checks SHAKE256 lengths before allocating. The raw hash exports distinguish null pointers from invalid lengths, and the ESM wrapper wipes SHA-3 and SHAKE input and output buffers and scrubs the shadow stack.
- Envelope key and nonce intermediates use drop guards. Python wipes temporary SHAKE output and reports `MemoryError` when allocating result bytes for envelope seal or open fails.
- DER reads and writes use the same canonical length forms through three length octets. PEM decoding bounds its allocations by that DER limit while accepting the existing whitespace rules.

---

## [0.1.1] — 2026-12-07

### Added

- Rust ML-DSA-44/65/87 signing with caller-owned workspace via `SigningKey::sign_into_with_workspace`. It expands the public matrix once per signature and reuses it across attempts without requiring an allocator in the crate.
- English and Japanese guides for migrating from classical cryptography, with runnable RSA-OAEP/AES-GCM to X-Wing examples covering storage format selection and conditional SQLite updates.
- Required CI interoperability checks with OpenSSL and RustCrypto for SPKI/PKCS#8 DER and PEM key exchange, with additional SLH-DSA-SHAKE and raw X-Wing coverage. An opt-in Bouncy Castle check verifies RFC 10073 composite signatures locally.
- crates.io packaging and public API compatibility checks for seven Rust crates, a verified `@quantaegis/wasm` tarball, and standalone C ABI archives for Linux x86_64, macOS arm64 and Windows x64 with per-artifact SBOMs and checksums.

---

## [0.1.0] — 2026-12-05

> **Pre-`1.0.0` notice**: An independent third-party cryptographic audit has not yet been completed; please take this into account before deploying in production. See [SECURITY.md](SECURITY.md#maturity--production-readiness-status) for the current maturity stage and verification evidence.

### Added
- A bilingual ML-KEM sequence diagram showing key generation, encapsulation, and decapsulation alongside the public key and ciphertext in transit and the shared secret held by each party.
- Bilingual diagrams for the other eleven algorithm explanations show how keys, signatures, authentication tags, digests, and pseudorandom bytes are computed.
- English and Japanese SDK guides with runnable examples for migrating stored envelopes to X-Wing, rotating release signing keys, and importing recipient keys from SPKI PEM.
- `quantaegis-fips-cdylib` (`libquantaegis_fips.so`, zero external crates, zero `hazmat`, zero OpenSSL/TLS) and `xtask fips-seal` / `xtask fips-verify`: Linux `x86_64` LP64 GNU FIPS 140-3 Level 1 shared-library cryptographic boundary featuring an embedded 64-byte `.quantaegis_fips_hmac` integrity seal (`read_volatile` + pure-Rust ELF64 sealer/verifier enforcing single RO non-executable blob mapping, `BIND_NOW`, `DF_1_NODELETE`, exact 26-symbol `.dynsym` allowlist, bare-SONAME `DT_NEEDED` allowlist, and zero overlapping relocations), deadlock-free & fault-safe runtime ELF integrity verifier (`OnceLock` outside `MODULE`, `SYS_process_vm_readv` live memory verification, `PT_GNU_RELRO` read-only VMA check, verified `procfs` byte-level `/proc/self/maps` validation, `O_NOFOLLOW | O_NONBLOCK` + `SYS_statx` TOCTOU/timestamp/pinned-identity re-checks), Linux `AF_ALG` (`drbg_nopr_hmac_sha256` with mandatory `ALG_SET_KEY` zero-length reset and persistent single-parent session) IG D.U Case 4 parent RBGC adapter plus opt-in non-submission `dev-os-getrandom` CI profile (`approved_mode = 0`), dual `MADV_WIPEONFORK` + PID pre-lock `fork()` guard, non-cancellable direct Linux syscalls, 26-symbol C11 ABI (`include/quantaegis_fips.h`) with initialized staging buffers and lossless 64-bit handle generations, C11 compliance/tamper/contended-fork/128 KiB stack harness (`examples/fips_compliance.c`), and dual-lane Linux CI verification (Phase 4 on-target FIPS-kernel probe and CST lab validation remain explicit certification gates).
- `quantaegis-fips` crate (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external dependencies, zero `hazmat`): cryptographic module core targeting FIPS 140-3 Level 1 (for the Phase 3 Linux `x86_64` `.so` singleton boundary) featuring a fail-closed FSM (`Uninitialized` / `PreOpSelfTest` / `OperationalApproved` / `Zeroized` / per-instance irreversible `ErrorState` with `#![no_std]` unwind guards), instance-bound generation-checked opaque SSP `HandleTable` with scoped single-use ephemeral ML-KEM consumption (`SP 800-227 §4.2`), CMVP IG D.U Case 4 non-root `HMAC_DRBG(SHA-256)` bridge (heap-boxed in-place 48 B init / 32 B reseed at 256-bit security strength), `hazmat`-free on-demand and exhaustive PQC CAST engine covering all 12 parameter sets (including ML-KEM implicit rejection and ML-DSA Stage 1/Stage 2 + `ML-DSA-44` `||ct0||_inf >= gamma2` rejection branches, verified on a 128 KiB thread stack in release builds), mandatory PCTs (ML-KEM `Encaps -> Decaps`, ML-DSA `Sign -> Verify`, SLH-DSA IG 10.3.A `PK.seed`), two-step plaintext shared-secret output commit (`IG D.S Scenario 1` / `IG 9.5.A`), crate-enforced operation-count periodic self-tests (in addition to on-demand `perform_self_test` for `CMVP IG 10.3.E`), and approved services for `SHA-256` (FIPS 180-4), `HMAC-SHA-256` KeyGen/MAC/Verify (FIPS 198-1), `SHA3-256`/`SHA3-512`/`SHAKE128`/`SHAKE256` (FIPS 202), `ML-KEM-512/768/1024` (FIPS 203 / SP 800-227), `ML-DSA-44/65/87` (FIPS 204), and all six `SLH-DSA-SHAKE` parameter sets (FIPS 205), plus additive Layer 1 in-place helpers (`keygen_into`, `encaps_into`, `decaps_into`, `sign_into`, `DecapsulationKey::validate`, `Sha3_512::digest_chunks_into`, `Shake128::finalize_xof_into`, `Shake256::finalize_xof_into`, `ct_select_array_into`) writing keys, signatures, shared secrets, and XOF sponges directly in place.
- Japanese and English web guides with tested encryption and signature examples, language-specific search, and API references built from the same checkout.
- Twelve worked explanations of the cryptographic algorithms in both languages, plus English translations of the algorithm usage guides, foundations, architecture, and verification chapters.
- Layer 1 `quantaegis-drbg` crate (`#![no_std]`, `#![forbid(unsafe_code)]`, zero external dependencies): from-scratch NIST FIPS 180-4 `SHA-256`, FIPS 198-1 `HMAC-SHA-256`, SP 800-90A Rev. 1 `HMAC_DRBG(SHA-256)` with SP 800-90C 384-bit RBG2 initialization / `2^17`-bit reseed-budget enforcement, SP 800-90B Section 4.4 raw-noise RCT/APT health tests, and 723 official NIST ACVP vectors (`SHA2-256-1.0`, `HMAC-SHA2-256-2.0`, `hmacDRBG-SP800-90Ar1`).
- FIPS 140-3 and DRBG error variants on `quantaegis_core::Error` (`SelfTestFailed`, `PairwiseConsistencyFailed`, `EntropyHealthCheckFailed`, `ModuleInErrorState`, `DrbgReseedRequired`, `DrbgInvalidRequest`, `NonApprovedService`).
- Release and versioning policy in [RELEASING.md](RELEASING.md) and changelog tracking in `CHANGELOG.md`.
- Automated lockstep version verification across `Cargo.toml`, `wasm/package.json`, `pyproject.toml`, and `v*` release tags.
- Repository contribution governance in [CONTRIBUTING.md](CONTRIBUTING.md) (Trunk-Based branching, `<type>/<kebab-case>` naming, Conventional Commits 1.0.0, Squash-and-merge policy), `.github/PULL_REQUEST_TEMPLATE.md`, `.github/ISSUE_TEMPLATE/` (with private security advisory redirection), and `.github/CODEOWNERS`.
- Brand assets: Goddess Athena & Aegis icon (`assets/icon.png`) and 1280×640 GitHub Social Preview (`assets/social-preview.png`).
- CI verification & local inspection tooling: per-crate feature matrix checks (`hazmat` on `thumbv7em-none-eabihf`; `std` and `std,hazmat` on host) in `.github/workflows/ci.yml`, pinned nightly Miri (`-Zmiri-strict-provenance` across `quantaegis-core`, `quantaegis-ffi`, and `quantaegis-wasm`) and Valgrind Memcheck on the C11 `smoke.c` + `libquantaegis_ffi.so` binary in `.github/workflows/nightly-security.yml`, and optional local inspection recipes (`Miri`, `cargo-llvm-cov`, `cargo-show-asm`, `bacon`) in [CONTRIBUTING.md](CONTRIBUTING.md).

### Changed
- Clarified the bilingual guides' worked examples for GCM counters, Poly1305 block encoding, and HMAC_DRBG state updates, and linked the corresponding standards and verification evidence.
- Consolidated CI macOS jobs (Rust tests, C11 smoke, Python 3.12 & 3.14t) from 4 concurrent `macos-latest` (`macos-26`) VMs onto 1 pinned `macos-15` Apple Silicon VM, pinned `release.yml` macOS arm64 builds to `macos-15`, and added docs/assets `paths-ignore` to eliminate macOS runner queue timeouts.
- Optimized CI runner footprint from 19 VMs to 9 VMs (`lint`, `msrv`, `ubuntu-test`, `python-ubuntu`, `windows`, `macos`, `wasm`, `hardening`, `fuzz-smoke`) while preserving 100% test and static-analysis coverage: isolated Python venvs with explicit wheel tag, `_native`/stub, release C ABI (`QUANTAEGIS_C_ABI_PROFILE=release`), and post-`_native`/`cffi` free-threaded GIL assertions; fast `--release` Thin LTO smoke tests on PR/push Windows & macOS runs with mandatory 3-OS full `--release -- --ignored` KATs on release (`full_native_kats: true`); `main`-only `rust-cache` writes; explicit `timeout-minutes` across all workflow jobs; and queued concurrency (`queue: max`) plus audit provenance logging in `nightly-security.yml`.
- Updated release packaging and governance for `0.1.0`: lockstep version bump across workspace crates, `wasm/package.json`, `pyproject.toml`, `Cargo.lock`, and `fuzz/Cargo.lock`; automated CI/release lockstep verification of internal workspace crate dependencies (including target-specific and renamed entries); production PyPI publishing restricted strictly to `v*` tag pushes; both `SHA256SUMS.txt` and `SHA3-256SUMS.txt` verified before SLSA provenance attestation; GitHub Releases now attaches verified wheels and `sdist` alongside CycloneDX 1.5 SBOMs, third-party notices, and checksums; and `SECURITY.md` focuses vulnerability reporting on GitHub Private Vulnerability Reporting.

### Security
- Wrapped transient RNG seed, signing randomness, and composite Ed25519/ML-DSA seed buffers in `SecretBytes` drop guards across `quantaegis-ml-kem`, `quantaegis-ml-dsa`, `quantaegis-slh-dsa`, and `quantaegis-hybrid`, ensuring `Drop` invokes zeroization on early `?` error returns (such as partial or multi-call RNG failures), deferring composite Ed25519 seed extraction until after ML-DSA signing succeeds, and validating `ML-DSA` context length prior to drawing signing randomness.
- Hardened `quantaegis-wasm` linear-memory FFI boundaries (verified under strict-provenance Miri): switched `quantaegis_wasm_alloc` to `alloc_zeroed` so output and `zeroize_free` slices always cover initialized bytes, rejected `len > isize::MAX` and wrong fixed lengths before constructing Rust slices, and ended input borrows prior to creating output references in `quantaegis_wasm_sha3_256` / `quantaegis_wasm_shake256` to safely support in-place/overlapping buffers while preserving ABI v1 status codes.

---

## [0.1.0a0] — 2026-12-05 (`0.1.0-alpha.0`)

> **Pre-release notice**: An independent third-party cryptographic audit has not yet been completed; please take this into account before deploying in production. See [SECURITY.md](SECURITY.md#maturity--production-readiness-status) for the current verification evidence.

### Added
- **Layer 1 Core Primitives** (`#![no_std]`, `#![forbid(unsafe_code)]`, zero external runtime dependencies):
  - `quantaegis-core`: constant-time primitives (`Choice`, `ct_eq_slice`, `ct_select_*`), secret wrappers (`SecretBytes`, `SharedSecret`), volatile zeroization (`Zeroize`), unified `Kem` / `Signature` traits.
  - `quantaegis-sha3`: NIST FIPS 202 (`SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256`).
  - `quantaegis-ml-kem`: NIST FIPS 203 (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`) with division-free `Compress_d`, branchless 12-bit key modulus validation (`check_encoded_12_ct`), and constant-time implicit rejection.
  - `quantaegis-ml-dsa`: NIST FIPS 204 (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`), hedged/deterministic Pure ML-DSA, and streaming `External-mu`.
  - `quantaegis-slh-dsa`: NIST FIPS 205 (`SLH-DSA-SHAKE-128/192/256 s/f`), hedged/deterministic Pure SLH-DSA, and zero-copy `sign_into` / `verify_bytes`.
- **Layer 2 Hybrids & Migration SDK**:
  - `quantaegis-hybrid`: CFRG X-Wing (`draft-connolly-cfrg-xwing-kem-11`, `ML-KEM-768` + `X25519`) and IETF LAMPS Composite (`RFC 10073`, `id-MLDSA65-Ed25519-SHA512`).
  - `quantaegis-sdk`: Crypto-agile KEM/Signature envelopes (`AES-256-GCM`, `ChaCha20-Poly1305`), `SecurityPolicy` guardrails, keyring verification, and strict RFC 5958 / 9881 / 9909 / 9935 SPKI & PKCS#8 DER/PEM codecs.
- **Layer 3 Multi-Language Bindings**:
  - `quantaegis-ffi`: Stable C11 ABI (`QUANTAEGIS_ABI_VERSION = 1`) with `quantaegis.h`, overlap checks (`QUANTAEGIS_ERR_BUFFER_OVERLAP`), and opt-in `#ifdef QUANTAEGIS_HAZMAT`.
  - `quantaegis-python`: PyO3 0.30 bindings (`cp310-abi3`, `3.14t`, `3.15t` `abi3t`, `PyPy 3.11`), PEP 561 type stubs (`mypy --strict` + `stubtest`), and isolated `quantaegis.hazmat` namespace.
  - `quantaegis-wasm`: Standalone `wasm32-unknown-unknown` binary + `@quantaegis/wasm` ESM/TypeScript glue with DSE-resistant 128 KiB shadow-stack zeroization (`quantaegis_wasm_scrub_stack`) verified to 0-byte secret residue across linear memory, and isolated `qa.hazmat` namespace.
- **Verification, Hardening & Supply Chain (`xtask` + CI)**:
  - 5,776 official test vectors (NIST ACVP FIPS 202/203/204/205, C2SP Wycheproof v1, X-Wing `draft-11`, `RFC 10073`) + 30,000-cycle ML-KEM accumulated tests.
  - 4-target release assembly audit (`x86_64`, `aarch64`, `wasm32`, `thumbv7em`) enforcing 0 division instructions and 6/6 `zeroize_*` zero stores.
  - Weekly & on-demand `dudect` Welch t-tests (10 experiments), deterministic Valgrind `ctgrind` taint analysis (`0 errors from 0 contexts`), and 6 `libFuzzer` targets.
  - Strict Go 1.27.4 stdlib interoperability checks (`xtask interop --strict`).
  - Zero ignored `RUSTSEC` advisories (`deny.toml`), verbatim `THIRD_PARTY_NOTICES.txt` (52 crates), and per-artifact CycloneDX 1.5 SBOM + `SHA256SUMS.txt` / `SHA3-256SUMS.txt` generation in `.github/workflows/release.yml`.

[Unreleased]: https://github.com/PyRin-c/quantaegis/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/PyRin-c/quantaegis/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/PyRin-c/quantaegis/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/PyRin-c/quantaegis/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/PyRin-c/quantaegis/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/PyRin-c/quantaegis/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/PyRin-c/quantaegis/compare/v0.1.0a0...v0.1.0
[0.1.0a0]: https://github.com/PyRin-c/quantaegis/releases/tag/v0.1.0a0
