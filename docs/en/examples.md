# Examples by use case

QuantAegis includes runnable examples under the repository's `examples/` directory alongside the shorter tutorial scripts embedded in this guide. Because standalone examples live outside the published documentation site, links below point directly to the GitHub repository.

| Use case | Stack | Example |
| --- | --- | --- |
| Audit X.509/TLS chains (Chrome 2027-03-15 P-256 CA & `X25519MLKEM768`), scan repos to CycloneDX 1.7 CBOM / SARIF, rehearse policies, and reseal `QAEN` v1 envelopes | Rust (`tools/migrate`, pure Rust, zero OpenSSL) | [`tools/migrate/`](https://github.com/PyRin-c/quantaegis/tree/main/tools/migrate) · [README](https://github.com/PyRin-c/quantaegis/blob/main/tools/migrate/README.md) |
| Sign, seal and migrate small files without overwriting existing output | Rust (`quantaegis-sdk = "=0.3.0"`) | [Rust vault CLI](https://github.com/PyRin-c/quantaegis/tree/main/examples/rust-vault-cli) · [README](https://github.com/PyRin-c/quantaegis/blob/main/examples/rust-vault-cli/README.md) |
| Bridge existing X.509 PKI (CA / CSR / leaf verification) with QuantAegis ML-DSA-65 application signatures | Python + OpenSSL 3.5 LTS (`default` provider) | [`examples/openssl-x509-interop/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/openssl-x509-interop) · [README](https://github.com/PyRin-c/quantaegis/blob/main/examples/openssl-x509-interop/README.md) |
| Issue and strictly verify RFC 9964 pure `ML-DSA-65` backchannel JWTs with 3-stage key rotation and a BFF 4 KB cookie boundary | Python (`quantaegis` + stdlib; optional Node `>= 24.6` interop peer) | [`examples/pqc-jwt-backchannel/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/pqc-jwt-backchannel) · [README](https://github.com/PyRin-c/quantaegis/blob/main/examples/pqc-jwt-backchannel/README.md) |
| Verify signed release manifests (`MLDSA65-Ed25519-SHA512` + `SHA3-256`) and run `X-Wing` hybrid key exchange across C11 and Python | C11 (`quantaegis-ffi` archive) + Python (`quantaegis`) | [`examples/c11-ffi-quickstart/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/c11-ffi-quickstart) · [README](https://github.com/PyRin-c/quantaegis/blob/main/examples/c11-ffi-quickstart/README.md) |
| End-to-end browser-to-backend PQC encryption (`QAEN` v1), composite signatures, and live `SecurityPolicy` cutover | Browser `@quantaegis/wasm` + Python FastAPI | [`examples/web-wasm-fastapi/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/web-wasm-fastapi) · [README](https://github.com/PyRin-c/quantaegis/blob/main/examples/web-wasm-fastapi/README.md) |
| Migrate RSA-protected stored records to X-Wing | Python (`cryptography` + `quantaegis`) | [Migrate from classical cryptography](legacy-migration.md) |
| Migrate existing QuantAegis envelopes, rotate signing keys, or import SPKI keys | Python / Rust SDK | [Use the SDK](sdk.md) |
| Call the C11 shared library across all core and hybrid primitives | C11 (`libquantaegis_ffi`) | [C ABI guide](c.md) · [`smoke.c`](../reference/smoke.c) |

## Crypto Migration Toolkit (`tools/migrate/`)

Use [`tools/migrate/`](https://github.com/PyRin-c/quantaegis/tree/main/tools/migrate) for an offline-capable, pure-Rust CLI (`quantaegis-migrate`) covering the full **Discover → Inventory → Rehearse → Migrate** workflow without adding dependencies to the core crates:

- **`cert-check` & `tls-probe`**: Audits local PEM/DER chains and live TLS endpoints for the Chrome 164 / Edge 2027-03-15 ECDSA P-256 CA deprecation, CNSA 1.0/2.0, NIST IR 8547, and CRYPTREC, plus pure-Rust TLS 1.3 `X25519MLKEM768` hybrid key-exchange probing backed by `quantaegis-ml-kem`.
- **`scan`**: Recursively inventories X.509 certificates, SPKI/OpenSSH public keys, TLS server configurations, classical crypto source usage, and legacy dependencies, exporting Table, JSON, SARIF 2.1.0, or CycloneDX 1.7 CBOM.
- **`rehearse` & `migrate`**: Dry-runs SDK `SecurityPolicy` cutovers (emitting `quantaegis-usage-v1` JSON directly compatible with [`tools/cbom/cbom.py`](https://github.com/PyRin-c/quantaegis/blob/main/tools/cbom/README.md)) and re-seals legacy `QAEN` v1 envelopes via `KemKeyring` without overwriting existing files.

Read the full CLI usage, exit codes, and scope boundaries in the [English README](https://github.com/PyRin-c/quantaegis/blob/main/tools/migrate/README.md) ([日本語 README](https://github.com/PyRin-c/quantaegis/blob/main/tools/migrate/README.ja.md)).

## Signed small files with the Rust vault CLI

Anyone with the recipient's public key can create an envelope. The [Rust vault CLI](https://github.com/PyRin-c/quantaegis/blob/main/examples/rust-vault-cli/README.md) signs the version, external record ID and plaintext with `MLDSA65-Ed25519-SHA512`. It requires X-Wing for normal use and checks the inner signature with a separately trusted key before writing a file. Only `migrate` reads signed ML-KEM-768 records and re-encrypts the exact verified bytes. The caller tracks freshness separately.

Run `cargo run --locked --manifest-path examples/rust-vault-cli/Cargo.toml -- demo` from the repository root to try a round trip with disposable keys.

## X.509 PKI interop with OpenSSL 3.5 LTS (`examples/openssl-x509-interop/`)

Use [`examples/openssl-x509-interop/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/openssl-x509-interop) when you need an existing X.509 PKI tool to issue and verify certificates while your application uses QuantAegis for RFC 9881 key encoding and domain-separated `ML-DSA-65` signatures.

- **Key ownership & export**: Generates separate 32-byte OS CSPRNG seeds for a local CA and leaf, derives each key pair with `MlDsa65.from_seed(seed)`, and exports the same seed to RFC 9881 PKCS#8 PEM via `ml_dsa_seed_to_pkcs8_pem("ml-dsa-65", seed)`. (`MlDsa65.keygen()` returns an expanded 4,032-byte secret key that cannot be passed to `ml_dsa_seed_to_pkcs8_pem()`; both the 32-byte seed and the PKCS#8 PEM are full private-key material.)
- **Certificate lifecycle in OpenSSL 3.5+**: Uses a dedicated [`openssl.cnf`](https://github.com/PyRin-c/quantaegis/blob/main/examples/openssl-x509-interop/openssl.cnf) (`default` provider only) and `subprocess.run` argument lists in a restricted temporary directory to issue a local CA (`CA:TRUE`, `keyCertSign`, `SKI`), generate and verify a leaf CSR (`openssl req -verify -noout`), issue a leaf certificate without copying CSR extensions (`CA:FALSE`, `digitalSignature`, `AKI`, `-copy_extensions none`), and strictly verify the chain solely against the local CA (`openssl verify -provider default -no-CAfile -no-CApath -no-CAstore -trusted <ca.pem> -x509_strict <leaf.pem>`).
- **Application-layer handoff**: Extracts the leaf SPKI PEM (`openssl x509 -pubkey -noout`), decodes it with `alg, raw_pk = ml_dsa_public_from_spki_pem(pem)`, checks `alg == "ML-DSA-65"` and `raw_pk == expected_leaf_pk`, and verifies a separate application payload signed with `ctx = b"quantaegis-example-x509-app-v1"`.
- **Negative tests included**: Rejects a syntactically valid CSR with a 1-bit signature tamper, rejects a leaf signed by another CA, rejects CSR-requested `CA:TRUE` extension injection, and rejects 1-bit message/signature tampering or wrong `ctx` in QuantAegis.
- **Out of scope**: Public CA / WebPKI / browser trust, TLS handshakes, SAN/EKU/hostname checks, revocation (CRL/OCSP), RFC 9935 ML-KEM certificates, RFC 9909 SLH-DSA certificates, RFC 10073 composite certificates, and FIPS 140-3 certification.

Read the full walkthrough and setup commands in the [English README](https://github.com/PyRin-c/quantaegis/blob/main/examples/openssl-x509-interop/README.md) ([日本語 README](https://github.com/PyRin-c/quantaegis/blob/main/examples/openssl-x509-interop/README.ja.md)).

## RFC 9964 Pure `ML-DSA-65` Backchannel JWT & Key Rotation (`examples/pqc-jwt-backchannel/`)

Use [`examples/pqc-jwt-backchannel/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/pqc-jwt-backchannel) when internal services exchange pure `ML-DSA-65` JWTs conforming strictly to RFC 9964 §§3–6 (`alg: "ML-DSA-65"`, `kty: "AKP"`, 1,952-byte `pub`, 32-byte seed `priv`, empty `ctx = b""`, 3,309-byte raw signature, and RFC 7638 / RFC 9964 §6 `{"alg","kty","pub"}` JWK thumbprints) while keeping browser cookies safely below the RFC 6265 §6.1 4,096-byte minimum interoperability baseline (enforced as a `name + value` limit by browsers such as Chromium).

- **Two-layer verification split**: Layer 1 (`verify_jws_compact`) verifies raw ASCII `protected64.payload64` wire bytes verbatim against RFC 9964 Appendix A.1 Figure 4 (including 1-byte tamper rejection). Layer 2 (`BackchannelJwtVerifier`) intentionally rejects Figure 4 and enforces explicit `typ: "quantaegis-backchannel+jwt"`, duplicate JSON key, `NaN`/`Infinity`, and non-finite JSON number (`1e400`) rejection, `b64`/`crit`/`jku`/`jwk`/`x5u` rejection, pre-lookup string validation of `(iss, kid)` into a fixed local trust table resolving a single unique key, consistent `SecurityPolicy` enforcement across both direct and `AgileSignature` verification paths (`SecurityPolicy.HYBRID_REQUIRED` rejects pure `ML-DSA-65`), and post-signature `iss`–`sub`/`aud`/`exp`/`iat`/`nbf` checks (rejecting explicit `nbf: null`).
- **3-stage zero-downtime key rotation**: Pre-distributes `k2` alongside `k1`, switches signing to `k2` while accepting both, and waits `max_lifetime + clock_skew + cache_ttl` so that at the same retirement timestamp `t_retire`, old `k1` tokens fail as `TokenExpiredError` (`token_expired`) before removal, fail as `UnknownKeyError` (`unknown_or_retired_kid`) after removal, and fresh `k2` tokens verify cleanly.
- **BFF 4 KB cookie boundary & same-fixture sizing**: Never sends `ML-DSA-65` JWTs (4,766 B compact / 4,821 B `Set-Cookie` value on a 6-claim fixture, exceeding the 4,096 B baseline) to browsers; instead emits a 32-byte CSPRNG opaque `__Host-session` cookie (43-char ID, 98 B field value, 110 B `Set-Cookie:` line excluding CRLF) and mints short-lived backchannel JWTs only server-to-server.
- **Conditional independent peer**: Includes a bidirectional Node.js `>= 24.6` `node:crypto` ML-DSA-65 AKP JWK + JWS/JWT interop test (auto-skipped on Node 22 CI runners).
- **Out of scope**: Offline software licensing, composite/custom JOSE algorithms, remote JWKS fetching, OAuth 2.0/OIDC flows, stateless `jti` replay protection (requires server-side consumed-`jti` state), and FIPS 140-3 certification.

Read the full walkthrough and test details in the [English README](https://github.com/PyRin-c/quantaegis/blob/main/examples/pqc-jwt-backchannel/README.md) ([日本語 README](https://github.com/PyRin-c/quantaegis/blob/main/examples/pqc-jwt-backchannel/README.ja.md)).

## C11 <-> Python FFI quickstart (`examples/c11-ffi-quickstart/`)

Use [`examples/c11-ffi-quickstart/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/c11-ffi-quickstart) when a C/C++ application links directly against a packaged `quantaegis-ffi` release archive (`quantaegis.h` + shared library + Windows import library) with zero external C dependencies and exchanges artifacts with a Python (`quantaegis`) service.

- **Flow 1 — Offline release manifest verification (`MLDSA65-Ed25519-SHA512` + `SHA3-256`)**: Python signs a canonical big-endian binary manifest (`QAMG` v1) with `MlDsa65Ed25519` and writes the out-of-band pinned public key (`--pk-out`). The C11 verifier enforces strict 5-stage validation: bounded manifest/payload reads before verification, composite signature verification against the pinned public key, bounded canonical header parsing with trailing-byte rejection, exact `product`/`version` matching, and one-shot `quantaegis_sha3_256` payload verification.
- **Flow 2 — Hybrid key exchange (`X-Wing`)**: C11 generates an `X-Wing` key pair, Python encapsulates a shared secret (`XWing.encaps`), and C11 decapsulates it (`quantaegis_xwing_decaps`) while wiping all secret buffers via `quantaegis_zeroize` on every exit path, accompanied by implicit-rejection and invalid-length checks.
- **Cross-platform CI coverage**: Verified across Linux (`x86_64`), macOS (`arm64`), and Windows (`x64` MSVC) against the real packaged C ABI archives and checkout Python wheel, including Unicode/CP932 path handling, `SIGPIPE` cleanup safety, and negative tamper/collision tests.
- **Out of scope**: Key rotation, PKI/certificate chains, TLS/transport authentication, streaming chunked hashing, and encrypted-at-rest secret storage.

Read the full walkthrough and build commands in the [English README](https://github.com/PyRin-c/quantaegis/blob/main/examples/c11-ffi-quickstart/README.md) ([日本語 README](https://github.com/PyRin-c/quantaegis/blob/main/examples/c11-ffi-quickstart/README.ja.md)).

## Browser WebAssembly <-> Python FastAPI (`examples/web-wasm-fastapi/`)

Use [`examples/web-wasm-fastapi/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/web-wasm-fastapi) to explore a zero-bundler browser application encrypting `QAEN` v1 envelopes (`X-Wing` / `ML-KEM-768` + `AES-256-GCM`) to a FastAPI backend, verifying `MLDSA65-Ed25519-SHA512` length-prefixed binary signatures, and exercising live `SecurityPolicy` cutover (`CRYPTREC_CATEGORY3_PLUS` -> `HYBRID_REQUIRED`).

Read the full walkthrough and trust-model boundaries in the [English README](https://github.com/PyRin-c/quantaegis/blob/main/examples/web-wasm-fastapi/README.md) ([日本語 README](https://github.com/PyRin-c/quantaegis/blob/main/examples/web-wasm-fastapi/README.ja.md)).

This version is a pre-1.0 evaluation release. See the [security policy](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#maturity--production-readiness-status) for API maturity, independent audit status, and verification coverage.
