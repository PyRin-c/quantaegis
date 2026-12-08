# Examples by use case

QuantAegis includes runnable examples under the repository's `examples/` directory alongside the shorter tutorial scripts embedded in this guide. Because standalone examples live outside the published documentation site, links below point directly to the GitHub repository.

| Use case | Stack | Example |
| --- | --- | --- |
| Bridge existing X.509 PKI (CA / CSR / leaf verification) with QuantAegis ML-DSA-65 application signatures | Python + OpenSSL 3.5 LTS (`default` provider) | [`examples/openssl-x509-interop/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/openssl-x509-interop) · [README](https://github.com/PyRin-c/quantaegis/blob/main/examples/openssl-x509-interop/README.md) |
| Verify signed release manifests (`MLDSA65-Ed25519-SHA512` + `SHA3-256`) and run `X-Wing` hybrid key exchange across C11 and Python | C11 (`quantaegis-ffi` archive) + Python (`quantaegis`) | [`examples/c11-ffi-quickstart/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/c11-ffi-quickstart) · [README](https://github.com/PyRin-c/quantaegis/blob/main/examples/c11-ffi-quickstart/README.md) |
| End-to-end browser-to-backend PQC encryption (`QAEN` v1), composite signatures, and live `SecurityPolicy` cutover | Browser `@quantaegis/wasm` + Python FastAPI | [`examples/web-wasm-fastapi/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/web-wasm-fastapi) · [README](https://github.com/PyRin-c/quantaegis/blob/main/examples/web-wasm-fastapi/README.md) |
| Migrate RSA-protected stored records to X-Wing | Python (`cryptography` + `quantaegis`) | [Migrate from classical cryptography](legacy-migration.md) |
| Migrate existing QuantAegis envelopes, rotate signing keys, or import SPKI keys | Python / Rust SDK | [Use the SDK](sdk.md) |
| Call the C11 shared library across all core and hybrid primitives | C11 (`libquantaegis_ffi`) | [C ABI guide](c.md) · [`smoke.c`](../reference/smoke.c) |

## X.509 PKI interop with OpenSSL 3.5 LTS (`examples/openssl-x509-interop/`)

Use [`examples/openssl-x509-interop/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/openssl-x509-interop) when you need an existing X.509 PKI tool to issue and verify certificates while your application uses QuantAegis for RFC 9881 key encoding and domain-separated `ML-DSA-65` signatures.

- **Key ownership & export**: Generates separate 32-byte OS CSPRNG seeds for a local CA and leaf, derives each key pair with `MlDsa65.from_seed(seed)`, and exports the same seed to RFC 9881 PKCS#8 PEM via `ml_dsa_seed_to_pkcs8_pem("ml-dsa-65", seed)`. (`MlDsa65.keygen()` returns an expanded 4,032-byte secret key that cannot be passed to `ml_dsa_seed_to_pkcs8_pem()`; both the 32-byte seed and the PKCS#8 PEM are full private-key material.)
- **Certificate lifecycle in OpenSSL 3.5+**: Uses a dedicated [`openssl.cnf`](https://github.com/PyRin-c/quantaegis/blob/main/examples/openssl-x509-interop/openssl.cnf) (`default` provider only) and `subprocess.run` argument lists in a restricted temporary directory to issue a local CA (`CA:TRUE`, `keyCertSign`, `SKI`), generate and verify a leaf CSR (`openssl req -verify -noout`), issue a leaf certificate without copying CSR extensions (`CA:FALSE`, `digitalSignature`, `AKI`, `-copy_extensions none`), and strictly verify the chain solely against the local CA (`openssl verify -provider default -no-CAfile -no-CApath -no-CAstore -trusted <ca.pem> -x509_strict <leaf.pem>`).
- **Application-layer handoff**: Extracts the leaf SPKI PEM (`openssl x509 -pubkey -noout`), decodes it with `alg, raw_pk = ml_dsa_public_from_spki_pem(pem)`, checks `alg == "ML-DSA-65"` and `raw_pk == expected_leaf_pk`, and verifies a separate application payload signed with `ctx = b"quantaegis-example-x509-app-v1"`.
- **Negative tests included**: Rejects a syntactically valid CSR with a 1-bit signature tamper, rejects a leaf signed by another CA, rejects CSR-requested `CA:TRUE` extension injection, and rejects 1-bit message/signature tampering or wrong `ctx` in QuantAegis.
- **Out of scope**: Public CA / WebPKI / browser trust, TLS handshakes, SAN/EKU/hostname checks, revocation (CRL/OCSP), RFC 9935 ML-KEM certificates, RFC 9909 SLH-DSA certificates, RFC 10073 composite certificates, and FIPS 140-3 certification.

Read the full walkthrough and setup commands in the [English README](https://github.com/PyRin-c/quantaegis/blob/main/examples/openssl-x509-interop/README.md) ([日本語 README](https://github.com/PyRin-c/quantaegis/blob/main/examples/openssl-x509-interop/README.ja.md)).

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
