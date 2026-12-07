# QuantAegis <-> OpenSSL 3.5+ ML-DSA-65 X.509 Interoperability Example

[English](README.md) · [日本語](README.ja.md) · [Examples Guide](https://pyrin-c.github.io/quantaegis/en/examples.html)

A minimal, Python-standard-library + `quantaegis` example showing how to bridge existing **X.509 PKI tooling (OpenSSL 3.5 LTS default provider)** with **QuantAegis application-layer ML-DSA-65 signatures**.

- **Clear division of responsibilities**: QuantAegis owns FIPS 204 `ML-DSA-65` key generation, RFC 9881 SPKI/PKCS#8 PEM codecs, and domain-separated application-layer signing/verification; OpenSSL 3.5+ owns X.509 certificate issuance, PKCS#10 CSR verification, and strict trust-path validation.
- **Zero extra runtime dependencies**: Uses only `quantaegis==0.2.0` (hash-pinned in [`requirements.txt`](requirements.txt)) and Python's standard library — no `openssl` / `openssl-sys` Rust crates are added to the workspace.

> [!NOTE]
> **Pre-`1.0.0` evaluation example — do not use for production PKI.** An independent third-party cryptographic audit of QuantAegis has not yet been completed, and this example is not FIPS 140-3 validated. See [`SECURITY.md`](../../SECURITY.md#maturity--production-readiness-status) for maturity status and verification coverage.

---

## End-to-End Flow

1. **Separate 32-byte seeds & RFC 9881 PKCS#8 export (QuantAegis)**
   - Generates two independent 32-byte seeds from the OS CSPRNG (`secrets.token_bytes(MlDsa65.SEED_LEN)`) — one for the local CA and one for the leaf signer.
   - Derives each keypair via `MlDsa65.from_seed(seed)` and exports the **same** 32-byte seed to RFC 9881 PKCS#8 PEM via `ml_dsa_seed_to_pkcs8_pem("ml-dsa-65", seed)`.
   - **Important API & key-material notes**:
     - `MlDsa65.keygen()` returns `(pk, sk)` where `sk` is the **4,032-byte expanded secret key**, NOT a 32-byte seed. Passing that expanded `sk` to `ml_dsa_seed_to_pkcs8_pem()` raises `InvalidKeyError`.
     - **Both the 32-byte seed and the exported PKCS#8 PEM are full private-key material.** Anyone holding either can re-derive the complete ML-DSA-65 signing key.
     - QuantAegis wipes native Rust secret buffers on exit, but Python `bytes` and `str` objects (`seed`, `sk`, `pkcs8_pem`) are immutable and managed by the Python allocator, so the library cannot zeroize them.
2. **X.509 CA, CSR, leaf issuance & strict chain validation (OpenSSL 3.5+ default provider)**
   - Calls OpenSSL exclusively via `subprocess.run([...], check=True)` with explicit argument lists (`shell=False`), a dedicated [`openssl.cnf`](openssl.cnf) activating only the `default` provider, and a restricted owner-only temporary directory (`0700` with `0600` private-key files on POSIX; on Windows, `private_workdir()` relies on CPython's CVE-2024-4030 owner-only ACL enforcement in `tempfile.TemporaryDirectory()` and explicitly rejects Windows CPython `< 3.10.15`, `3.11.0–3.11.9`, `3.12.0–3.12.3`, pre-releases such as `3.13.0a6`, and non-CPython builds).
   - Issues a self-signed local CA certificate (`req -x509` with `basicConstraints = critical, CA:TRUE`, `keyUsage = critical, keyCertSign`, `subjectKeyIdentifier = hash`).
   - Generates a leaf PKCS#10 CSR and verifies its self-signature (`openssl req -provider default -in <leaf.csr.pem> -verify -noout`).
   - Signs the leaf certificate with the CA (`x509 -req -CA` with `basicConstraints = critical, CA:FALSE`, `keyUsage = critical, digitalSignature`, `authorityKeyIdentifier = keyid,issuer`, and `-copy_extensions none` so CSR-requested extensions are never copied).
   - Verifies the leaf certificate strictly against the local CA alone (`openssl verify -provider default -no-CAfile -no-CApath -no-CAstore -trusted <ca.crt.pem> -x509_strict <leaf.crt.pem>`). All X.509/CSR signatures use pure ML-DSA-65 with an empty context (`ctx = b""`) and no external digest flag.
3. **SPKI extraction & domain-separated application signature (QuantAegis)**
   - After chain verification succeeds, extracts the leaf public key with `openssl x509 -provider default -in <leaf.crt.pem> -pubkey -noout`.
   - Decodes the SPKI PEM via `alg, raw_pk = ml_dsa_public_from_spki_pem(leaf_spki_pem)` and asserts **both** `alg == "ML-DSA-65"` and `raw_pk == expected_leaf_pk`.
   - Signs a separate application-layer payload with a purpose-specific FIPS 204 context (`ctx = b"quantaegis-example-x509-app-v1"`) and verifies it against the extracted `raw_pk`.

---

## Quick Start

### Prerequisites

- **Python 3.10+** (on Windows, a **final/stable CPython 3.10.15+, 3.11.10+, 3.12.4+, or 3.13.0+** release with `releaselevel == "final"` is required and enforced at runtime so `tempfile.TemporaryDirectory()` creates owner-only ACLs before writing temporary PKCS#8 private-key files; pre-releases and non-CPython builds are rejected)
- **OpenSSL 3.5 LTS or later** (both CLI and loaded `libcrypto` must be `>= 3.5`, e.g., Ubuntu 26.04 LTS system `/usr/bin/openssl`, Homebrew OpenSSL 3.5+, or OpenSSL-Win64 3.5+).
  - If your OpenSSL 3.5+ executable is not first on `PATH`, set `QUANTAEGIS_OPENSSL` to its full path.

### Install & Run (Published PyPI Wheel, Hash-Pinned)

Run from `examples/openssl-x509-interop/`:

- **Linux / macOS**:
  ```bash
  cd examples/openssl-x509-interop
  python3 -m venv .venv
  .venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements.txt
  .venv/bin/python x509_interop.py
  .venv/bin/python -m unittest discover -s tests -v
  ```
- **Windows (PowerShell)**:
  ```powershell
  cd examples\openssl-x509-interop
  python -m venv .venv
  .venv\Scripts\python.exe -m pip install --require-hashes --only-binary=:all: -r requirements.txt
  $env:QUANTAEGIS_OPENSSL = "C:\Program Files\OpenSSL-Win64\bin\openssl.exe"
  .venv\Scripts\python.exe x509_interop.py
  .venv\Scripts\python.exe -m unittest discover -s tests -v
  ```

### Local Checkout Mode (for PRs & CI)

When testing an unreleased checkout, install the locally built wheel with `--no-deps` instead of `requirements.txt` so the published PyPI pin does not overwrite your local build:

```bash
.venv/bin/python -m pip install --no-deps --force-reinstall path/to/quantaegis-*.whl
QUANTAEGIS_OPENSSL=/usr/bin/openssl .venv/bin/python examples/openssl-x509-interop/x509_interop.py
QUANTAEGIS_OPENSSL=/usr/bin/openssl .venv/bin/python -m unittest discover -s examples/openssl-x509-interop/tests -v
```

---

## Automated Tests

`tests/test_x509_interop.py` runs using Python's standard-library `unittest` (no extra test dependencies required) and verifies both positive and negative cases:

1. **Happy path & X.509v3 profile**: Full CA -> CSR -> leaf -> strict verify -> SPKI decode -> app signature flow, verifying `ML-DSA-65`, `critical` `Basic Constraints` / `Key Usage`, `CA:TRUE` + `keyCertSign` + `SKI` on CA, and `CA:FALSE` + `digitalSignature` + `AKI` on leaf.
2. **Negative test 1 — Tampered CSR signature**: Flips 1 bit inside the DER `BIT STRING` signature of a CSR while keeping ASN.1 structure valid (verified parseable by `openssl req -noout -subject`) and confirms `openssl req -verify -noout` rejects it.
3. **Negative test 2 — Untrusted CA**: Issues a leaf certificate from a different local CA and confirms `openssl verify -provider default -no-CAfile -no-CApath -no-CAstore -trusted <trusted_ca.pem> -x509_strict` rejects it.
4. **Negative test 3 — Application message, signature, and `ctx` tampering**: Confirms QuantAegis raises `VerificationError` on 1-bit message tampering, 1-bit signature tampering, empty `ctx = b""`, and mismatched `ctx`.
5. **CSR extension non-copying**: Crafts a CSR requesting both conflicting (`CA:TRUE` / `keyCertSign`) and non-overlapping (`subjectAltName = DNS:rogue.example.invalid`, `extendedKeyUsage = serverAuth`) extensions, verifies the CSR actually contains them, confirms the issued leaf receives `CA:FALSE` only with none of those rogue extensions copied (`-copy_extensions none`), and verifies a `-copy_extensions copy` positive control does copy them.
6. **API, platform & permission guards**: Confirms `MlDsa65.keygen()`'s expanded 4,032-byte `sk` is rejected by `ml_dsa_seed_to_pkcs8_pem()` with `InvalidKeyError`, verifies Windows CPython final-release private-tempdir boundaries (`3.10.15` / `3.11.10` / `3.12.4` / `3.13.0+` and rejection of pre-releases like `3.13.0a6`), checks CLI+library version parsing, and verifies `0700` / `0600` permissions on POSIX.

`tests/test_ci_trigger.py` also exercises the repository's CI path-filter helper (`.github/scripts/check_example_trigger.py`); tests that invoke `git` directly are skipped automatically if `git` is not on `PATH` or if the example is copied outside the repository.

---

## Boundaries & Out of Scope

This example deliberately stops at local ML-DSA-65 X.509 certificate chaining and SPKI extraction. The following are **out of scope**:

- **Public CA trust & browser / WebPKI acceptance**: Certificates are signed by an ephemeral local CA and are not trusted by browsers or OS root stores.
- **TLS & full X.509 operational PKI checks**: TLS handshakes, hostname verification, `subjectAltName` (SAN), `extendedKeyUsage` (EKU), certificate revocation (CRL / OCSP / OCSP stapling), certificate transparency, and CA path-length / name constraints are not exercised here.
- **RFC 9935 ML-KEM certificates**: ML-KEM is a KEM, not a signature scheme; when `keyUsage` is present, `keyEncipherment` is its only permitted bit, and CSR proof-of-possession requires a separate PoP mechanism rather than a self-signed CSR.
- **RFC 9909 SLH-DSA certificates**: Not covered by this example (see [`tests/interop/README.md`](../../tests/interop/README.md) for SLH-DSA-SHAKE SPKI/PKCS#8 interop tests).
- **RFC 10073 composite certificates**: Composite hybrid X.509 certificates (`MLDSA65-Ed25519-SHA512`) are out of scope.
- **FIPS 140-3 certification**: Neither this example nor the Python `quantaegis` package is CAVP/CMVP-validated. See [`SECURITY.md`](../../SECURITY.md#fips-140-3-validation-status-three-tier-distinction).
