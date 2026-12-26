# `quantaegis-migrate` — Pure-Rust Crypto Migration Toolkit

[English](README.md) · [日本語](README.ja.md) · [CBOM Tool](../cbom/README.md) · [Security Policy](../../SECURITY.md)

A standalone, pure-Rust (`#![forbid(unsafe_code)]`, zero OpenSSL, `deny.toml`-compliant) CLI covering the full **Discover → Inventory → Rehearse → Migrate** cryptographic migration lifecycle without altering QuantAegis's Layer 1 core (external audit not yet completed; see [`SECURITY.md`](../../SECURITY.md)) or FIPS 140-3 boundary.

> [!NOTE]
> **Pre-`1.0.0` evaluation tool.** `quantaegis-migrate` lives in its own Cargo workspace (`tools/migrate/Cargo.toml`) outside the root workspace so it does not add dependencies to the core cryptographic crates. See [`SECURITY.md`](../../SECURITY.md#maturity--production-readiness-status) for repository maturity status.

---

## Subcommands Overview

| Phase | Subcommand | Purpose | Network |
| :--- | :--- | :--- | :---: |
| **1. Discover** | `cert-check` | Offline X.509 PEM/DER certificate chain audit (Chrome 2027-03-15 P-256 CA deprecation, CNSA 1.0/2.0, NIST IR 8547, CRYPTREC) | Never |
| **1. Discover** | `tls-probe` | Non-destructive TLS 1.3 hybrid PQC (`X25519MLKEM768` via QuantAegis `ML-KEM-768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) + X.509 chain audit | Explicit targets only |
| **2. Inventory** | `scan` | Offline static repository scanner (X.509 certs, SPKI/SSH public keys, Nginx/Envoy/OpenSSL/YAML configs, source code, crypto deps) → Table / JSON / SARIF 2.1.0 / CycloneDX 1.7 CBOM | Never |
| **3. Rehearse** | `rehearse` | Offline SDK `SecurityPolicy` transition dry-run emitting human summary or `quantaegis-usage-v1` JSON directly consumable by [`tools/cbom/cbom.py`](../cbom/README.md) | Never |
| **3. Migrate** | `migrate` | Safe, no-clobber (`create_new`) `QAEN` v1 envelope inspection & `KemKeyring`-backed re-encryption (e.g., `ML-KEM-768` → `X-Wing`) | Never |

---

## Build & Quick Start

From the repository root:

```bash
cargo build --manifest-path tools/migrate/Cargo.toml --locked --release
```

### 1. Offline Certificate Audit (`cert-check`)

Checks whether any **CA key** (Intermediate, Root, or off-wire Root resolved via `--root-store`) uses **ECDSA P-256 (`secp256r1`)**, which Google Chrome 164+ and Microsoft Edge stop trusting on **2027-03-15**.

```bash
# Audit a local PEM/DER chain (default policy: chrome-2027-03-15)
./tools/migrate/target/release/quantaegis-migrate cert-check fullchain.pem

# Resolve off-wire Root CAs against a pinned root store snapshot
./tools/migrate/target/release/quantaegis-migrate cert-check --root-store roots.pem fullchain.pem

# Export SARIF 2.1.0 (for GitHub Code Scanning) or CycloneDX 1.7 CBOM
./tools/migrate/target/release/quantaegis-migrate cert-check --format sarif --output cert-audit.sarif fullchain.pem
./tools/migrate/target/release/quantaegis-migrate cert-check --format cbom --output cert-audit.cdx.json fullchain.pem
```

- **Fail-closed path linking & root resolution**: Builds bounded Issuer DN + AKI/SKI + CA-eligibility + algorithm-compatible paths from certificate `[0]` (rejecting disconnected trailing certs, incompatible issuers, and unpinned classical self-issued certs as `UNKNOWN`, verifying Ed25519 / ML-DSA / SLH-DSA / Composite signatures cryptographically while noting classical RSA/ECDSA signatures as unverified).
- **Private key rejection**: Streams files before buffering and immediately rejects any PEM block containing private-key boundaries (exit `3`) without echoing key labels or bodies.
- **Policy profiles**: `chrome-2027-03-15` (public Chrome/Edge WebPKI CA P-256 rule; private roots excluded from Chrome Root Program), `cnsa-1.0` (RFC 8603 §3 & §5.4.2: ECDSA P-384 or `rsaEncryption`/`NULL` RSA-3072/4096 with odd exponent `2^16 < e < 2^256`, strictly SHA-384 signatures — `RSASSA-PSS` requires SHA-384, MGF1-SHA-384, 48-byte salt, trailerField 1), `cnsa-2.0` (CNSA 2.0 PKIX profile: `ML-DSA-87` for CAs and certificate signatures; `ML-DSA-87` or `ML-KEM-1024` for end-entity keys), `nist-ir-8547` (quantum-transition readiness subset for both keys and signatures), and `cryptrec` (Category 3+ PQC readiness subset for both keys and signatures).

### 2. Live TLS 1.3 PQC & Certificate Probe (`tls-probe`)

Performs a pure-Rust TLS 1.3 handshake offering real **`X25519MLKEM768`** (`0x11EC`, using `quantaegis-ml-kem` + `x25519-dalek`) and `X25519`, decrypts the server's `Certificate` flight to audit the chain, and probes secondary PQC groups (`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519Kyber768Draft00`). Passing `--skip-pqc-probe` skips all PQC probing and offers classical `X25519` only. Falls back to TLS 1.2 plaintext `Certificate` extraction on protocol downgrade (marking non-version TLS 1.3 failures as `UNKNOWN`). `--deny-private-ip` enforces a strict IANA public-unicast policy across all resolved IPv4 and IPv6 addresses (blocking loopback, RFC 1918, CGNAT, link-local, ULA, IPv4-mapped IPv6, NAT64, AS112, AMT, documentation, benchmarking, and multicast ranges).

```bash
# Probe a single endpoint
./tools/migrate/target/release/quantaegis-migrate tls-probe example.com:443

# Batch probe with SSRF private-IP guard and JSON / CBOM output
./tools/migrate/target/release/quantaegis-migrate tls-probe \
  --targets-file domains.txt \
  --concurrency 8 \
  --deny-private-ip \
  --format cbom \
  --output tls-inventory.cdx.json
```

### 3. Offline Static Crypto Inventory (`scan`)

```bash
# Scan a repository for certificates, OpenSSH/SPKI keys, TLS configs, classical crypto code, and legacy deps
./tools/migrate/target/release/quantaegis-migrate scan --policy chrome-2027-03-15 .

# Generate SARIF 2.1.0 or CycloneDX 1.7 CBOM
./tools/migrate/target/release/quantaegis-migrate scan --format sarif --output scan.sarif .
./tools/migrate/target/release/quantaegis-migrate scan --format cbom --output scan.cdx.json .
```

### 4. Policy Transition Rehearsal & `tools/cbom` Integration (`rehearse`)

```bash
# Run built-in 3-record rehearsal (exits 1 because legacy ML-KEM-768 and pure ML-DSA-65 lose reads under hybrid_required)
./tools/migrate/target/release/quantaegis-migrate rehearse cryptrec_category3_plus hybrid_required demo

# Pipe quantaegis-usage-v1 directly into tools/cbom/cbom.py for CycloneDX 1.7 diff & export
./tools/migrate/target/release/quantaegis-migrate rehearse cryptrec_category3_plus hybrid_required demo --usage --output usage.json
python -I -S tools/cbom/cbom.py compare usage.json
python -I -S tools/cbom/cbom.py current usage.json current.cdx.json
python -I -S tools/cbom/cbom.py candidate usage.json candidate.cdx.json
```

### 5. Safe `QAEN` v1 Envelope Migration (`migrate`)

```bash
# Run in-memory 3-stage migration demo (ML-KEM-768 -> Keyring open -> X-Wing reseal -> HybridRequired enforcement)
./tools/migrate/target/release/quantaegis-migrate migrate demo

# Inspect an envelope header (unauthenticated)
./tools/migrate/target/release/quantaegis-migrate migrate inspect --json record.qaen

# Re-seal a legacy ML-KEM-768 envelope to X-Wing using a Keyring (refuses to overwrite --output)
./tools/migrate/target/release/quantaegis-migrate migrate reseal \
  --input legacy.qaen \
  --output migrated.qaen \
  --keyring legacy.qask \
  --recipient xwing.qapk \
  --aad "record-42"
```

---

## Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | All targets/records passed (or advisory `WARN` only without `--strict`) |
| `1` | Mandatory policy failure (`FAIL`, e.g., `CHROME_2027_CA_P256`) or lost reads in `rehearse` |
| `2` | Incomplete / unknown evidence (`UNKNOWN`, e.g., off-wire root unresolved or network failure) or `WARN` under `--strict` |
| `3` | Invalid CLI arguments, size cap exceeded, rejected private key, or I/O / no-clobber error |

---

## Boundaries, Limits & Out of Scope

- **Resource caps**: `cert-check` caps single files at `4 MiB`, chains at `16` certificates, and single DER certs at `64 KiB`; `scan` caps traversal at `5,000` files, `64 MiB` total read bytes, `10,000` findings, `4 MiB` per key/cert file, and `512 KiB` per text file; `rehearse` caps stdin at `16 MiB` (`256` records); `migrate` caps `QAEN` v1 envelopes at `16 MiB` (both input and resealed output).
- `cert-check` and `tls-probe` audit **cryptographic algorithms and linked certificate chain structure** (verifying Ed25519 / ML-DSA / SLH-DSA / Composite signatures; classical RSA/ECDSA signatures are not cryptographically verified). They do not replicate full browser trust decisions (Certificate Transparency SCTs, OCSP/CRL/CRLSets revocation, hostname matching, or CA path-length/name-constraint validation).
- `tls-probe` enforces a single handshake deadline, never fetches external AIA (`caIssuers`) URLs, and never exchanges application-layer HTTP data.
- `scan` flags private-key PEM boundaries (`SCAN_PRIVATE_KEY_IN_REPO`) with a constant message without echoing labels or parsing key bodies, while continuing to audit public blocks in mixed files.
- `rehearse` covers `qaen`, `signed`, and its 3-record detached-signature `demo` (for inner-signed `vault` format rehearsal, use [`examples/migration-check/`](../../examples/migration-check/README.md)).
- `migrate reseal` verifies `QAEN` v1 envelope authentication and AAD via `KemKeyring` and stages output atomically with no-clobber linking (Unix sets mode `0o600`; Windows inherits the destination directory's ACL); it does not verify external sender or vault signatures (use [`examples/rust-vault-cli/`](../../examples/rust-vault-cli/README.md) when inner sender signatures are required).

---

## Verification

```bash
cargo fmt --manifest-path tools/migrate/Cargo.toml -- --check
cargo clippy --manifest-path tools/migrate/Cargo.toml --all-targets --locked -- -D warnings
cargo test --manifest-path tools/migrate/Cargo.toml --all-targets --locked
```
