# QuantAegis PQC Secure Drop & Policy Cutover (Web/Wasm <-> Python FastAPI)

[English](README.md) · [日本語](README.ja.md)

A minimal, **zero-bundler** browser WebAssembly (`@quantaegis/wasm@0.2.0`, ~442 KiB / `452,796` bytes) <-> Python FastAPI (`quantaegis==0.2.0`) demo showcasing:

- **End-to-end `QAEN` v1 hybrid encryption** in the browser (`X-Wing` / `ML-KEM-768` + `AES-256-GCM`) uses native `qa.Envelope` and `qa.AgileKem` (Wasm ABI v2). Python decrypts with `Envelope.open_with_keyring`. A Wasm build missing these APIs fails at startup.
- **RFC 10073 `MLDSA65-Ed25519-SHA512`** binary-framed signatures for key bundle, submission, and server receipt (including 1-bit tamper checks on both the PQ half and Ed25519 half).
- **Zero-downtime `SecurityPolicy` cutover** (`CRYPTREC_CATEGORY3_PLUS` -> `HYBRID_REQUIRED`) without replacing the keyring.
- **Explicit, honest security & memory-hygiene boundaries** aligned with [`SECURITY.md`](../../SECURITY.md#maturity--production-readiness-status).

> [!NOTE]
> **Pre-`1.0.0` evaluation demo — do not submit real secrets.** An independent third-party cryptographic audit of QuantAegis has not yet been completed. See [`SECURITY.md`](../../SECURITY.md#maturity--production-readiness-status) for the single source of truth on maturity status and verification coverage.

---

## Quick Start (Published PyPI + npm — No Rust or JS Bundler Required)

Requires **Python 3.10+** and **Node.js 20+** (for `npm ci`). Run from `examples/web-wasm-fastapi/`:

```bash
cd examples/web-wasm-fastapi
npm ci --ignore-scripts
python -m venv .venv
```

Install the hash-locked Python dependencies and start the single-worker server:

- **Linux / macOS**:
  ```bash
  .venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements.txt
  .venv/bin/python app.py
  ```
- **Windows (PowerShell)**:
  ```powershell
  .venv\Scripts\python.exe -m pip install --require-hashes --only-binary=:all: -r requirements.txt
  .venv\Scripts\python.exe app.py
  ```

Open **`http://127.0.0.1:8000`** in your browser. The bootstrap panel shows Wasm ABI v2 and Python quantaegis 0.2.0.

### Opting In to Live Policy Cutover (`DEMO_ALLOW_POLICY_TOGGLE=1`)

`POST /api/v1/admin/policy` is **disabled by default (`403`)**. To exercise live cutover locally (`CRYPTREC_CATEGORY3_PLUS` -> `HYBRID_REQUIRED`), opt in explicitly:

- **Linux / macOS**:
  ```bash
  DEMO_ALLOW_POLICY_TOGGLE=1 .venv/bin/python app.py
  ```
- **Windows (PowerShell)**:
  ```powershell
  $env:DEMO_ALLOW_POLICY_TOGGLE = "1"
  .venv\Scripts\python.exe app.py
  ```

Copy the startup `QUANTAEGIS_DEMO_ADMIN_TOKEN=<token>` printed to `stderr` into the UI's token input (kept in JS memory only and cleared on `pagehide`). In production, manage `SecurityPolicy` via signed configuration or KMS — never expose a policy toggle over HTTP.

### Local Checkout Mode (for PRs & CI)

From the repository root, use a separate virtual environment and build both artifacts from the checkout. This requires Rust, its `wasm32-unknown-unknown` target, and maturin. The command below uses the CI dependency lock for FastAPI and the test tools.

```bash
rustup target add wasm32-unknown-unknown
cargo build --locked -p quantaegis-wasm --target wasm32-unknown-unknown --release
python -m venv target/demo-venv
vpy="$PWD/target/demo-venv/bin/python"
"$vpy" -m pip install maturin
"$vpy" -m maturin build --locked --release --interpreter "$vpy" --out target/demo-wheels
"$vpy" -m pip install --require-hashes --only-binary=:all: -r .github/requirements/requirements-demo-ci.txt
"$vpy" -m pip install --no-deps target/demo-wheels/quantaegis-*.whl
QUANTAEGIS_DEMO_LOCAL=1 "$vpy" examples/web-wasm-fastapi/app.py
```

On Windows the interpreter is `target\demo-venv\Scripts\python.exe`. Pass the built wheel's full filename to pip and set `$env:QUANTAEGIS_DEMO_LOCAL = "1"` before running the server. This setting selects the checkout's JS and Wasm files. The interpreter determines which Python package is loaded.

---

## Trust Model & Cryptographic Design

### Honest Trust Anchor
- **Startup-generated server signer**: `app.py` generates a fresh `MLDSA65-Ed25519-SHA512` keypair at startup. Verifying `/api/v1/bootstrap` against the `server_sig_pk` returned in the same `/api/v1/bootstrap` response checks **self-consistency only**. Defending against an active MITM or compromised origin requires **TLS** and an **out-of-band pre-trusted/pinned verifying key** (plus SRI or independently distributed client code).
- **What application-layer PQC protects here**: Harvest-Now-Decrypt-Later (HNDL) resistance behind TLS termination / proxies / storage, and post-hoc cryptographic verification of server receipts under a pinned server key.
- **Ephemeral `client_vk` scope**: The browser's session-ephemeral `MLDSA65-Ed25519` key proves possession of that ephemeral key only — it does **not** authenticate a long-term user identity. Whether a client signature is required is fixed server-side when the challenge is issued (`require_client_signature`), and requests supplying only one of `client_vk_b64u` / `client_sig_b64u` are rejected (`400`).

### Unambiguous Binary Signature Framing & Contexts
All three signed payloads use unsigned 32-bit big-endian (`u32 BE`) length prefixes on the tag, field count, and every variable-length field (`framing.py` and `static/framing.mjs`), verified for exact byte-for-byte identity by shared test vectors (`tests/framing_vectors.json`):

| Payload | `MLDSA65-Ed25519` Context (`<= 255 B`) | Signed Fields |
| :--- | :--- | :--- |
| **Key Bundle** | `quantaegis-demo-keybundle-v1` | `service`, `purpose`, `bundle_id`, `issued_at`, `expires_at`, `"X-Wing"` + raw 1,216 B `ek`, `"ML-KEM-768"` + raw 1,184 B `ek` |
| **Submission** | `quantaegis-demo-submit-v1` | `challenge_id`, `submission_id`, `sha3_256(envelope)` (32 B) |
| **Receipt** | `quantaegis-demo-receipt-v1` | `submission_id`, `challenge_id`, `kem_name`, `aead_name`, `active_policy`, `policy_epoch`, `sha3_256(envelope)` (32 B), `received_at`, `client_signed` |

- **SPKI equivalence**: `ML-KEM-768` RFC 9935 SPKI PEM is derived directly from the verified signed raw `ML-KEM-768` encapsulation key and checked for exact equality with `/api/v1/bootstrap`.
- **Hybrid key formats**: `X-Wing` public keys are exchanged as raw bytes inside the signed key bundle frame, while the server's composite `MLDSA65-Ed25519-SHA512` verifying key (`server_sig_pk`, OID `1.3.6.1.5.5.7.6.48`, RFC 10073) is delivered as Base64url-encoded raw bytes in the top-level `/api/v1/bootstrap` field `server_sig_pk_b64u` outside the signed key bundle frame.
- **Receipt verification**: The browser verifies the receipt signature against `server_sig_pk` **and** strictly matches `submission_id`, `challenge_id`, `kem_name`, `aead_name`, `sha3_256(envelope)`, and `client_signed` against what it sent.

### `QAEN` v1 Wire Format & Submission Pipeline
- Browser sealing (`static/qaen.mjs`) produces `QAEN` v1 envelopes compatible with `Envelope.open_with_keyring` (`X-Wing` / `1120 B` or `ML-KEM-768` / `1088 B`, with `AES-256-GCM` only).
- Server validation order on `POST /api/v1/submissions`:
  1. **Format & suite**: streamed body size limit (`413`), strict JSON schema, canonical unpadded Base64url (re-encode equality), lowercase UUIDv4, exact key/sig lengths, and `Envelope.inspect` suite allowlist (`400`).
  2. **Live challenge & client signature**: verify challenge is active and not expired (`409`), enforce challenge's fixed `require_client_signature` mode, and verify `MLDSA65-Ed25519` signature under bounded concurrency (`400` on `VerificationError`/`InvalidKeyError`).
  3. **Atomic challenge consumption**: inside the lock, re-check TTL and atomically delete the challenge (`409` on expired/reused). **Boundary**: once consumed here, the challenge is never refunded even if Step 4 fails; callers must fetch a fresh challenge to retry.
  4. **Server-reconstructed AAD & policy/epoch open**: reconstruct `expected_aad` from the consumed `challenge_id`, `submission_id`, and allowed inspected `kem_name`; snapshot `(policy, epoch)` and call `Envelope.open_with_keyring` (`422` on `PolicyViolationError`, generic `400` on decryption/authentication failure). Re-check `policy_epoch` upon completion for immediate cutover enforcement, then sign the receipt using the shared `(policy, epoch)`.

---

## Security & Operational Boundaries

- **Single-worker, `reload=False`**: In-memory keys, challenge store (bounded at 1,024 entries, 120 s TTL, rate-limited, bounded crypto concurrency), and policy/epoch state assume a single worker process with `reload=False` and `proxy_headers=False`.
- **Same-Origin & CORS**: CORS is disabled by default (no `Access-Control-Allow-Origin`). State-changing endpoints enforce an allowed loopback `Host`, strict `Origin` equality, `Sec-Fetch-Site: same-origin` (when sent), and `Content-Type: application/json`, and ignore `X-Forwarded-*` headers.
- **Strict CSP & static delivery**:
  - `Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`
  - `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
  - Static and vendor assets are served from an explicit filename allowlist with `.wasm` served as `application/wasm`.
- **No secret/plaintext echo**: Responses, logs, and validation errors never include decrypted plaintext, plaintext previews, plaintext hashes, or secret keys.

---

## Memory Hygiene (Honest Scope)

- **WASM KEM & signature exports**: `@quantaegis/wasm` wipes secret allocations with `quantaegis_wasm_zeroize_free` and scrubs 128 KiB of the WASM shadow stack via `quantaegis_wasm_scrub_stack`. Isolated tests (`wasm/test/quantaegis.test.mjs` and the UI's isolated direct-export probe without monkey-patching `WebAssembly.instantiate`) confirm **0 matches for selected 32-byte secret patterns** — this is a targeted verification check, not a blanket guarantee of zero residue across all browser/OS memory.
- **Native Envelope**: The KEM shared secret and derived AEAD key and nonce stay inside Wasm. The Wasm implementation clears secret buffers and scrubs its shadow stack.
- **JS-owned buffers**: The browser wipes the plaintext byte buffer in a `finally` block and wipes the ephemeral signing key on rotation and `pagehide`.
- **Out of scope**: DOM `<textarea>` strings, immutable JS strings, and Python immutable `bytes` (`dk`, `sk`, decrypted plaintext) cannot be zeroized by application code.

---

## Running the Automated Test Suite

From `examples/web-wasm-fastapi/`:

```bash
# Python FastAPI unit & security boundary tests
.venv/bin/python -m pytest -v tests/test_api.py

# Native Wasm <-> FastAPI end-to-end interoperability
npm test
```

For checkout testing, set `QUANTAEGIS_DEMO_LOCAL=1` for both suites and `DEMO_PYTHON` to the checkout virtual environment's absolute Python path for `npm test`. The suites cover the archived QAEN v1 fixture, both KEMs, wrong AAD, replay and policy cutover. The Node suite also checks that FastAPI serves the selected mode's exact JS and Wasm bytes.

---

## Feedback

Tried the demo or hit a snag? Share non-security feedback via the [Demo Feedback issue template](https://github.com/PyRin-c/quantaegis/issues/new?template=demo_feedback.yml) (never post suspected vulnerabilities publicly — use [GitHub Private Vulnerability Reporting](https://github.com/PyRin-c/quantaegis/security/advisories/new)).
