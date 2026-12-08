# QuantAegis RFC 9964 Pure ML-DSA-65 Backchannel JWT, Key Rotation & BFF Cookie Boundary

[English](README.md) · [日本語](README.ja.md) · [Examples Guide](https://pyrin-c.github.io/quantaegis/en/examples.html)

A zero-extra-dependency Python (`quantaegis` + standard library) example demonstrating **RFC 9964 pure `ML-DSA-65` service-to-service (backchannel) JWT issuance & strict verification**, **3-stage zero-downtime key rotation**, and the **BFF (Backend-for-Frontend) 4 KB browser cookie boundary**.

- **Pure RFC 9964 `ML-DSA-65` only**: Composite signatures (`MLDSA65-Ed25519`) and custom JOSE `alg` values are intentionally excluded. Every key, thumbprint, and signature follows RFC 9964 §§3–6 verbatim (`alg: "ML-DSA-65"`, `kty: "AKP"`, raw 1,952-byte `pub`, 32-byte seed `priv`, empty `ctx = b""`, raw 3,309-byte signature, and RFC 7638 / RFC 9964 §6 `{"alg","kty","pub"}` thumbprints).
- **Zero extra runtime dependencies**: Uses only `quantaegis==0.2.0` (hash-pinned in [`requirements.txt`](requirements.txt)) and Python's standard library.

> [!NOTE]
> **Pre-`1.0.0` evaluation example.** An independent third-party cryptographic audit of QuantAegis has not yet been completed, and this example is not FIPS 140-3 validated. See [`SECURITY.md`](../../SECURITY.md#maturity--production-readiness-status) for maturity status and verification coverage.

---

## Architecture: Two Verification Layers + BFF Boundary

### 1. Layer 1 — Pure RFC 9964 `ML-DSA-65` JWS (`verify_jws_compact`)
- Verifies compact JWS signatures directly over the **raw ASCII `protected64.payload64` wire bytes** without re-serializing JSON, using pure ML-DSA-65 with empty context (`ctx = b""`).
- Verified verbatim against the official **RFC 9964 Appendix A.1 Figure 4** ML-DSA-65 test vector ([`fixtures/rfc9964_fig4_mldsa65.json`](fixtures/rfc9964_fig4_mldsa65.json)), including 32-byte seed derivation, 1,952-byte `pub`, 3,309-byte signature, and AKP JWK Thumbprint `Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM`.

### 2. Layer 2 — Strict Backchannel JWT Verifier (`BackchannelJwtVerifier`)
- **Intentionally rejects RFC 9964 Appendix A.1 Figure 4** (whose protected header omits `typ` and whose payload is plaintext rather than a JWT claims object); all acceptance/rejection tests use well-formed backchannel JWTs.
- Enforces RFC 8725 §3 & RFC 7797 hardening rules:
  - Compact 3-segment ASCII token within a strict size cap (`12,288` B default) checked **before** decoding or parsing.
  - Strict unpadded Base64url decoding verified by exact canonical re-encoding match (rejects `=`, non-Base64url chars, trailing newlines, and non-canonical trailing bits).
  - Strict UTF-8 JSON object parsing rejecting **duplicate JSON members** (at any nesting depth in headers, claims, and JWKs), **non-standard JSON constants** (`NaN`, `Infinity`, `-Infinity`), and **non-finite JSON numbers** such as `1e400` (which Python's `float()` overflows to `inf`); issuance also enforces `allow_nan=False`.
  - Explicit typing fixed to `typ == "quantaegis-backchannel+jwt"` (RFC 8725 §3.11) and `alg == "ML-DSA-65"`.
  - Unconditionally rejects `b64` (RFC 7797), `crit`, and in-token key references (`jku`, `jwk`, `x5u`, `x5c`, `x5t`, `x5t#S256`).
  - Checks that `kid` and `iss` are **strictly non-empty `str` objects before any dictionary lookup** (preventing unhashable-type errors or type confusion).
  - Uses `(iss, kid)` solely as an index into a **fixed local trust table** (`LocalTrustTable`), enforces 3-way `alg` equality (header == JWK == local policy == `"ML-DSA-65"`), and verifies against **that single unique key** (`MlDsa65.verify`, or `AgileSignature.verifying_from_raw` / `signature_from_raw` + single-key `AgileSignature.verify_with_keyring([vk], ...)`).
    - **Policy note**: `SecurityPolicy.HYBRID_REQUIRED` rejects pure `ML-DSA-65` with `PolicyViolationError` consistently on **both** verification paths (direct `MlDsa65.verify` and `AgileSignature.verify_with_keyring`) because pure ML-DSA-65 is not a hybrid scheme; use `SecurityPolicy.CRYPTREC_CATEGORY3_PLUS` (the default) for pure RFC 9964 ML-DSA-65.
  - Validates `iss`–`sub` authorization, expected `aud`, `jti`, strict integer `iat`/`exp`/`nbf` (rejecting `bool` and explicit `nbf: null`), clock skew, and maximum lifetime **strictly after** cryptographic signature verification succeeds.

### 3. Three-Stage Zero-Downtime Key Rotation
1. **Stage 1 (Pre-distribution)**: Add the new public AKP JWK (`k2`) to `LocalTrustTable` via `add_public_key()` while the issuer still signs with `k1`.
2. **Stage 2 (Signing cutover)**: Switch the issuer to sign new backchannel JWTs with `k2` while `k1` remains trusted; both in-flight `k1` tokens and new `k2` tokens verify cleanly.
3. **Stage 3 (Retirement after full wait window)**: After `max_lifetime + clock_skew + cache_ttl` has elapsed from cutover (`t_retire`), at that **same timestamp**:
   - **Before removing `k1`**: old `k1` tokens are rejected as `TokenExpiredError` (`code="token_expired"`), confirming all legitimate in-flight `k1` tokens have already expired.
   - **After removing `k1` via `remove_public_key()`**: the **identical** old `k1` token is rejected with `UnknownKeyError` (`code="unknown_or_retired_kid"`), distinctly separated from `TokenExpiredError` (`code="token_expired"`), while fresh `k2` tokens are accepted.

### 4. BFF 4 KB Browser Cookie Boundary & Same-Fixture ASCII Byte Length Comparison

An RFC 9964 pure `ML-DSA-65` JWT carries a 3,309-byte raw signature (4,412 ASCII characters in Base64url) and **exceeds the 4,096-byte minimum user-agent interoperability baseline of RFC 6265 §6.1** (also enforced as a `name + value` limit by browsers such as Chromium) even with only 6 short claims (`iss`, `sub`, `aud`, `iat`, `exp`, `jti`). Therefore:

- **ML-DSA-65 JWTs are strictly server-to-server (backchannel) tokens and are never sent to browsers.**
- **Browsers receive only an opaque 32-byte CSPRNG session ID** (43-character unpadded Base64url) inside:
  ```http
  Set-Cookie: __Host-session=<43-char-opaque-id>; Secure; HttpOnly; Path=/; SameSite=Lax
  ```
  (`Domain` is intentionally omitted per RFC 6265bis `__Host-` prefix rules; the `Set-Cookie` field value is **98 ASCII bytes**, and the `Set-Cookie: ` header line excluding CRLF is **110 ASCII bytes**.)
- The BFF stores only the SHA-256 digest of the opaque session ID mapped to the authenticated subject and mints short-lived `ML-DSA-65` backchannel JWTs only on internal service calls. **TLS termination, session rotation/revocation, and CSRF protection remain BFF responsibilities.**

Measured ASCII byte lengths on the identical 6-claim fixture (`measure_same_fixture_sizes()`):

| Format | Raw Sig (B) | Compact Token / ID (ASCII B) | `Set-Cookie` Field Value (ASCII B) | `Authorization: Bearer ...` Line (ASCII B, excl. CRLF) | Fits 4,096 B Baseline? |
| :--- | ---: | ---: | ---: | ---: | :---: |
| Ed25519 JWT (RFC 8037 wire-size ref) | 64 | 434 | 489 | 456 | YES |
| ML-DSA-44 JWT (`MlDsa44.sign`) | 2,420 | 3,581 | 3,636 | 3,603 | YES (460 B margin) |
| **ML-DSA-65 JWT (`MlDsa65.sign`)** | **3,309** | **4,766** | **4,821** | **4,788** | **NO (> 4,096 B)** |
| **BFF opaque `__Host-session`** | **0** | **43** | **98** *(line: 110)* | — | **YES** |

---

## Quick Start

### Install & Run (Published PyPI Wheel, Hash-Pinned)

Run from `examples/pqc-jwt-backchannel/`:

- **Linux / macOS**:
  ```bash
  cd examples/pqc-jwt-backchannel
  python3 -m venv .venv
  .venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements.txt
  .venv/bin/python pqc_jwt_backchannel.py
  .venv/bin/python -m unittest discover -s tests -v
  ```
- **Windows (PowerShell)**:
  ```powershell
  cd examples\pqc-jwt-backchannel
  python -m venv .venv
  .venv\Scripts\python.exe -m pip install --require-hashes --only-binary=:all: -r requirements.txt
  .venv\Scripts\python.exe pqc_jwt_backchannel.py
  .venv\Scripts\python.exe -m unittest discover -s tests -v
  ```

### Local Checkout Mode (for PRs & CI)

When testing an unreleased checkout, install the locally built wheel with `--no-deps` so the published PyPI pin does not overwrite your local build:

```bash
.venv/bin/python -m pip install --no-deps --force-reinstall path/to/quantaegis-*.whl
.venv/bin/python examples/pqc-jwt-backchannel/pqc_jwt_backchannel.py
.venv/bin/python -m unittest discover -s examples/pqc-jwt-backchannel/tests -v
```

---

## Automated Tests & Independent Node.js `>= 24.6` Interop

All tests run with Python's standard-library `unittest` (zero extra dependencies):

1. **`tests/test_pqc_jwt_backchannel.py`**:
   - RFC 9964 Appendix A.1 Figure 4: Layer 1 JWS PASS + 1-byte tamper rejection (signature, payload, header) + raw non-canonical JSON wire-byte preservation + Layer 2 strict JWT rejection.
   - Strict JWT security regressions: identical `kid` across two issuers (issuer isolation), non-string `iss`/`kid` rejected before dict lookup, wrong `typ`/`alg`/`aud`/`sub`, signature verification strictly before claim validation, top-level & nested duplicate JSON keys (header, claims, JWK), `NaN`/`Infinity` and non-finite JSON numbers (`1e400`/`-1e400` on parse and `allow_nan=False` on issuance), `b64`/`crit`/`jwk`/`jku`/`x5u`/`x5c`, padded/non-canonical Base64url, trailing newline, expired tokens, future `iat`, lifetime cap, boolean `iat`/`exp`, explicit `nbf: null`, oversized input, and `SecurityPolicy.HYBRID_REQUIRED` rejecting pure ML-DSA-65 on both direct and `AgileSignature` verification paths.
   - 3-stage zero-downtime key rotation proving that at the same `t_retire = t_cutover + max_lifetime + clock_skew + cache_ttl` timestamp, the old `k1` token fails as `TokenExpiredError` (`token_expired`) before retirement, the identical token fails as `UnknownKeyError` (`unknown_or_retired_kid`) after retiring `k1`, and fresh `k2` tokens verify cleanly.
   - BFF cookie boundary (`98` B value / `110` B `Set-Cookie:` line, JWT-in-cookie rejection) and same-fixture ASCII byte length comparison.
2. **`tests/test_node_interop.py` (Conditional Independent Peer: Node.js `>= 24.6`)**:
   - Exercises bidirectional pure `ML-DSA-65` AKP JWK & JWS/JWT interop against Node.js `node:crypto` via [`node_interop_peer.mjs`](node_interop_peer.mjs) (Python -> Node verify + tamper reject, Node -> Python strict JWT verify + tamper reject, and Node verifying RFC 9964 Figure 4).
   - Node.js added ML-DSA `KeyObject` / AKP JWK support in **Node 24.6.0**. On CI runners running Node 22 (or environments without Node `>= 24.6`), this test skips automatically with a clear version message.
3. **`tests/test_ci_trigger.py`**:
   - Verifies `.github/scripts/check_pqc_jwt_trigger.py` (git-diff integration tests skip automatically if `git` is absent or the example is copied outside the repository).

---

## Operational Notes & Out of Scope

- **Replay prevention (`jti`)**: Validating that `jti` is present does **not** by itself prevent replay within a token's validity window. Preventing replay requires a server-side consumed-`jti` state store (e.g., bounded TTL cache/Redis) shared across verifier instances.
- **Header & proxy limits**: An ML-DSA-65 `Authorization: Bearer <jwt>` header is ~4.8 KB even for 6 short claims (and larger with extra claims). Verify reverse-proxy, load-balancer, ingress, and service-mesh header-size limits (and total request header budgets) before deploying backchannel ML-DSA-65 JWTs, and confirm browser cookie acceptance if testing any client boundary.
- **Python memory hygiene**: QuantAegis wipes native Rust secret buffers on exit, but Python `bytes` and `str` objects (`seed`, `sk`, private JWKs) are immutable and owned by the Python allocator, so the library cannot zeroize them.
- **Out of scope**:
  - Offline software licensing / long-lived signed release manifests (see [`examples/c11-ffi-quickstart/`](../c11-ffi-quickstart/README.md) for domain-separated binary manifests).
  - Composite / hybrid JOSE algorithms (no IETF RFC exists for `MLDSA65-Ed25519` JWS).
  - Remote JWKS fetching, OAuth 2.0 / OIDC protocol flows, browser-side JWT storage, and FIPS 140-3 certification.
