![QuantAegis — Post-Quantum Cryptography Toolkit](https://raw.githubusercontent.com/PyRin-c/quantaegis/main/assets/banner.svg)

# QuantAegis for Python

Pure-Rust **Post-Quantum Cryptography (PQC)** toolkit and crypto-agility migration SDK for Python — built on a `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency Layer 1 PQC core with pre-built wheels across Linux, macOS, and Windows.

[User Guide (EN)](https://pyrin-c.github.io/quantaegis/en/) · [Python API Guide (EN)](https://pyrin-c.github.io/quantaegis/en/python.html) · [日本語ガイド](https://pyrin-c.github.io/quantaegis/ja/) · [GitHub](https://github.com/PyRin-c/quantaegis) · [Security Policy](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md) · [Changelog](https://github.com/PyRin-c/quantaegis/blob/main/CHANGELOG.md)

> **Pre-`1.0.0` notice:** QuantAegis is currently pre-`1.0.0` (`0.x`). An independent third-party cryptographic audit has not yet been completed; please take this into account when evaluating or deploying pre-`1.0.0` releases. Current maturity status and verification evidence are tracked in [SECURITY.md](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#maturity--production-readiness-status).

## Installation

```bash
pip install quantaegis
```

With [uv](https://docs.astral.sh/uv/):

```bash
uv add quantaegis
```

### Pre-built Wheel Coverage

| Dimension | Supported Targets |
| :--- | :--- |
| **CPython (GIL)** | CPython 3.10–3.15 (`cp310-abi3`) on Linux (`manylinux`, `musllinux` — `x86_64`, `aarch64`), macOS (`arm64`, `x86_64`), and Windows (`x64`, `arm64`) |
| **CPython (Free-threaded)** | `3.14t` (version-specific `cp314-cp314t`) and `3.15t+` (`abi3t` / `cp315-abi3.abi3t`) on Linux (`manylinux`, `musllinux` — `x86_64`, `aarch64`), macOS (`arm64`, `x86_64`), and Windows (`x64`, `arm64`) |
| **PyPy** | PyPy 3.11 on Linux `manylinux` (`x86_64`, `aarch64`), macOS (`arm64`, `x86_64`), and Windows `x64` only (no `musllinux` or Windows `arm64` wheels) |
| **Typing** | PEP 561 inline type stubs (`py.typed` / `_native.pyi`) |

## Quick Start

### Authenticated Envelope Encryption & Key Rotation

Use `Envelope` with `SecurityPolicy` to encrypt data and migrate smoothly from ML-KEM-768 to hybrid X-Wing using a keyring:

```python
from quantaegis import Envelope, SecurityPolicy

# Stage 1: Existing ML-KEM-768 keypair
old_pk, old_sk = Envelope.generate_keypair("ml-kem-768")
legacy_packet = Envelope.seal(old_pk, b"archived-record", aad=b"record-1")

# Stage 2: Introduce hybrid X-Wing while keeping legacy packets readable
xwing_pk, xwing_sk = Envelope.generate_keypair("x-wing")
new_packet = Envelope.seal(
    xwing_pk,
    b"new-record",
    aad=b"record-2",
    policy=SecurityPolicy.HYBRID_REQUIRED,
)

# Decrypt both generations with a single rotation keyring
assert Envelope.open_with_keyring([xwing_sk, old_sk], legacy_packet, aad=b"record-1") == b"archived-record"
assert Envelope.open_with_keyring([xwing_sk, old_sk], new_packet, aad=b"record-2") == b"new-record"
```

For new deployments, `Envelope.seal_v2` / `Envelope.open_auto` add recipient public-key binding, key commitment, optional 16-byte `kid` (with O(1) lookup in `KemKeyring`), and default size bounds (`16 MiB` plaintext / `1 MiB` AAD). For large payloads, use `EnvelopeStreamSealer` / `EnvelopeStreamOpener` (or `seal_stream_iter` / `open_stream_iter`) and treat yielded chunks as provisional until `finish()` confirms EOF. For external standard interop, use `HpkeBase` (RFC 9180 Base one-shot) or `CmsAuthEnvelopedData` (RFC 9629 / RFC 9936 multi-recipient CMS DER & PEM).

### Key Encapsulation (ML-KEM-768 & X-Wing)

```python
from quantaegis import MlKem768, XWing

ek, dk = MlKem768.keygen()
ct, ss_sender = MlKem768.encaps(ek)
assert MlKem768.decaps(dk, ct) == ss_sender

# Hybrid KEM (ML-KEM-768 + X25519)
x_ek, x_dk = XWing.keygen()
x_ct, x_ss = XWing.encaps(x_ek)
assert XWing.decaps(x_dk, x_ct) == x_ss
```

### Digital Signatures (ML-DSA-65 & Hybrid Composite)

```python
from quantaegis import MlDsa65, MlDsa65Ed25519

pk, sk = MlDsa65.keygen()
sig = MlDsa65.sign(sk, b"release-artifact", ctx=b"v1")
MlDsa65.verify(pk, b"release-artifact", sig, ctx=b"v1")

# Hybrid composite signature (RFC 10073: ML-DSA-65 + Ed25519)
c_pk, c_sk = MlDsa65Ed25519.keygen()
c_sig = MlDsa65Ed25519.sign(c_sk, b"release-artifact", ctx=b"v1")
MlDsa65Ed25519.verify(c_pk, b"release-artifact", c_sig, ctx=b"v1")
```

### Standard Key Interchange (SPKI / PKCS#8 PEM & DER)

```python
from quantaegis import MlKem768, ml_kem_public_from_spki_pem, ml_kem_public_to_spki_pem

ek, _ = MlKem768.keygen()
pem = ml_kem_public_to_spki_pem("ml-kem-768", ek)
algorithm, decoded_ek = ml_kem_public_from_spki_pem(pem)
assert algorithm == "ML-KEM-768" and decoded_ek == ek
```

`AgileKem` converts raw public and private KEM keys with `public_from_raw` / `public_to_raw` and `secret_from_raw` / `secret_to_raw`. `AgileSignature` provides `verifying_*_raw`, `signing_*_raw` and `signature_*_raw` conversions with the same `policy` argument. `MlDsa65Ed25519.SEED_LEN` gives the length accepted by `from_seed`. [Conversion methods and exceptions](https://pyrin-c.github.io/quantaegis/en/python.html#convert-raw-keys-and-signatures)

## Implemented Standards

| Standard | Algorithms / APIs | Role |
| :--- | :--- | :--- |
| **FIPS 202** | `sha3_256`, `sha3_512`, `shake128`, `shake256` | Hash / XOF |
| **FIPS 203** | `MlKem512`, `MlKem768`, `MlKem1024` | Key Encapsulation (KEM) |
| **CFRG `draft-11`** | `XWing` (`ML-KEM-768` + `X25519`) | Hybrid KEM |
| **FIPS 204** | `MlDsa44`, `MlDsa65`, `MlDsa87`, `MlDsaMuHasher` | Digital Signature (+ streaming External-mu) |
| **FIPS 205** | `SlhDsaShake128s/f`, `SlhDsaShake192s/f`, `SlhDsaShake256s/f` | Stateless Hash-Based Signature |
| **RFC 10073** | `MlDsa65Ed25519` (`id-MLDSA65-Ed25519-SHA512`) | Composite Hybrid Signature |
| **RFC 5958 / 9881 / 9909 / 9935** | `ml_kem_*`, `ml_dsa_*`, `slh_dsa_*` SPKI & PKCS#8 codecs | Standard PEM / DER Key Interchange |
| **RFC 9180 / `draft-ietf-hpke-pq-05`** | `HpkeBase` (`ML-KEM-768`, `MLKEM768-X25519` + `HKDF-SHA256` + `AES-256-GCM`) | Experimental One-Shot Standard Interop |
| **RFC 9629 / 9936 / 5083 / 5084 / 3394** | `CmsAuthEnvelopedData` (ML-KEM-512/768/1024 + `HKDF-SHA256` + `AES-KW` + `AES-GCM`, DER & PEM) | Standards-Track Multi-Recipient CMS |
| **Migration SDK** | `Envelope` (`QAEN` v1/v2), `EnvelopeStreamSealer` / `EnvelopeStreamOpener` (`seal_stream_iter` / `open_stream_iter`), `KemKeyring` (O(1) `kid`), `AgileKem`, `AgileSignature`, `SignatureKeyring`, `SecurityPolicy` | Crypto-Agility, Streaming AEAD & Keyrings |

## Security & Memory Hygiene Notes

- **Verified Core & Layered Architecture:** Layer 1 core primitives (`SHA-3`/`SHAKE`, `ML-KEM`, `ML-DSA`, and `SLH-DSA`) are implemented in pure Rust with `#![no_std]`, `#![forbid(unsafe_code)]`, zero external runtime dependencies, and a 4-target release assembly audit (`x86_64`, `aarch64`, `wasm32`, `thumbv7em`). Layer 2 builds hybrid schemes (`XWing`, `MlDsa65Ed25519`) and crypto-agile `Envelope` encryption on top of Layer 1. Verification across the repository includes 6,499 official NIST ACVP (FIPS 180-4/198-1/202/203/204/205 & SP 800-90A), Wycheproof v1, X-Wing (`draft-11`), and RFC 10073 vectors plus bidirectional Go standard library interoperability checks for ML-KEM and ML-DSA. See [SECURITY.md](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#evidence-for-the-current-stage) for full verification scope.
- The native binding uses drop guards for its temporary buffers, including secret key copies, opened plaintext, and SHAKE output. The Python allocator owns the immutable `bytes` and `str` returned to callers. Keep their lifetime short and avoid logging or unnecessary copies.
- `Envelope.seal`, `Envelope.open` and `Envelope.open_with_keyring` raise `MemoryError` if Python cannot allocate the result `bytes`.
- **Policy Defaults:** `SecurityPolicy.CRYPTREC_CATEGORY3_PLUS` is the default for SDK key generation, decryption, and key decoding (excluding Category 1/2 algorithms such as `ml-kem-512` and `ml-dsa-44` unless an explicit `policy` is passed).
- **Hazardous APIs:** Deterministic caller-randomness (`*_derand`) functions for KAT verification are isolated in `quantaegis.hazmat` and should not be used in production code.
- **Structured Exceptions:** Cryptographic, policy, and serialization failures raise exceptions inheriting from `QuantAegisError(ValueError)` (`VerificationError`, `DecryptionError`, `InvalidKeyError`, `InvalidCiphertextError`, `PolicyViolationError`, `SerializationError`, `UnsupportedAlgorithmError`).

## Documentation & Resources

- **User Guide (English):** https://pyrin-c.github.io/quantaegis/en/
- **Python Reference (English):** https://pyrin-c.github.io/quantaegis/en/python.html
- **日本語ガイド:** https://pyrin-c.github.io/quantaegis/ja/
- **Python リファレンス (日本語):** https://pyrin-c.github.io/quantaegis/ja/python.html
- **Source Repository (Rust / C ABI / Python / WebAssembly):** https://github.com/PyRin-c/quantaegis
- **Security Policy & Vulnerability Reporting:** https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md
- **Release & Versioning Policy:** https://github.com/PyRin-c/quantaegis/blob/main/RELEASING.md
- **Changelog:** https://github.com/PyRin-c/quantaegis/blob/main/CHANGELOG.md

## License

Licensed under the **Apache License, Version 2.0** ([LICENSE](https://github.com/PyRin-c/quantaegis/blob/main/LICENSE)).
