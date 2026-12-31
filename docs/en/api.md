# Binding support

| Feature | Rust | Python | C ABI | JS/WASM |
| --- | --- | --- | --- | --- |
| ML-KEM-512 / 768 / 1024 and X-Wing | All | All | All | All |
| ML-DSA-44 / 65 / 87 and MLDSA65-Ed25519-SHA512 | All | All | All | All |
| SLH-DSA-SHAKE (128 / 192 / 256) | s and f | s and f | s and f | f |
| SHA3-256 / 512 and SHAKE128 / 256 | All four | All four | All four | SHA3-256 and SHAKE256 |
| Envelope, policy checks and key rotation | SDK (`QAEN` v1/v2, `KemKeyring` O(1) `kid`) | SDK (`QAEN` v1/v2, `KemKeyring` O(1) `kid`) | — | Envelope (`QAEN` v1/v2, `createKeyring` handle) + AgileKem + SecurityPolicy |
| Streaming authenticated encryption (`QAEN` v2 `FLAG_STREAM`) | SDK (`EnvelopeStreamSealer` / `EnvelopeStreamOpener`, `KemKeyring::open_stream`) | `EnvelopeStreamSealer` / `EnvelopeStreamOpener`, `seal_stream_iter` / `open_stream_iter`, `KemKeyring.open_stream` | — | `Envelope.createStreamSealer` / `createStreamOpener`, `ring.openStream`, Web Streams `createSealTransformStream` / `createOpenTransformStream` |
| Experimental IETF HPKE Base one-shot (`ML-KEM-768`, `MLKEM768-X25519`) | SDK (`hpke` feature, opt-in) | `HpkeBase` | — | `HpkeBase` |
| Standards-track multi-recipient CMS (`RFC 9629` + `RFC 9936` `AuthEnvelopedData`, ML-KEM-512/768/1024) | SDK (`cms` feature, opt-in) | `CmsAuthEnvelopedData` (DER & PEM) | — | `qa.Cms` (DER & PEM) |
| Convert raw keys and signatures to and from Agile frames | SDK | SDK | — | AgileKem |
| SPKI / PKCS#8 DER and PEM for ML-KEM, ML-DSA and SLH-DSA | SDK | SDK | — | — |
| Direct SHA-256, HMAC-SHA-256 and HMAC_DRBG calls | drbg crate | — | — | — |

Choose your interface: [Rust crates](rust.md) · [Python classes and exceptions](python.md) · [C functions and buffers](c.md) · [JS/WASM initialization and types](wasm.md).

Key representations depend on the entry point. For example, Python's `MlKem768.keygen()` returns raw keys, while `Envelope.generate_keypair()` returns keys with algorithm-identifying headers. Use the matching reader when loading saved keys.

Rust SDK, Python, and JS/WASM share QuantAegis-specific formats for `QAEN` v1/v2 one-shot & streaming envelopes and `AgileKem` (`QAPK`/`QASK`) keys, the experimental one-shot IETF `HpkeBase` API (`RFC 9180` + `draft-ietf-hpke-pq-05`: `ML-KEM-768` `0x0041` and `MLKEM768-X25519` `0x647A` with `HKDF-SHA256` and `AES-256-GCM`), and standards-track multi-recipient CMS `AuthEnvelopedData` (`RFC 9629` + `RFC 9936` DER & PEM for ML-KEM-512/768/1024); Rust SDK and Python also share Agile signature frames (`QAVK`/`QASG`/`QADS`). C works with the individual algorithms' raw keys, KEM ciphertexts and signatures. The standard key codecs cover the three non-hybrid families in the table. Python's ML-KEM and ML-DSA PKCS#8 encoders take a 64-byte or 32-byte seed respectively. The expanded private key returned by `keygen()` cannot be passed to these encoders.

| Operation | Available interfaces |
| --- | --- |
| Streaming ML-DSA External-μ | Rust primitives and Python |
| Standalone KEM key validation | Rust (`validate_bytes` and typed parsing), Python, C, and JS/WASM (`validateEk` for ML-KEM/X-Wing; `validateDk` for ML-KEM) |
| Deterministic KEM test interfaces | Rust, C and Python support ML-KEM and X-Wing. JS/WASM exposes X-Wing in `qa.hazmat` |
| Streaming SHA-3 / SHAKE | Rust. The bindings provide one-shot calls. Python caps SHAKE output at 16 MiB per call |
