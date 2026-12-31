# Use the SDK

The Rust `quantaegis-sdk` crate and the Python `quantaegis` package provide application APIs for envelope encryption, signing, algorithm policies, and key rotation. Use them when your application needs to keep data readable across a change in keys or algorithms.

| What do you want to do? | API to use |
| --- | --- |
| Encrypt a message or stored record for a recipient and bind it to an order ID | Use `Envelope.seal_v2` / `Envelope.open_auto` (or frozen v1 `Envelope.seal` / `Envelope.open`) for authenticated encryption, AAD, optional `kid`, and size limits |
| Encrypt or decrypt a large file or continuous stream without buffering it in memory | Use QAEN v2 streaming (`EnvelopeStreamSealer` / `EnvelopeStreamOpener` in Rust and Python, `seal_stream_iter` / `open_stream_iter` in Python, or `Envelope.createSealTransformStream` / `createOpenTransformStream` in JS/WASM). Treat yielded chunks as provisional until `finish()` confirms EOF |
| Interoperate one-shot with an external standard HPKE peer (Go `crypto/hpke`, etc.) | Use `HpkeBase.seal` / `HpkeBase.open` (opt-in `hpke` feature in Rust; `HpkeBase` in Python and JS/WASM) with `ML-KEM-768` or `MLKEM768-X25519` |
| Produce or consume standards-track multi-recipient PKI/CMS files (`RFC 9629` + `RFC 9936`) | Use `CmsAuthEnvelopedData` (opt-in `cms` feature in Rust; `CmsAuthEnvelopedData` in Python; `qa.Cms` in JS/WASM) for ML-KEM-512/768/1024 with `KEMRecipientInfo`, `HKDF-SHA256`, `AES-KW`, and `AES-GCM` (DER & PEM) |
| Switch to a new key or algorithm while keeping existing data readable | Use `Envelope.open_with_keyring` and `SecurityPolicy` to control the transition and cutover |
| Replace a release signing key and verify signatures from both periods | Use Python's `AgileSignature` or Rust's `AgileSigningKey` and `AgileVerifyingKey` |
| Import a public key from an existing tool | Decode its SPKI with the codec for that algorithm and convert the result to an SDK key |
| Handle capsules or signatures in a format defined by an existing protocol | Use that protocol's implementation and the raw-key or raw-signature APIs for the required algorithm |

The high-level `QAEN` v1/v2 one-shot & streaming envelope, experimental one-shot `HpkeBase`, standards-track multi-recipient CMS (`CmsAuthEnvelopedData` / `qa.Cms`), `AgileKem`, and `SecurityPolicy` APIs are available in Rust, Python, and JS/WASM; agile signature keyrings and standard DER/PEM codecs are available in Rust and Python. For long-lived rotation rings indexed by algorithm and optional O(1) QAEN v2 `kid` with configurable attempt budgets, use `KemKeyring` (Rust/Python) or `Envelope.createKeyring()` (JS/WASM, zeroized on `close()`), and `SignatureKeyring` in Rust and Python. See [binding support](api.md) for full cross-language coverage.

## Basic workflow

For encryption, the recipient generates a key pair and shares the public key through a trusted channel. The sender passes the public key, plaintext, and optional AAD to `seal` (v1) or `seal_v2` (v2 with recipient-key binding, commitment tag, optional 16-byte `kid`, and `EnvelopeOptions` limits). The recipient uses their private key and the same AAD to `open` or `open_auto` the result. For example, a different order ID causes the receiver to reject the message. The application keeps track of the AAD. [Basic encryption example](encrypt.md)

`Envelope` supports both frozen `QAEN` v1 and `QAEN` v2 (one-shot and streaming) formats where both sides use QuantAegis. For standard external interop where both peers agree out-of-band on the suite and `info`, use `HpkeBase`; for standards-track multi-recipient PKI/CMS files (`RFC 9629` + `RFC 9936`), use `CmsAuthEnvelopedData` (`qa.Cms` in JS/WASM). `inspect` / `inspect_detailed` reads unauthenticated metadata from the envelope header (`EnvelopeHeader` exposes `version()`, `kem()`, `aead()`, `kem_ct_len()`, `flags()`, `kid()`, and `has_kid()` in Rust). Use header metadata for routing and use the plaintext only after authenticated decryption succeeds; failed AEAD authentication returns `Error::AuthenticationFailed` in Rust (`DecryptionError` in Python, code `-14` in WASM). [Envelope architecture](architecture.md) · [Python errors and policies](python.md) · [Envelope format in Rustdoc](../rustdoc/quantaegis_sdk/envelope/index.html)

## Migrate stored envelopes to X-Wing

This section covers data already stored in QuantAegis envelopes. For existing systems that use RSA or another classical scheme, see [migration from classical cryptography](legacy-migration.md).

Suppose your service has existing orders encrypted with ML-KEM-768. By choosing policies separately for reads and writes, you can switch new writes to X-Wing while continuing to read stored data.

1. Deploy both recipient keys to the readers first. During the transition, use `CRYPTREC_CATEGORY3_PLUS` to allow both ML-KEM-768 and X-Wing.
2. Write new records with the X-Wing public key and `HYBRID_REQUIRED`.
3. Authenticate and decrypt each stored record with its original AAD, then re-encrypt it with X-Wing. Check that you can open the replacement before writing it in place.
4. Once you have accounted for the records and any backups you need, switch reads to `HYBRID_REQUIRED`. The original ML-KEM envelope now raises `PolicyViolationError`, even if its key is still in the ring.

[Set up Python](encrypt.md#setup), then run the example from the repository root. It creates records in memory. Your application handles writes and replacement in its own data store.

```sh
python docs/examples/migrate_envelopes.py
```

```python
{{#include ../examples/migrate_envelopes.py}}
```

### Run the same migration in Rust

The Rust example uses `AgileKeyPair`, `SecurityPolicy`, and `quantaegis_core::Error`.

```sh
cargo run --locked -p quantaegis-sdk --example envelope_migration
```

```rust
{{#include ../../crates/quantaegis-sdk/examples/envelope_migration.rs}}
```

## Rotate a release signing key

This example switches a publisher from ML-DSA-65 to `MLDSA65-Ed25519-SHA512`. Distribute the new verification key through a trusted channel before publishing releases signed with it. During the transition, verifiers keep both verification keys and pass the same `ctx` when checking either signature. When signing an actual file, the publisher and verifier use the same file bytes.

```sh
python docs/examples/rotate_signing_keys.py
```

```python
{{#include ../examples/rotate_signing_keys.py}}
```

`HYBRID_REQUIRED` restricts algorithms. To retire an earlier key for the same algorithm, remove it from the trusted keyring. If you still need to verify archived releases, retain the appropriate verification keys and policy for those releases. In this example, `AgileSignature.sign` returns a QuantAegis signature with an algorithm identifier. For raw ML-DSA signatures, see the [individual signing API example](sign.md). [Rust signing API](../rustdoc/quantaegis_sdk/signature_agility/index.html)

### Verify a borrowed signature in Rust

Use `AgileSignatureRef::from_wire_bytes` for a framed signature, or `from_raw` for an algorithm and a raw signature. Both check the length and borrow the input. Parsing alone does not authenticate the message. Supply the policy, message and context to `AgileVerifyingKey::verify_ref` for a single key, `verify_with_keyring_ref` for a list of keys, or `SignatureKeyring::verify_ref_with_metadata` for a structured keyring. The same attempt limits apply as for owned signatures.

The `wire_header()` method on `AgileSignatureRef`, verifying keys and signing keys returns an 11-byte header. Write it followed by the raw bytes to serialize without an intermediate `Vec`. Protect and clear the destination when exporting a signing key.

### Reuse KEM key buffers in Rust

On `AgilePublicKey` and `AgileSecretKey`, `parse_wire_bytes(policy, bytes)` checks the header, policy and key and returns the algorithm and a slice of the input. The secret key method `wire_algorithm` reads only the header.

To export a raw key, write the seven bytes from `checked_wire_header(policy, algorithm, raw)` followed by the same validated `raw` bytes. For an existing key object, use `wire_header()`. The caller must protect and clear buffers containing secret keys after use.

## Import an existing public key

When you receive an ML-KEM recipient key in SPKI PEM, first decode it into an algorithm name and raw public key. Then use `AgileKem.public_from_raw` to create the key representation accepted by `Envelope.seal`. This example generates a sample recipient key locally and exports the PEM that the sender would receive.

```sh
python docs/examples/import_recipient_key.py
```

```python
{{#include ../examples/import_recipient_key.py}}
```

Use `AgileKem.public_to_raw` to recover the raw public key when passing it to a standard codec. In Rust, `AgileSignature::from_raw` wraps a raw signature and `raw_bytes` exports its payload. Use the verifying key to authenticate the signature after conversion. The DER key codecs accept canonical lengths through three length octets. PEM readers apply the same size bound to the decoded DER. [Python conversion table](python.md#convert-raw-keys-and-signatures) · [Supported algorithms and key formats](api.md)

This version is a pre-1.0 evaluation release. See the [security policy](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#maturity--production-readiness-status) for API maturity, independent audit status, and verification coverage.
