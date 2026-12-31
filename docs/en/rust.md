# Rust crates

For versions available on crates.io, add the SDK to an application with `cargo add quantaegis-sdk`.

Use `quantaegis-sdk` to encrypt data for a recipient. From the repository root, run `cargo run --locked -p quantaegis-sdk --example envelope`. The example uses OS randomness for key generation and encapsulation and checks the recovered bytes before it exits.

```rust
{{#include ../../crates/quantaegis-sdk/examples/envelope.rs}}
```

`Envelope::seal` returns `Result<Vec<u8>>`. The example propagates errors from key generation, encryption and decryption with `?`. For new deployments, prefer `Envelope::seal_v2` / `Envelope::open_auto` (recipient-key binding, commitment tag, optional 16-byte `kid`, and `EnvelopeOptions` bounds) or `EnvelopeStreamSealer` / `EnvelopeStreamOpener` for large payloads. To enable experimental one-shot IETF HPKE Base (`HpkeBase`) or standards-track multi-recipient CMS (`CmsAuthEnvelopedData`, `RFC 9629` + `RFC 9936`), add the opt-in features: `cargo add quantaegis-sdk --features hpke,cms`. [Envelope methods](../rustdoc/quantaegis_sdk/envelope/struct.Envelope.html) · [Error variants](../rustdoc/quantaegis_core/error/enum.Error.html)

See the [Rust SDK migration example](sdk.md#run-the-same-migration-in-rust) for how to switch stored data to X-Wing and enforce the cutover policy.

For files that also require sender authentication, try the [Rust vault CLI](https://github.com/PyRin-c/quantaegis/blob/main/examples/rust-vault-cli/README.md). It verifies a signed record ID and payload before publishing any plaintext or migrated envelope.

For lower-level operations, consult the crate documentation built from this checkout. [ML-KEM](../rustdoc/quantaegis_ml_kem/index.html) · [ML-DSA](../rustdoc/quantaegis_ml_dsa/index.html) · [SLH-DSA](../rustdoc/quantaegis_slh_dsa/index.html) · [Hybrid schemes](../rustdoc/quantaegis_hybrid/index.html) · [SHA-3](../rustdoc/quantaegis_sha3/index.html) · [DRBG](../rustdoc/quantaegis_drbg/index.html)

`Envelope::open` checks the header's KEM against the policy and the recipient key before authenticating the body. A packet can therefore produce `Error::PolicyViolation` or `Error::InvalidDecapsulationKey` before AEAD verification. When calling primitives directly, provide your own `CryptoRng` implementation.

For streaming ML-DSA, `VerifyingKey::mu_hasher_from_bytes` and `SigningKey::mu_hasher_from_bytes` initialize the hasher from borrowed key bytes.

On a small stack, use `sign_into`, `sign_deterministic_into`, and `verify_bytes` with a caller-supplied signature buffer for [ML-DSA](ml-dsa.md) and [SLH-DSA](slh-dsa.md).

## SHAKE output and state reuse

With `quantaegis_sha3::Shake128` and `Shake256`, pass each input chunk to `update` in order. To get the entire output in one call, use `finalize_xof_into`. It clears the internal state after writing the output. The next `update` starts a new message. Earlier versions left reuse after this call unspecified. If your code also runs on those versions, create a fresh instance for each message.

To read successive parts of a single output stream, call `finalize_xof` and then call `squeeze` repeatedly on the reader it returns.
