# Combine two key establishment schemes with X-Wing

X-Wing is a hybrid KEM that combines ML-KEM-768 with the X25519 elliptic-curve key agreement function. The sender uses the recipient's combined public key to produce an ML-KEM ciphertext and an ephemeral X25519 public key. Both parties use the combiner defined in the specification to derive the same 32-byte secret from the two shared values and the relevant public keys.

How it works · [X-Wing key combination](x-wing-mechanism.md)

QuantAegis implements revision 11 of the Internet-Draft. The public key is 1,216 bytes, the private key is 32 bytes, and the ciphertext is 1,120 bytes. When checking interoperability, confirm that the other implementation targets the same revision.

In Rust, use `xwing::EncapsulationKey::validate_bytes` to check the public key length and ML-KEM component without copying the key. `xwing::DecapsulationKey::validate_bytes` checks that the private seed is 32 bytes long.

Agile KEM keys and `QAEN` v1/v2 envelopes store the draft-11 identifier `0x0201`. If the final RFC is incompatible, it will use a new identifier and `0x0201` will remain readable for draft-11 data. [Release compatibility policy](https://github.com/PyRin-c/quantaegis/blob/main/RELEASING.md#4-draft-standard-compatibility-policy)

```python
from quantaegis import XWing

ek, dk = XWing.keygen()
ct, shared = XWing.encaps(ek)
assert XWing.decaps(dk, ct) == shared
```

To encrypt application data, use `Envelope.generate_keypair("x-wing")` in the encryption tutorial's key generation step. The SDK's `hybrid_required` policy restricts KEMs to X-Wing. [Encryption example](encrypt.md) · [Rust API](../rustdoc/quantaegis_hybrid/xwing/index.html) · [X-Wing draft-11](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11)

In Rust, pass a typed decapsulation key and a received ciphertext slice to `XWing::decaps_bytes`. It borrows the ciphertext after checking its 1,120-byte length. A length mismatch returns the same `Error::InvalidLength` as `Ciphertext::from_bytes`.
