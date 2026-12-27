# Derive a shared secret with ML-KEM

ML-KEM is the key encapsulation mechanism defined in FIPS 203. The recipient generates an encapsulation key `ek` to share and a decapsulation key `dk` to keep private. The sender encapsulates with `ek`, sends the resulting ciphertext `ct`, and keeps the shared secret. The recipient decapsulates `ct` with `dk` to obtain the same 32-byte shared secret. The scheme's security rests on the difficulty of recovering a secret from noisy equations over a lattice.

How it works · [ML-KEM key and ciphertext flow](ml-kem-mechanism.md)

| Parameter set | Public key (bytes) | Ciphertext (bytes) | Python class |
| --- | ---: | ---: | --- |
| ML-KEM-512 | 800 | 768 | `MlKem512` |
| ML-KEM-768 | 1184 | 1088 | `MlKem768` |
| ML-KEM-1024 | 1568 | 1568 | `MlKem1024` |

```python
from quantaegis import MlKem768

ek, dk = MlKem768.keygen()
ct, sender_secret = MlKem768.encaps(ek)
assert MlKem768.decaps(dk, ct) == sender_secret
```

If a ciphertext of the correct length fails the internal consistency check, decapsulation returns an alternative 32-byte value derived from the private key and the ciphertext. This is called implicit rejection. The return value is 32 bytes in either case, with no separate indication of whether the check passed. When receiving encrypted application data, use the SDK's `Envelope.open`, which also verifies the authentication tag. [Encryption example](encrypt.md) · [Rust API](../rustdoc/quantaegis_ml_kem/index.html) · [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203)

## Rust buffers and borrowed inputs

For a single operation on encoded inputs, pass the private key and ciphertext slices and a mutable `SharedSecret` to `MlKem768::decaps_bytes_into`. The method validates the key before checking the ciphertext length. Errors leave the output unchanged. Implicit rejection still applies to ciphertexts of the correct length. The caller retains ownership of the private key bytes and is responsible for clearing them.

For repeated use, import the private key once with `DecapsulationKey::from_bytes` and call `decaps_into` with a typed ciphertext. To check an encoded key without retaining a copy, use `EncapsulationKey::validate_bytes` or `DecapsulationKey::validate_bytes`. To generate keys in caller-owned storage, use `keygen_into`. These options are available for all three parameter sets. [ML-KEM-768 Rust API](../rustdoc/quantaegis_ml_kem/ml_kem_768/index.html)

If you already have a validated private key and encoded ciphertext, pass a reference to the key, a `&[u8; CT_LEN]`, and the shared secret output to `MlKem768::decaps_ciphertext_into`. For a slice of variable length, check its length with `try_into()` first. An uninitialized or zeroized key is rejected and leaves the output unchanged.

On the sender side, `EncapsulationKeyRef::from_bytes` checks the public key length and coefficients and borrows the original bytes. Call `encaps_into` on the result with a random source and mutable references to a `Ciphertext` and a `SharedSecret`. A random source failure leaves both outputs unchanged. Both options are available for all three parameter sets.

In the workspace FIPS module, pass `MlKemParam::ek_len()` and a callback to `FipsModule::ml_kem_keygen_with` to receive the public key after the pairwise consistency test and handle registration. For `ml_kem_encaps_with`, supply `ct_len()`, a shared secret destination and a ciphertext callback. Each callback runs once on success and borrows the bytes for the duration of the call. The module writes the shared secret after the callback returns. Use `ml_kem_keygen` and `ml_kem_encaps` for slice destinations.

For test vectors and protocol implementations, all three parameter sets expose `keygen_internal_into` and `encaps_internal_into` under the `hazmat` feature. The former writes both keys to caller-provided storage. The latter accepts a checked `EncapsulationKeyRef` and writes the ciphertext and shared secret. Callers manage the seeds and encapsulation randomness. Never use fixed or reused inputs in production. Prefer the randomized API for ordinary use.
