# Derive a shared secret with ML-KEM

ML-KEM is the key encapsulation mechanism defined in FIPS 203. The recipient generates an encapsulation key `ek` to share and a decapsulation key `dk` to keep private. The sender encapsulates with `ek`, sends the resulting ciphertext `ct`, and keeps the shared secret. The recipient decapsulates `ct` with `dk` to obtain the same 32-byte shared secret. The scheme's security rests on the difficulty of recovering a secret from noisy equations over a lattice.

[How ML-KEM produces the same shared secret on both sides](ml-kem-mechanism.md)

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
