# Sign data with ML-DSA

ML-DSA is the lattice-based signature scheme defined in FIPS 204. The signer uses the private key to produce a response tied to the message and its intended use, which is identified by the context. The verifier uses the public key to check that the response matches the message. For example, if you sign an update before distributing it, anyone with the corresponding public key can verify it independently.

How it works · [ML-DSA challenge and response](ml-dsa-mechanism.md)

| Parameter set | Public key (bytes) | Signature (bytes) | Python class |
| --- | ---: | ---: | --- |
| ML-DSA-44 | 1312 | 2420 | `MlDsa44` |
| ML-DSA-65 | 1952 | 3309 | `MlDsa65` |
| ML-DSA-87 | 2592 | 4627 | `MlDsa87` |

The standard `sign` operation uses fresh randomness for each signature. Signatures for the same message can differ, so use `verify` to check validity. The context can be 0 to 255 bytes long and must match between signing and verification. [Sign and verify a file](sign.md) · [Rust API](../rustdoc/quantaegis_ml_dsa/index.html) · [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)

## Generate keys in caller-owned storage in Rust

To avoid a temporary key pair, prepare the outputs with `VerifyingKey::zeroed()` and `SigningKey::zeroed()`. Pass mutable references to both keys to `MlDsa65::keygen_into` for fresh keys or to `MlDsa65::from_seed_into` to restore keys from a saved 32-byte seed. The latter produces the same keys as `from_seed`. Protect the seed as private key material and clear it when you no longer need it. All three parameter sets support these methods.

## Verify encoded keys and signatures in Rust

For a single verification, pass the public key, message, context, and signature slices to `VerifyingKey::verify_encoded`. It checks the lengths of the key, signature, and context in that order. All three parameter sets support this method, which avoids copying the key and signature into owned values. If you already have a `VerifyingKey`, call its `verify_bytes` method.

## Start streaming in Rust from encoded keys

For large messages, pass a raw verifying key to `VerifyingKey::mu_hasher_from_bytes(pk, ctx)` or an expanded signing key to `SigningKey::mu_hasher_from_bytes(sk, ctx)`. Both methods perform the same key checks as `from_bytes` before checking the context length. Neither copies the entire key nor retains the slice. The caller manages the lifetime of the secret input.

For all three parameter sets, pass consecutive message chunks to `MuHasher::update`, then call `finalize` once. Use the resulting 64-byte μ with `sign_mu` or `verify_mu`. Verifiers should compute μ from the message themselves.

## Rust signing with caller-owned workspace

Use `SigningKey::sign_into` for hedged signing or `SigningKey::sign_deterministic_into` for deterministic signing. Both write directly to a buffer of exactly `SIG_LEN` bytes and leave it unchanged on error. To verify a signature already in a byte slice, pass the slice to `VerifyingKey::verify_bytes`. It checks the signature length before the context and avoids copying the signature into an owned value. A length mismatch returns `Error::InvalidLength`.

Call `SigningKey::sign_into_with_workspace` when you can provide space for the expanded public matrix. Allocate at least `SIGNING_WORKSPACE_WORDS` words of type `u32` and a `SIG_LEN`-byte signature buffer from the same parameter-set module as your key. The used workspace prefix holds public matrix coefficients and is recomputed for each signature. Each concurrent signer needs its own workspace. Both buffer lengths are checked before the call requests randomness, and a length error leaves both buffers intact.

The workspace requires 16 KiB for ML-DSA-44, 30 KiB for ML-DSA-65, and 56 KiB for ML-DSA-87. Allocate it outside the thread stack on memory-constrained systems, or use `sign_into` for the lower-memory path. [ML-DSA-65 Rust API](../rustdoc/quantaegis_ml_dsa/ml_dsa_65/index.html)

In the workspace FIPS module, pass `MlDsaParam::pk_len()` and a callback to `FipsModule::ml_dsa_keygen_with` to receive the public key after the pairwise consistency test and handle registration. `ml_dsa_sign_staged` takes ownership of a `Vec<u8>` of length `MlDsaParam::sig_len()` and delivers the signature after the final state check. Each callback runs once on success. Write the signature to its destination inside the callback because the module zeroizes the temporary buffer on drop. Use `ml_dsa_keygen` and `ml_dsa_sign` for slice destinations.
