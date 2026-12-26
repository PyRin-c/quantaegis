# Use hash-based signatures with SLH-DSA

SLH-DSA links small hash-based signatures in a tree structure. The verifier reconstructs the root from the signature and message and checks it against the public key. Signers can use a signature scheme independent of lattices without keeping a persistent record of how many times they have used the key.

How it works · [SLH-DSA hash chains and trees](slh-dsa-mechanism.md)

QuantAegis implements the SHAKE parameter sets from FIPS 205. Each security level offers an `s` variant with shorter signatures and an `f` variant with faster signing. Choose based on the amount of data you can store or transmit and the processing time available to the signer.

| Family | `s` signature (bytes) | `f` signature (bytes) |
| --- | ---: | ---: |
| SHAKE-128 | 7856 | 17088 |
| SHAKE-192 | 16224 | 35664 |
| SHAKE-256 | 29792 | 49856 |

In Python, try the same steps from the signing tutorial with `SlhDsaShake128f` in place of `MlDsa65`.

## Manage signature storage

If Rust stack space is limited, provide a buffer of exactly `SIG_LEN` bytes for the selected parameter set to `sign_into` or `sign_deterministic_into`. You can borrow the same buffer with `verify_bytes`. Returning a signature by value can require a temporary buffer as large as the signature.

In the workspace FIPS module, `FipsModule::slh_dsa_sign` writes to a caller-provided destination. To reuse a preallocated `Vec<u8>` as temporary storage, pass it to `slh_dsa_sign_staged`. Its length must match `SlhDsaParam::sig_len()`. The module takes ownership and calls the callback once with the complete signature after the final state check. On error the callback never runs. Write the signature to its destination within the callback because the module zeroizes the buffer on drop.

[Signing example](sign.md) · [Support by language](api.md) · [Rust API](../rustdoc/quantaegis_slh_dsa/index.html) · [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205)
