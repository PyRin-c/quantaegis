# How does SLH-DSA sign using only hashes?

To prove later that you know a value, you can publish its hash first and reveal the original value when asked. The verifier only needs to compute the hash once. After you reveal the value, anyone can present it. SPHINCS+, the predecessor of SLH-DSA, combines many small signatures with limited uses so that a verifier can check them all with one public key. [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205)

## Combining four leaves into one root

Consider a tree with leaves A, B, C, and D in that order. Hash adjacent leaves in pairs to form their parents. The left parent is `H(A || B)` and the right parent is `H(C || D)`. Hash the two parents together to get the root. To show that B belongs to the tree for a published root, send **A and the right parent** along with B. The verifier can then recompute the root. Those sibling values form the authentication path. Even as the tree grows, the path carries just one value per level.

## Three components link the message to the root

| Component | What the signature contains | What the verifier obtains |
| --- | --- | --- |
| FORS (several small trees) | Secret values for the leaves selected by the message digest and the authentication path for each leaf | A FORS public key derived from the roots of those trees |
| WOTS+ (a signature based on hash chains) | An intermediate value from each chain, selected by a digit of the value being signed or of its checksum | A WOTS+ public key derived by advancing each chain to its endpoint |
| Hypertree (layers of XMSS trees) | A WOTS+ signature and authentication path at each layer | The bottom layer authenticates the FORS public key. Each higher layer authenticates the root directly below it until the verifier reaches the top root. |

WOTS+ chains rely on hashes being easy to compute in one direction and hard to reverse. For a chain with 15 steps, if the signature contains the value at step 6, the verifier applies 9 more steps to reach the endpoint. The verification includes checksum chains, which make it hard to adapt a signature to different content by advancing only some of the chains. The hash inputs also include addresses that distinguish positions in the trees and other parts of the computation.

## Why the signer can work without a record of used leaves

The signature includes a per-message value R. In pure SLH-DSA, the message is formatted with its context under FIPS 205 §10.2.1. The signer computes a digest from R, the public key, and that formatted message. R is transmitted so the verifier can reconstruct the same digest. Bits of the digest select the FORS leaves and a position in the hypertree. The signer can regenerate the required secret values from a secret seed and their positions, avoiding the need to store entire trees or a record of used leaf indices. The tree sizes and other parameters account for the possibility that positions will repeat. Verification ends by checking the reconstructed root against the root in the trusted public key.

QuantAegis's SHAKE parameter sets vary in how they allocate tree height across layers, even at the same security level. The `s` variants prioritize smaller signatures, while the `f` variants prioritize faster signing. The sizes in the usage table reflect how many chain values and authentication path nodes appear in each signature. [Supported parameter sets and usage](slh-dsa.md) · [FIPS 205 §11, Table 2](https://doi.org/10.6028/NIST.FIPS.205)
