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

<figure class="crypto-flow" id="slh-dsa-diagram">
<figcaption>SLH-DSA signature generation and verification</figcaption>
<p>FORS, WOTS+, and XMSS hashes use the public seed and an address that identifies the operation and its position.</p>
<ol class="flow-steps" role="list">
<li class="flow-stage"><strong>Signer · Generate <var>R</var></strong>Apply <var>PRF<sub>msg</sub></var> to the secret <var>SK.prf</var>, fresh randomness (public seed for deterministic signing), and the message formatted with its context.</li>
<li class="flow-stage"><strong>Compute the digest and select positions</strong>Hash <var>R</var>, the public seed and root, and the formatted message with <var>H<sub>msg</sub></var> to select the FORS leaves and the hypertree position.</li>
<li class="flow-stage"><strong>Create the FORS signature</strong>Record the selected leaf secrets derived from the secret seed and their authentication paths. Compute the FORS public key.</li>
<li class="flow-stage"><strong>Create the hypertree signature</strong>Sign the FORS public key at the bottom layer and the root below at each higher layer. Include a WOTS+ signature and an authentication path per layer.</li>
<li class="flow-stage"><strong>Assemble the signature</strong><var>R</var> || FORS signature || hypertree signature</li>
<li class="flow-pair">
<div><strong>Verifier · Message and context</strong>Format the message for pure SLH-DSA.</div>
<div><strong>Verifier · Received signature</strong>Reject a signature of the wrong length. Otherwise read <var>R</var>, the FORS signature, and the hypertree signature.</div>
</li>
<li class="flow-stage"><strong>Recompute the digest</strong>Hash <var>R</var>, the trusted public key’s seed and root, and the formatted message with <var>H<sub>msg</sub></var>.</li>
<li class="flow-pair">
<div><strong>FORS leaf indices</strong>Use the first part of the digest to select one leaf in each FORS tree.</div>
<div><strong>Hypertree position</strong>Read the tree and leaf indices from the rest of the digest to locate the bottom XMSS leaf and the associated FORS trees.</div>
</li>
<li class="flow-stage"><strong>Reconstruct the selected FORS leaves</strong>Hash the leaf secrets carried in the FORS signature.</li>
<li class="flow-stage"><strong>Rebuild each FORS root</strong>At each level, the low bit of the node index puts the node first (0) or its path sibling first (1) in the hash input.</li>
<li class="flow-stage"><strong>Derive the FORS public key</strong>Hash the FORS roots together. Use the resulting key as the bottom layer’s WOTS+ input.</li>
<li class="flow-stage"><strong>Complete the layer’s WOTS+ hash chains</strong>Use the digits of the current input and its checksum to advance the signature values to their endpoints.</li>
<li class="flow-pair">
<div><strong>XMSS leaf</strong>Hash the WOTS+ endpoints into the public key for this leaf.</div>
<div><strong>XMSS authentication path</strong>Take one sibling per level from this layer’s signature.</div>
</li>
<li class="flow-stage"><strong>Rebuild the XMSS root</strong>Start at the leaf. At each level, the low bit of the node index determines the left and right inputs to the hash.</li>
<li class="flow-stage"><strong>Move up the hypertree</strong>At each higher position, repeat WOTS+ recovery and path hashing with the root from the layer below as the new WOTS+ input.</li>
<li class="flow-stage flow-result"><strong>Compare the top root</strong>Accept if the reconstructed root equals the root in the trusted public key. Otherwise reject.</li>
</ol>
</figure>

QuantAegis's SHAKE parameter sets vary in how they allocate tree height across layers, even at the same security level. The `s` variants prioritize smaller signatures, while the `f` variants prioritize faster signing. The sizes in the usage table reflect how many chain values and authentication path nodes appear in each signature. [Supported parameter sets and usage](slh-dsa.md) · [FIPS 205 §11, Table 2](https://doi.org/10.6028/NIST.FIPS.205)
