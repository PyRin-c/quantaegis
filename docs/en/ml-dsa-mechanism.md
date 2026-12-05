# What can ML-DSA verify without revealing the private key?

A software publisher signs an update file once, and everyone who downloads it can verify it independently. Each verifier has the publisher's public key, the file, and the signature. The ML-DSA signature carries a response that someone who knows the secret can produce for that message. Dilithium, the scheme on which ML-DSA is based, uses lattices to construct this response and puts the challenge and the response together in one signature. [Dilithium design background](https://pq-crystals.org/dilithium/)

## Creating a challenge without a verifier present

1. The signer samples a mask y for this signature and uses it to compute a commitment w. The mask hides the secret in the response.
2. The signer hashes a value that incorporates the message and its context together with the high bits of w. The result is the seed for a challenge c. The verifier can reconstruct this challenge later.
3. The signer combines c, the secret, and y to form the response z. The verifier uses z, the public key, and a hint in the signature to reconstruct the high bits of w and check that the challenge seed matches.

Suppose someone changes a signed message from “version 7” to “version 8.” The verifier's hash now incorporates “version 8,” so it no longer matches the challenge seed the signer derived from “version 7.” Changing the context likewise changes the verifier's input.

## Why the public key is enough to check the response

In a simplified form with rounding omitted, the public key is based on `t = A·s₁ + s₂`, the commitment is `w = A·y`, and the response is `z = y + c·s₁`. A is a public matrix, and s₁ and s₂ are short secret vectors, meaning their polynomial coefficients are small. Expanding the verifier's expression `A·z − c·t` cancels the terms involving s₁ and leaves `w − c·s₂`.

The public key stores the high bits of t. The hint in the signature lets the verifier correct the high bits of coefficients that cross a rounding boundary. The signer also samples a new mask whenever checks such as the bound on the size of the response fail. This rejection step helps keep biases in published responses from leaking information about the secret. The verifier checks the bounds on z and the format of the hint before comparing hashes.

<figure class="crypto-flow" id="ml-dsa-diagram">
<figcaption>ML-DSA digital signature generation and verification</figcaption>
<ol class="flow-steps" role="list">
<li class="flow-stage"><strong>Signer · Hash the message and context</strong>Compute <var>μ</var> using the public-key hash stored in the signing key and the formatted message.</li>
<li class="flow-stage"><strong>Sample a mask <var>y</var></strong>Use a seed derived from the signing key, signing randomness, and <var>μ</var>.</li>
<li class="flow-stage"><strong>Compute the commitment</strong><var>w = A·y</var></li>
<li class="flow-stage"><strong>Generate the challenge seed <var>c̃</var></strong>Hash <var>μ</var> with the encoded high bits of <var>w</var>.</li>
<li class="flow-stage"><strong>Derive the challenge <var>c</var></strong>Sample <var>c</var> from <var>c̃</var>.</li>
<li class="flow-stage"><strong>Compute the response</strong><var>z = y + c·s₁</var></li>
<li class="flow-stage"><strong>Check the response and the low bits</strong>If <var>z</var> or the low bits of <var>w − c·s₂</var> are out of bounds, return to mask sampling with a fresh <var>y</var>.</li>
<li class="flow-stage"><strong>Make the rounding hint <var>h</var></strong>Mark the high bits that change when subtracting <var>c·t₀</var> from <var>w − c·s₂ + c·t₀</var>. Here <var>t₀</var> is the low part of <var>t</var>.</li>
<li class="flow-pair">
<div><strong>Correction or hint check fails</strong>If <var>c·t₀</var> is out of bounds or <var>h</var> has too many set bits, return to mask sampling with a fresh <var>y</var>.</div>
<div><strong>Checks pass</strong>Publish the encoded signature (<var>c̃</var>, <var>z</var>, <var>h</var>) for verification.</div>
</li>
<li class="flow-pair">
<div><strong>Verifier · Message and public key</strong>Recompute <var>μ</var> from the message formatted with its context and the hash of the trusted public key.</div>
<div><strong>Verifier · Received signature</strong>Decode <var>c̃</var>, <var>z</var>, and <var>h</var>. Reject an invalid hint encoding or an out-of-bounds response.</div>
</li>
<li class="flow-stage"><strong>Regenerate the challenge <var>c</var></strong>Sample it again from the received <var>c̃</var>.</li>
<li class="flow-stage"><strong>Recover the high bits <var>w₁′</var></strong>Apply <var>h</var> to <var>A·z − c·(t₁·2<sup>13</sup>)</var>. The public key provides the seed for <var>A</var> and the high part <var>t₁</var> of <var>t</var>.</li>
<li class="flow-stage"><strong>Recompute the challenge seed <var>c̃′</var></strong>Hash <var>μ</var> with the encoding of <var>w₁′</var>.</li>
<li class="flow-stage flow-result"><strong>Compare challenge seeds</strong>Accept if <var>c̃′</var> equals the received <var>c̃</var>. Otherwise reject.</li>
</ol>
</figure>

ML-DSA-44, ML-DSA-65, and ML-DSA-87 all follow this verification process. Changes in the matrix dimensions and other parameters affect how many coefficients the scheme handles, how long the signatures are, and the estimated security. [Parameter sets and usage](ml-dsa.md) · [FIPS 204 key generation, signing, and verification](https://doi.org/10.6028/NIST.FIPS.204)
