# How does ML-KEM produce the same shared secret on both sides?

Alice wants to send Bob an invoice. How can they establish a key that only they know, even if someone can see everything they send? The arrows show what travels between them.

<figure class="kem-sequence">
<svg xmlns="http://www.w3.org/2000/svg" width="100%" height="260" role="img" aria-labelledby="kem-title" aria-describedby="kem-desc" text-anchor="middle">
<title id="kem-title">How ML-KEM establishes a shared secret</title>
<desc id="kem-desc">Bob sends his public key to Alice. Alice sends a ciphertext back to Bob. Each ends up with the same shared secret.</desc>
<defs>
  <marker id="kem-arrow" markerWidth="9" markerHeight="9" refX="8" refY="4.5" orient="auto" markerUnits="userSpaceOnUse">
    <path d="M0 0 L9 4.5 L0 9 Z"/>
  </marker>
</defs>
<g class="actors">
  <text x="24%" y="27">Alice</text>
  <text x="76%" y="27">Bob</text>
</g>
<g class="roles">
  <text x="24%" y="49">Sender</text>
  <text x="76%" y="49">Recipient</text>
</g>
<g class="lifelines">
  <line x1="24%" y1="64" x2="24%" y2="223"/>
  <line x1="76%" y1="64" x2="76%" y2="223"/>
</g>
<g class="messages">
  <text x="50%" y="98">Public key</text>
  <line x1="76%" y1="115" x2="24%" y2="115" marker-end="url(#kem-arrow)"/>
  <text x="50%" y="170">Ciphertext</text>
  <line x1="24%" y1="187" x2="76%" y2="187" marker-end="url(#kem-arrow)"/>
</g>
<g class="secrets">
  <circle cx="24%" cy="223" r="3"/>
  <circle cx="76%" cy="223" r="3"/>
  <text x="24%" y="248">Shared secret</text>
  <text x="76%" y="248">Shared secret</text>
</g>
</svg>
<figcaption>Bob keeps his private key. Alice uses his public key to create a ciphertext and a shared secret, then sends him the ciphertext. Bob uses his private key and the ciphertext to recover the same 32-byte shared secret that Alice holds.</figcaption>
</figure>

Alice can now encrypt the invoice with a key derived from their shared secret. [Envelope example](encrypt.md)

## Why introduce errors on purpose?

Given enough exact linear equations, you can solve for the unknowns by elimination. Suppose you add a small secret error to the result of each multiplication and publish only the remainder modulo a fixed number. Producing these equations is easy, but recovering the original secret is believed to be hard at suitable parameter sizes, even with many equations. This is the idea behind Learning with Errors (LWE). To keep keys and ciphertexts practical in size while accounting for quantum computers, Kyber's designers used Module-LWE, which performs these calculations on vectors of polynomials. ML-KEM is the standardized scheme based on Kyber. [Kyber design background](https://pq-crystals.org/kyber/) · [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203)

## Why can a slightly different value decode to the same bit?

Imagine a clock face numbered from 0 to 15. Place bit 0 at mark 0 and bit 1 at mark 8, on the opposite side of the clock. A reading of 7 or 9 is closest to 8, so it decodes to 1. A reading of 15 is one step around the clock from 0, so it decodes to 0. The two parties can compute different intermediate values as long as they round to the same mark at the end.

## What cancels out when Bob uses the private key?

Set aside rounding from compression and call the internal message encoded on the clock face E. A is a public matrix, s is Bob's secret, and r is a value Alice uses just this once. The superscript ᵀ denotes transposition, which swaps rows and columns.

| Operation | Main equation |
| --- | --- |
| Bob creates his public key | `t = A·s + e`, where e is a small error |
| Alice computes the two ciphertext components | `u = Aᵀ·r + e₁` and `v = tᵀ·r + e₂ + E` |
| Bob computes the value to decode | `v − sᵀ·u = E + eᵀ·r + e₂ − sᵀ·e₁` |

Try that subtraction on the clock face. Use a single number in place of the matrix and let all values wrap around at 16. With A = 5, Bob's secret s = 2, and error e = 1, the public value t is `5 × 2 + 1 = 11`. Alice puts a 1 bit at mark 8 and chooses r = 1, e₁ = 1, and e₂ = 0. She gets u = 6. For v, `11 + 8 = 19` wraps around to 3. Bob receives 6 and 3. He starts at mark 3, takes `2 × 6` steps backward, and lands at 7, which decodes to the original bit 1. This small example shows how cancellation and rounding work together.

In the last row, `(A·s)ᵀ·r` from v equals `sᵀ·Aᵀ·r` from the term being subtracted, so the two cancel. If the remaining error is small, Bob can recover the bits encoded in E. ML-KEM uses polynomials with 256 coefficients and works modulo 3329. The number-theoretic transform (NTT) changes the representation to speed up polynomial multiplication. ML-KEM-512, ML-KEM-768, and ML-KEM-1024 use vectors of 2, 3, and 4 polynomials respectively, with error distributions and compression tuned to each parameter set.

## Why encrypt again after decoding?

Alice derives the shared secret and the randomness for the internal encryption from a fresh random value and the hash of Bob's public key. Bob repeats the derivation using the value he decoded. He regenerates the ciphertext and compares it with the one he received. If they match, he uses the candidate shared secret. If the ciphertext has the correct length but fails this comparison, he derives a fallback from a separate secret value stored in the private key and the received ciphertext. This lets Bob handle the ciphertext without revealing the outcome of the internal decryption check to the sender. In the usage example, the 32 bytes returned by `decaps` are the result of this full process, including the comparison. [Key generation and encapsulation example](ml-kem.md) · [FIPS 203 §§4–7](https://doi.org/10.6028/NIST.FIPS.203)
