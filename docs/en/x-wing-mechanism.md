# How does X-Wing combine two key establishment schemes?

The recipient shares one public key and the sender sends back one ciphertext. X-Wing keeps that interface while pairing established elliptic-curve key agreement with lattice-based key establishment designed to resist quantum attacks. The goal is to protect the shared secret with two different computations so that it can remain secure if the security assumptions for one component fail. [X-Wing draft-11](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11)

<figure id="x-wing-diagram" class="kem-sequence" aria-label="X-Wing key encapsulation with ML-KEM-768 and X25519">
<div class="kem-actors">
<span><strong>Alice</strong><small>Sender</small></span>
<span><strong>Bob</strong><small>Recipient</small></span>
</div>
<ol class="kem-events" role="list">
<li class="kem-note kem-bob"><span class="kem-reader">Bob — </span>Generate and keep a private seed.</li>
<li class="kem-note kem-bob"><span class="kem-reader">Bob — </span>Derive both key pairs from the seed using SHAKE256. For X25519, <var>b</var> is the private scalar and <var>bG</var> is the public key.</li>
<li class="kem-message kem-left"><span class="kem-reader">From Bob to Alice — </span>Send the public key (1,216 bytes)<br>ML-KEM-768 key || X25519 public key <var>bG</var><svg aria-hidden="true" width="100%" height="12"><line x1="0" x2="100%" y1="6" y2="6"/><svg x="100%" overflow="visible" width="1" height="12"><path d="M0 6 L-9 1 V11 Z"/></svg></svg></li>
<li class="kem-note kem-alice"><span class="kem-reader">Alice — </span>Split the received public key into its two components.</li>
<li class="kem-note kem-alice"><span class="kem-reader">Alice — </span>Encapsulate with Bob’s ML-KEM-768 key to produce a ciphertext and shared value <var>M</var>.</li>
<li class="kem-note kem-alice"><span class="kem-reader">Alice — </span>Generate an ephemeral X25519 key pair with private scalar <var>a</var> and public key <var>aG</var>.</li>
<li class="kem-note kem-alice"><span class="kem-reader">Alice — </span>Compute shared value <var>X</var> with X25519(<var>a</var>, <var>bG</var>).</li>
<li class="kem-note kem-alice"><span class="kem-reader">Alice — </span>Derive the shared secret with SHA3-256(<var>M</var> || <var>X</var> || <var>aG</var> || <var>bG</var> || XWingLabel). XWingLabel is a fixed public byte string.</li>
<li class="kem-message"><span class="kem-reader">From Alice to Bob — </span>Send the X-Wing ciphertext (1,120 bytes)<br>ML-KEM ciphertext || ephemeral public key <var>aG</var><svg aria-hidden="true" width="100%" height="12"><line x1="0" x2="100%" y1="6" y2="6"/><svg x="100%" overflow="visible" width="1" height="12"><path d="M0 6 L-9 1 V11 Z"/></svg></svg></li>
<li class="kem-note kem-bob"><span class="kem-reader">Bob — </span>Expand the private seed again to recover both key pairs.</li>
<li class="kem-note kem-bob"><span class="kem-reader">Bob — </span>Split the ciphertext into the ML-KEM ciphertext and <var>aG</var>.</li>
<li class="kem-note kem-bob"><span class="kem-reader">Bob — </span>Decapsulate with the ML-KEM-768 private key. The output <var>M′</var> is the fallback on implicit rejection.</li>
<li class="kem-note kem-bob"><span class="kem-reader">Bob — </span>Compute shared value <var>X</var> with X25519(<var>b</var>, <var>aG</var>).</li>
<li class="kem-note kem-bob"><span class="kem-reader">Bob — </span>Decapsulation returns only SHA3-256(<var>M′</var> || <var>X</var> || <var>aG</var> || <var>bG</var> || XWingLabel). The ML-KEM comparison result stays private.</li>
<li class="kem-outcome">With an unaltered ciphertext and the corresponding key, Alice and Bob obtain the same 32-byte shared secret.</li>
</ol>
<div class="kem-actors" aria-hidden="true">
<span><strong>Alice</strong><small>Sender</small></span>
<span><strong>Bob</strong><small>Recipient</small></span>
</div>
</figure>

## What does each party send?

| | ML-KEM-768 | X25519 |
| --- | --- | --- |
| What the recipient publishes | Encapsulation key | Recipient's elliptic-curve public key |
| What the sender sends back | ML-KEM ciphertext | Ephemeral elliptic-curve public key |
| What the recipient computes | Output M′ by decapsulating with the private key | Shared value X from the recipient's private scalar and the sender's public key |

The first 1,088 bytes and the last 32 bytes of the 1,120-byte X-Wing ciphertext serve different purposes. The recipient decapsulates the first part with ML-KEM and passes its output M′ to the combiner, including the fallback if ML-KEM implicitly rejects. The second part encodes the public key used as input to the scalar multiplication below. [How ML-KEM works](ml-kem-mechanism.md)

## Why do both sides compute the same X25519 value?

Start with a fixed point G on the curve. Repeatedly adding that point to itself is called scalar multiplication. If the recipient's private scalar is b, the public key is bG. If the sender's ephemeral private scalar is a, the ephemeral public key is aG. The sender computes a(bG) and the recipient computes b(aG). Both routes reach the same point, and both parties derive the same X from its coordinate. The secrecy of this component relies on the difficulty of recovering a private scalar from the corresponding public point. X25519 uses the u-coordinate on Curve25519 for this calculation. [RFC 7748 §6.1](https://www.rfc-editor.org/rfc/rfc7748.html#section-6.1)

## What determines the final 32 bytes?

Both parties compute `SHA3-256(ML-KEM output || X || ephemeral public key || recipient's curve public key || XWingLabel)`. The `||` operator concatenates the byte strings in order from left to right. The hash binds both component outputs to the selected curve public keys and to X-Wing through its dedicated label. The shared secret returned by `XWing.encaps` and `XWing.decaps` is the output of this hash. The input order and label follow draft-11. [X-Wing API example](x-wing.md) · [Combiner specification](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11#name-combiner)
