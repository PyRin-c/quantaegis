# How does X-Wing combine two key establishment schemes?

The recipient shares one public key and the sender sends back one ciphertext. X-Wing keeps that interface while pairing established elliptic-curve key agreement with lattice-based key establishment designed to resist quantum attacks. The goal is to protect the shared secret with two different computations so that it can remain secure if the security assumptions for one component fail. [X-Wing draft-11](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11)

## What does each party send?

| | ML-KEM-768 | X25519 |
| --- | --- | --- |
| What the recipient publishes | Encapsulation key | Recipient's elliptic-curve public key |
| What the sender sends back | ML-KEM ciphertext | Ephemeral elliptic-curve public key |
| What the recipient computes | Shared value M by decapsulating with the private key | Shared value X from the recipient's private scalar and the sender's public key |

The first 1,088 bytes and the last 32 bytes of the 1,120-byte X-Wing ciphertext serve different purposes. The recipient processes the first part exactly as in ML-KEM to recover M. The second part encodes the public key used as input to the scalar multiplication below. [How ML-KEM works](ml-kem-mechanism.md)

## Why do both sides compute the same X25519 value?

Start with a fixed point G on the curve. Repeatedly adding that point to itself is called scalar multiplication. If the recipient's private scalar is b, the public key is bG. If the sender's ephemeral private scalar is a, the ephemeral public key is aG. The sender computes a(bG) and the recipient computes b(aG). Both routes reach the same point, and both parties derive the same X from its coordinate. The secrecy of this component relies on the difficulty of recovering a private scalar from the corresponding public point. X25519 uses the u-coordinate on Curve25519 for this calculation. [RFC 7748 §6.1](https://www.rfc-editor.org/rfc/rfc7748.html#section-6.1)

## What determines the final 32 bytes?

Both parties compute `SHA3-256(M || X || ephemeral public key || recipient's curve public key || XWingLabel)`. The `||` operator concatenates the byte strings in order from left to right. The hash binds both shared values to the selected curve public keys and to X-Wing through its dedicated label. The shared secret returned by `XWing.encaps` and `XWing.decaps` is the output of this hash. The input order and label follow draft-11. [X-Wing API example](x-wing.md) · [Combiner specification](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11#name-combiner)
