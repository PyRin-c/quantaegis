# Python classes and exceptions

Import names from the public `quantaegis` module. Keys, packets, messages and signatures in the tutorials are Python `bytes`. Keep secret keys and their copies out of logs. [Type declarations](python-declarations.md) · [Public exports and SecurityPolicy](../reference/__init__.py)

| Operation | Result |
| --- | --- |
| `Envelope.generate_keypair("ml-kem-768")` | A tuple containing the serialized public key and secret key, in that order |
| `Envelope.seal(public_key, plaintext, aad=..., aead=..., policy=...)` | QAEN v1 packet bytes for transmission |
| `Envelope.seal_v2(public_key, plaintext, aad=..., aead=..., kid_mode=..., kid=..., policy=...)` | QAEN v2 packet bytes with recipient-key binding, commitment, and optional 16-byte `kid` |
| `Envelope.open(secret_key, packet, aad=...)` / `Envelope.open_auto(...)` | Authenticated plaintext (QAEN v1 or v2; `open` preserves v0.3.1 unbounded limits while `open_auto` enforces version/AEAD/`kid`/size options). Failed authentication raises `DecryptionError` |
| `Envelope.inspect(packet)` / `Envelope.inspect_detailed(packet)` | Unauthenticated header metadata (`inspect` keeps the 3-tuple `(kem, aead, kem_ct_len)`; `inspect_detailed` adds `(version, ..., flags, kid)`) |
| `EnvelopeStreamSealer` / `EnvelopeStreamOpener` / `seal_stream_iter` / `open_stream_iter` | Incremental QAEN v2 streaming (`1 MiB` non-final chunks, mandatory `final = 1` record, `KemKeyring.open_stream`, context managers wiping state on exit). Treat yielded chunks as provisional until `finish()` confirms EOF and zero trailing bytes |
| `HpkeBase.seal(public_key, plaintext, suite=..., info=..., aad=..., policy=...)` | Experimental IETF HPKE Base one-shot `(enc, ct_tag)` for `ML-KEM-768` (expanded 2,400-byte DK for `open`, not 64-byte standard seed) or `MLKEM768-X25519` (32-byte seed); accepts raw or `QAPK`/`QASK` keys (also `seal_concat` / `open_concat`) |
| `CmsAuthEnvelopedData.encrypt(recipients, plaintext, ...)` / `decrypt(...)` | Standards-track multi-recipient CMS `AuthEnvelopedData` (`RFC 9629` + `RFC 9936`) for ML-KEM-512/768/1024 (`AES-256-GCM` / `AES-128-GCM`, `AES-KW`, `HKDF-SHA256`, optional `ukm` and `auth_attrs_der`, DER & `-----BEGIN CMS-----` PEM; accepts `QAPK`/`QASK` or RFC 9935 SPKI/PKCS#8 DER) |
| `MlDsa65.sign(signing_key, message, ctx=...)` | Signature bytes |
| `MlDsa65.verify(verify_key, message, signature, ctx=...)` | `None` on success. A mismatched signature raises `VerificationError` |

See the [SDK examples](sdk.md) for migrating stored envelopes, rotating signing keys, and importing recipient keys from PEM.

## Convert raw keys and signatures

| Value | Wrap raw bytes as an Agile frame | Export raw bytes |
| --- | --- | --- |
| KEM public key | `AgileKem.public_from_raw` | `AgileKem.public_to_raw` |
| KEM secret key | `AgileKem.secret_from_raw` | `AgileKem.secret_to_raw` |
| Verifying key | `AgileSignature.verifying_from_raw` | `AgileSignature.verifying_to_raw` |
| Signing key | `AgileSignature.signing_from_raw` | `AgileSignature.signing_to_raw` |
| Signature | `AgileSignature.signature_from_raw` | `AgileSignature.signature_to_raw` |

Pass the algorithm name when wrapping raw bytes. The methods default to `cryptrec_category3_plus` and raise `PolicyViolationError` for a forbidden algorithm. Malformed keys raise `InvalidKeyError` and malformed signature lengths or frames raise `VerificationError`. Signature conversion checks framing and length. Call `AgileSignature.verify` to authenticate the message. Use the signing key bytes returned by the individual algorithm. For `MlDsa65Ed25519`, those bytes are the composite seed, whose length is `MlDsa65Ed25519.SEED_LEN`.

## Receiving packets and rotating keys

Before checking the authentication tag, `Envelope.open` checks the envelope header and validates the declared KEM against `policy`, then validates `secret_key` against `policy` and checks that both algorithms match (`AgileSignature.verify` follows the same order: signature algorithm policy check first, then verifying key). An unknown algorithm wire ID or OID raises `UnsupportedAlgorithmError`. A forbidden algorithm raises `PolicyViolationError`. An allowed KEM that differs from the recipient key raises `InvalidKeyError`. An AAD mismatch, failed tag check, malformed header, or unsupported envelope version raises `DecryptionError`. Even `inspect` can raise `DecryptionError` (or `UnsupportedAlgorithmError` for an unknown KEM/AEAD wire ID). After validating local keys and arguments, a receiver can catch the common base `QuantAegisError` to reject an incoming packet.

`Envelope.open_with_keyring` and `AgileSignature.verify_with_keyring` accept sequences of `bytes` keys from different algorithms. They check every key header before trying decryption or verification and cap trials per algorithm at 64 by default. Passing `ignore_unknown_algorithms=True` skips structurally valid future-algorithm key frames while still rejecting malformed or truncated frames with `InvalidKeyError`. For long-lived rotation rings indexed by algorithm and optional O(1) QAEN v2 `kid` (`add_wire_key_with_kid`, `add_wire_key_with_derived_kid`, `open_with_options`, `open_with_metadata` / `verify_with_metadata`), use `KemKeyring` and `SignatureKeyring`. When a QAEN v2 envelope carries a `kid`, `KemKeyring` tries at most one indexed key and never falls back to a linear scan on mismatch. Migrate archived envelopes before tightening the policy to exclude their KEM.

`Envelope.generate_keypair`, `AgileKem.generate_keypair`, and `AgileSignature.generate_keypair` default `algorithm=None` to the active policy's recommended scheme (`X-Wing` for KEMs; `MLDSA65-Ed25519-SHA512` for `hybrid_required` and `ML-DSA-65` otherwise). Explicitly requesting a policy-forbidden algorithm still raises `PolicyViolationError`.

`Envelope.seal`, `Envelope.open` and `Envelope.open_with_keyring` raise `MemoryError` if Python cannot allocate the result `bytes`. Python SHAKE allows up to 16 MiB of output per call. The binding wipes its temporary SHAKE output after copying it into Python-owned storage.

## SDK policies

| `policy` | Algorithms admitted by this version |
| --- | --- |
| `cryptrec_category3_plus` | Default for key generation, decryption and key decoding. Category 3 and above. Excludes ML-KEM-512, ML-DSA-44 and SLH-DSA-SHAKE-128s/f |
| `permissive` | All implemented algorithms |
| `nist_post_2030` | Currently all implemented algorithms, including Category 1 and 2. Selecting it admits more algorithms than the default |
| `hybrid_required` | X-Wing for KEMs and MLDSA65-Ed25519-SHA512 for signatures |

Python DER/PEM encoders use the permissive policy. For example, exporting an ML-KEM-512 public key to PEM succeeds, but loading it under the default policy raises `PolicyViolationError`. Pass an explicit policy to the decoder when your application accepts that algorithm. The public-key inspection helpers on `AgileKem` and `AgileSignature` default to `permissive`.

For RFC 9935 / RFC 9881 seed-only PKCS#8 export, pass a CSPRNG seed rather than the expanded private key returned by `keygen()` (which raises `InvalidKeyError` with guidance):

```python
import os
from quantaegis import MlDsa65, ml_dsa_seed_to_pkcs8_pem, ml_kem_seed_to_pkcs8_pem, ml_kem_private_from_pkcs8_pem

dsa_seed = os.urandom(32)
dsa_pk, dsa_sk = MlDsa65.from_seed(dsa_seed)
dsa_pkcs8_pem = ml_dsa_seed_to_pkcs8_pem("ml-dsa-65", dsa_seed)

kem_seed = os.urandom(64)
kem_pkcs8_pem = ml_kem_seed_to_pkcs8_pem("ml-kem-768", kem_seed)
_, kem_dk = ml_kem_private_from_pkcs8_pem(kem_pkcs8_pem)
```

Signing and verification accept a context of up to 255 bytes. An overlong context raises `QuantAegisError`, and a malformed verification key raises `InvalidKeyError`. Python owns immutable `bytes` and `str` objects holding keys, shared secrets, decrypted plaintext or private-key PEM. The library cannot wipe these objects. Minimize their lifetime and copies. [Encryption tutorial](encrypt.md) · [Signing tutorial](sign.md)
