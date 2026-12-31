# Architecture and Envelope Format

The primitive layer uses types to distinguish keys and signatures, and provides ML-KEM, ML-DSA, SLH-DSA, SHA-3, and other primitives with `no_std`. `quantaegis-drbg` provides SHA-256, HMAC, HMAC_DRBG, and health tests for raw noise sources. The hybrid layer combines primitives with classical cryptography. The SDK handles scheme identifiers, key storage formats, policies, `QAEN` v1/v2 envelopes, and the experimental one-shot IETF `HpkeBase` API (behind the opt-in `hpke` Cargo feature in Rust). Python exposes the full SDK as well; JS/WASM exposes individual primitives plus native `QAEN` v1/v2 `Envelope` (including indexed `createKeyring` handles), `HpkeBase`, `AgileKem`, and `SecurityPolicy`; the C ABI lets callers invoke individual schemes using raw buffers. See the [language support table](api.md).

## Opening an Envelope v1 (frozen)

`QAEN` is a QuantAegis-specific format shared by the Rust SDK, Python, and JS/WASM. The public C ABI works with individual primitives.

| Order | Stored content |
| --- | --- |
| Fixed header (10 bytes) | Magic `QAEN`, version (`0x01`), KEM ID, AEAD ID, KEM ciphertext length |
| Variable-length header | KEM ciphertext |
| Message | AEAD ciphertext and 16-byte authentication tag |

1. The sender's `seal` performs encapsulation each time, then feeds the header and shared secret into SHAKE256 with a purpose-specific label to derive a 32-byte AEAD key and 12-byte nonce.
2. It encrypts the message with AES-256-GCM or ChaCha20-Poly1305. The complete header and caller-provided AAD, including its length, are authenticated.
3. The recipient can use `inspect` to route the envelope before decryption. The header's authenticity is established only when `open` succeeds with the matching private key and the same AAD.

## QAEN v2 (key commitment, options, and O(1) `kid` lookup)

`QAEN` v2 (`seal_v2` / `open_auto` in Rust and Python; `sealV2` / `openAuto` in JS/WASM) keeps v1 readable while adding explicit recipient public-key binding, a 32-byte commitment tag `C`, size/policy guardrails (`EnvelopeOptions`, default 16 MiB plaintext / 1 MiB AAD), and an optional 16-byte Key ID (`kid`).

| Order | Stored content |
| --- | --- |
| Fixed header (11 bytes) | Magic `QAEN`, version (`0x02`), `flags` (`bit0 = kid`, `bit1 = stream` reserved), KEM ID (`u16` BE), AEAD ID (`u8`), canonical `encLen` (`u16` BE) |
| Optional Key ID (0 or 16 bytes) | `kid` when `flags & 0x01 != 0` (`KidMode::Omit` default, `KidMode::Derived`, or `KidMode::Explicit`) |
| KEM capsule | `enc[encLen]` (must equal `kem.ciphertext_len()`) |
| Commitment tag (32 bytes) | `C = SHAKE256("QAEN2/commit" || ss || T, 32)`, verified in constant time before AEAD decryption |
| Message | AEAD ciphertext and 16-byte authentication tag (AAD = `H || C || T`) |

- `P = SHA3-256("QAEN2/pk" || kem_be || raw_ek)` binds the recipient public key; `T = SHA3-256("QAEN2/ctx" || H || P || u64_be(len(aad)) || aad)` binds the header, recipient key, and caller AAD.
- In `KemKeyring` (and JS/WASM `Envelope.createKeyring()`), envelopes carrying a `kid` perform an average O(1) `(kem, kid)` lookup and try **at most 1 key** without falling back to a linear scan. Omitting `kid` (or opening v1) tries up to 64 keys per algorithm by default.
- Static `kid` values can correlate ciphertexts sent to the same key; omitting `kid` is the default, though omitting `kid` does not guarantee receiver anonymity. Multi-key commitment resistance claims remain out of scope pending independent cryptographic review.

## Experimental IETF HPKE Base one-shot

When communicating with external systems that agree out-of-band on the ciphersuite, `info`, and framing, use `HpkeBase` (`RFC 9180` Base mode `0x00`, `seq = 0`, `draft-ietf-hpke-pq-05`, `draft-connolly-cfrg-xwing-kem-11`) rather than wrapping `QAEN`:

- `ML-KEM-768 / HKDF-SHA256 / AES-256-GCM` (`0x0041 / 0x0001 / 0x0002`, `Nenc = 1088`)
- `MLKEM768-X25519 / HKDF-SHA256 / AES-256-GCM` (`0x647A / 0x0001 / 0x0002`, `Nenc = 1120`)

`HpkeBase` uses the standard RFC 9180 labeled key schedule without borrowing `QAEN` IDs or KDFs and is verified bidirectionally against Go's standard library `crypto/hpke`. Note on secret-key representations: `MLKEM768-X25519` uses the 32-byte seed directly, whereas QuantAegis `ML-KEM-768` secret keys use the FIPS 203 expanded 2,400-byte decapsulation key (directly usable for HPKE decapsulation, not exportable as the 64-byte standard HPKE `sk` seed).

For `QAEN` size bounds, legacy `Envelope::open` / `open_with_keyring` / `KemKeyring::open` accept both v1 and v2 without the default `16 MiB` / `1 MiB` limits for `v0.3.1` compatibility; use `open_auto` / `open_with_options` (or `openAuto` / `createKeyring().open(...)` in JS/WASM) to enforce `EnvelopeOptions` bounds. During key rotation, deploy updated readers before switching writers to `QAEN` v2 or tightening policy; see the [Rust envelope specification](../rustdoc/quantaegis_sdk/envelope/index.html) · [Python usage](python.md) · [JS/WASM usage](wasm.md).
