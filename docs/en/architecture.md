# Architecture and Envelope Format

The primitive layer uses types to distinguish keys and signatures, and provides ML-KEM, ML-DSA, SLH-DSA, SHA-3, and other primitives with `no_std`. `quantaegis-drbg` provides SHA-256, HMAC, HMAC_DRBG, and health tests for raw noise sources. The hybrid layer combines primitives with classical cryptography. The SDK handles scheme identifiers, key storage formats, policies, `QAEN` v1/v2 one-shot and streaming envelopes, the experimental one-shot IETF `HpkeBase` API (behind the opt-in `hpke` Cargo feature in Rust), and the standards-track CMS `AuthEnvelopedData` ML-KEM adapter (behind the opt-in `cms` Cargo feature in Rust). Python exposes the full SDK as well; JS/WASM exposes individual primitives plus native `QAEN` v1/v2 one-shot & streaming `Envelope` (including indexed `createKeyring` handles and Web Streams), `HpkeBase`, `Cms`, `AgileKem`, and `SecurityPolicy`; the C ABI lets callers invoke individual schemes using raw buffers. See the [language support table](api.md).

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
| Fixed header (11 bytes) | Magic `QAEN`, version (`0x02`), `flags` (`bit0 = kid`, `bit1 = stream`), KEM ID (`u16` BE), AEAD ID (`u8`), canonical `encLen` (`u16` BE) |
| Optional Key ID (0 or 16 bytes) | `kid` when `flags & 0x01 != 0` (`KidMode::Omit` default, `KidMode::Derived`, or `KidMode::Explicit`) |
| KEM capsule | `enc[encLen]` (must equal `kem.ciphertext_len()`) |
| Commitment tag (32 bytes) | `C = SHAKE256("QAEN2/commit" || ss || T, 32)`, verified in constant time before AEAD decryption |
| Message | AEAD ciphertext and 16-byte authentication tag (AAD = `H || C || T`) |

- `P = SHA3-256("QAEN2/pk" || kem_be || raw_ek)` binds the recipient public key; `T = SHA3-256("QAEN2/ctx" || H || P || u64_be(len(aad)) || aad)` binds the header, recipient key, and caller AAD.
- In `KemKeyring` (and JS/WASM `Envelope.createKeyring()`), envelopes carrying a `kid` perform an average O(1) `(kem, kid)` lookup and try **at most 1 key** without falling back to a linear scan. Omitting `kid` (or opening v1) tries up to 64 keys per algorithm by default.
- Static `kid` values can correlate ciphertexts sent to the same key; omitting `kid` is the default, though omitting `kid` does not guarantee receiver anonymity. Multi-key commitment resistance claims remain out of scope pending independent cryptographic review.

## QAEN v2 streaming (`FLAG_STREAM = 0x02`)

For large files or continuous streams that should not be buffered in full, QAEN v2 streaming sets `flags |= 0x02` and reuses the same prefix `H | C[32]` (`P`, `T`, 32-byte key, 12-byte base nonce, and 32-byte commitment tag `C`) followed by sequential authenticated records:

| Order | Stored content |
| --- | --- |
| Prefix | `H | C[32]` (identical header and commitment derivation to one-shot QAEN v2, with `bit1 = 1`) |
| Record `i` (`i = 0, 1, ...`) | Record header `R_i = i:u32 BE | final:u8 (0 or 1) | n:u32 BE`, ciphertext `ct[n]`, 16-byte AEAD tag |

- Each record derives a unique nonce `base_nonce XOR (0^8 || i_BE)` and authenticates `AAD_i = H || C || T || R_i`, preventing reordering, dropping, truncation, or cross-stream splicing.
- Every non-final record (`final = 0`) carries exactly `1 MiB` (`1,048,576` bytes) of plaintext; the mandatory single final record (`final = 1`) carries `0 <= n < 1 MiB`. Total plaintext is capped at `4 GiB` by default (configurable up to a `64 GiB` hard cap via `StreamOptions`).
- Any chunk yielded before `finish()` confirms the `final = 1` record and zero trailing bytes must be treated as provisional (stage to a temporary file and rename atomically only after `finish()` succeeds). On any error, stream state is poisoned and secret key material is zeroized immediately.

## Experimental IETF HPKE Base one-shot

When communicating with external systems that agree out-of-band on the ciphersuite, `info`, and framing, use `HpkeBase` (`RFC 9180` Base mode `0x00`, `seq = 0`, `draft-ietf-hpke-pq-05`, `draft-connolly-cfrg-xwing-kem-11`) rather than wrapping `QAEN`:

- `ML-KEM-768 / HKDF-SHA256 / AES-256-GCM` (`0x0041 / 0x0001 / 0x0002`, `Nenc = 1088`)
- `MLKEM768-X25519 / HKDF-SHA256 / AES-256-GCM` (`0x647A / 0x0001 / 0x0002`, `Nenc = 1120`)

`HpkeBase` uses the standard RFC 9180 labeled key schedule without borrowing `QAEN` IDs or KDFs and is verified bidirectionally against Go's standard library `crypto/hpke`. Note on secret-key representations: `MLKEM768-X25519` uses the 32-byte seed directly, whereas QuantAegis `ML-KEM-768` secret keys use the FIPS 203 expanded 2,400-byte decapsulation key (directly usable for HPKE decapsulation, not exportable as the 64-byte standard HPKE `sk` seed).

## Standards-track CMS `AuthEnvelopedData` (`RFC 9629` / `RFC 9936`)

For multi-recipient PKI/CMS files using published RFCs only, use `CmsAuthEnvelopedData` (Rust opt-in `cms` feature and Python; `qa.Cms` in JS/WASM):

- Implements `ContentInfo(AuthEnvelopedData)` (`RFC 5083` / `RFC 5084`, DER-sorted `SET OF RecipientInfo`, optional `authAttrs` AAD) with `OtherRecipientInfo [4]` (`id-ori-kem`) and `KEMRecipientInfo` (`RFC 9629` / `RFC 9936`).
- Supports `ML-KEM-512`, `ML-KEM-768`, and `ML-KEM-1024` with `HKDF-SHA256`, pure-Rust constant-time RFC 3394 `AES-128-KW` / `AES-256-KW`, `AES-128-GCM` / `AES-256-GCM`, both `SubjectKeyIdentifier` and `IssuerAndSerialNumber`, optional `ukm`, and canonical DER or `-----BEGIN CMS-----` PEM (`RFC 7468`).
- Enforces `SecurityPolicy` on both KEM and symmetric strength (rejecting 128-bit symmetric suites under `CryptrecCategory3Plus`) and pre-allocation bounds (`CmsOptions`), verified against the verbatim official RFC 9936 Appendix C vector and live bidirectional OpenSSL 3.6+/4.x `openssl cms`.

For `QAEN` size bounds, legacy `Envelope::open` / `open_with_keyring` / `KemKeyring::open` accept both v1 and v2 without the default `16 MiB` / `1 MiB` limits for `v0.3.1` compatibility; use `open_auto` / `open_with_options` (or `openAuto` / `createKeyring().open(...)` in JS/WASM) to enforce `EnvelopeOptions` bounds. During key rotation, deploy updated readers before switching writers to `QAEN` v2 or tightening policy; see the [Rust envelope specification](../rustdoc/quantaegis_sdk/envelope/index.html) · [Python usage](python.md) · [JS/WASM usage](wasm.md).
