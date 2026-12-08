# Contents

[Using QuantAegis](index.md)

[Search the guide](search.md)

# Tutorials

- [Migrate from classical to post-quantum cryptography](legacy-migration.md)
- [Use the SDK](sdk.md)
- [Send an encrypted message](encrypt.md)
- [Sign a release manifest](sign.md)
- [Examples by use case](examples.md)

# Cryptographic foundations and algorithms

- [Keys, encryption, and signatures](basics.md)
- [ML-KEM](ml-kem.md)
  - [How ML-KEM establishes a shared secret](ml-kem-mechanism.md)
- [X-Wing](x-wing.md)
  - [How X-Wing combines two shared secrets](x-wing-mechanism.md)
- [AES-256-GCM and ChaCha20-Poly1305](aead.md)
  - [How AES-GCM encrypts and authenticates](aes-gcm-mechanism.md)
  - [The ChaCha20 keystream and the Poly1305 tag](chacha20-poly1305-mechanism.md)
- [ML-DSA](ml-dsa.md)
  - [Challenges and responses in ML-DSA](ml-dsa-mechanism.md)
- [SLH-DSA](slh-dsa.md)
  - [Hash chains and trees in SLH-DSA](slh-dsa-mechanism.md)
- [MLDSA65-Ed25519-SHA512](composite.md)
  - [How ML-DSA and Ed25519 sign the same release](composite-mechanism.md)
- [SHA-3 and SHAKE](sha3.md)
  - [The SHA-3 sponge](sha3-mechanism.md)
  - [How SHAKE extends its output](shake-mechanism.md)
- [SHA-256, HMAC, and HMAC_DRBG](drbg.md)
  - [How SHA-256 processes blocks](sha256-mechanism.md)
  - [The two hashes in HMAC-SHA-256](hmac-mechanism.md)
  - [How HMAC_DRBG generates bytes and reseeds](hmac-drbg-mechanism.md)

# Public API

- [Binding support](api.md)
- [Rust](rust.md)
- [Python](python.md)
  - [Python type declarations](python-declarations.md)
- [C ABI](c.md)
  - [C functions and constants](c-declarations.md)
- [JavaScript / WebAssembly](wasm.md)
  - [TypeScript declarations](wasm-declarations.md)

# Design and verification

- [Architecture and envelope format](architecture.md)
- [Testing and audit status](verification.md)
