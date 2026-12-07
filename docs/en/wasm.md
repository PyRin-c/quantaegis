# JavaScript and WebAssembly

For releases that include `@quantaegis/wasm`, install it with `npm install @quantaegis/wasm`. The package includes the ESM wrapper, TypeScript declarations and compiled Wasm. In a Node.js 20+ ESM module:

```js
import { readFile } from "node:fs/promises";
import { initQuantAegisWasm } from "@quantaegis/wasm";

const url = new URL(import.meta.resolve("@quantaegis/wasm/quantaegis_wasm.wasm"));
const qa = await initQuantAegisWasm(await readFile(url));
console.log(Buffer.from(qa.sha3_256("abc")).toString("hex"));
```

Build the Wasm module and run the Node.js integration tests from the repository root.

```sh
rustup target add wasm32-unknown-unknown
cargo build --locked -p quantaegis-wasm --target wasm32-unknown-unknown --release
node --test wasm/test/quantaegis.test.mjs
```

In Node.js, read the compiled module with `readFile` and pass the bytes to `initQuantAegisWasm`, exported by `wasm/quantaegis.mjs`. In a browser, pass `fetch("/quantaegis_wasm.wasm")` (a `Response` or `Promise<Response>` — the initializer validates `response.ok` and uses `WebAssembly.instantiateStreaming` with `arrayBuffer()` fallback), a `WebAssembly.Module`, or a `BufferSource`. Key generation, KEM encapsulation, envelope sealing, and randomized signing require `globalThis.crypto.getRandomValues`.

Use the ESM wrapper and binary from the same package. The initializer checks for Wasm ABI version 2 and rejects a missing or incompatible version with `WebAssembly.LinkError`.

For authenticated encryption, use the native synchronous `qa.Envelope` (`QAEN` v1 with `AES-256-GCM` or `ChaCha20-Poly1305`), `qa.AgileKem`, and `qa.SecurityPolicy`:

```js
const { publicKey, secretKey } = qa.Envelope.generateKeypair({
  algorithm: "x-wing",
  policy: qa.SecurityPolicy.HYBRID_REQUIRED,
});
const packet = qa.Envelope.seal(publicKey, "confidential payload", {
  aad: "order=42",
  aead: "aes-256-gcm",
  policy: qa.SecurityPolicy.HYBRID_REQUIRED,
});
const plaintext = qa.Envelope.open(secretKey, packet, {
  aad: "order=42",
  policy: qa.SecurityPolicy.HYBRID_REQUIRED,
});
```

`qa.Envelope.openWithKeyring(secretKeys, packet, { aad, policy, ignoreUnknownAlgorithms, maxAttempts })` supports zero-downtime key rotation. On the lower-level KEM APIs, `qa.XWing.keygen()` returns `{ ek, dk }`, `encaps(ek)` returns `{ ct, sharedSecret }`, `decaps(dk, ct)` recovers the 32-byte secret, and `validateEk(ek)` / `validateDk(dk)` (ML-KEM) validate raw keys independently. Native failures expose a numeric code via `QuantAegisWasmError.code` (including `-11` policy violation, `-12` unsupported algorithm, `-13` unsupported version, `-14` authentication failed, and `-15` encryption failed). [TypeScript declarations](wasm-declarations.md)

`qa.shake256(data, outLen)` takes an integer from 0 to 2,147,483,647. Out-of-range or non-integer values raise `RangeError` before allocation. Allowed lengths are subject to available memory. Raw hash exports return `-1` for a required null pointer and `-2` for an invalid length. Empty hash input and empty SHAKE output may use a null pointer with length zero.

This release implements X-Wing draft-11. ML-KEM and X-Wing decapsulation return 32 bytes even for an invalid capsule of the correct length; use `qa.Envelope` (or authenticate payloads separately) rather than trusting a raw shared secret alone. Every secret-handling path (`Envelope`, `AgileKem`, KEMs, signatures, SHA-3, and SHAKE) wipes its Wasm linear-memory buffers via `freeSecret` and scrubs the 128 KiB Wasm shadow stack (`quantaegis_wasm_scrub_stack`). Keep sensitive values in `Uint8Array` buffers and clear each JavaScript-owned copy with `.fill(0)` after use.

For a runnable zero-bundler browser Wasm <-> Python FastAPI demo (with `QAEN` v1 envelopes using native `qa.Envelope` on `QUANTAEGIS_DEMO_LOCAL=1` / 0.2.0+ with fallback for published `0.1.1`, `MLDSA65-Ed25519-SHA512` binary-framed signatures, and live `SecurityPolicy` cutover), see [`examples/web-wasm-fastapi/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/web-wasm-fastapi).
