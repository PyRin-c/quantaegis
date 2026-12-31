# QuantAegis WebAssembly

The package includes an ESM wrapper, TypeScript declarations and the compiled
WebAssembly module. Pass a `BufferSource`, `WebAssembly.Module`, `Response`, or
`Promise<Response>` to `initQuantAegisWasm`. Key generation, encapsulation,
envelope sealing, and randomized signing require `globalThis.crypto.getRandomValues`.

In a Node.js 20+ ESM module:

```js
import { readFile } from "node:fs/promises";
import { initQuantAegisWasm, SecurityPolicy } from "@quantaegis/wasm";

const url = new URL(import.meta.resolve("@quantaegis/wasm/quantaegis_wasm.wasm"));
const qa = await initQuantAegisWasm(await readFile(url));

const { publicKey, secretKey } = qa.Envelope.generateKeypair({
  algorithm: "x-wing",
  policy: SecurityPolicy.HYBRID_REQUIRED,
});
const envelope = qa.Envelope.sealV2(publicKey, "hello PQC", {
  aad: "order=42",
  aead: "aes-256-gcm",
  kidMode: "derived",
  policy: SecurityPolicy.HYBRID_REQUIRED,
});
const plaintext = qa.Envelope.openAuto(secretKey, envelope, {
  aad: "order=42",
  allowV1: false,
  requireKid: true,
  policy: SecurityPolicy.HYBRID_REQUIRED,
});
```

Alongside frozen `QAEN` v1 (`seal` / `open`) and `QAEN` v2 (`sealV2` / `openAuto`),
the wrapper exposes indexed `qa.Envelope.createKeyring()` handles (O(1) `kid`
lookup, wiped on `close()`), QAEN v2 streaming (`createStreamSealer` /
`createStreamOpener` and Web Streams `createSealTransformStream` /
`createOpenTransformStream`), experimental one-shot IETF `qa.HpkeBase`
(`ML-KEM-768` / `MLKEM768-X25519`), and standards-track multi-recipient `qa.Cms`
(`RFC 9629` + `RFC 9936` `AuthEnvelopedData` DER & PEM for ML-KEM-512/768/1024).

In a browser, serve the included Wasm file and pass `fetch("/quantaegis_wasm.wasm")`
directly to `initQuantAegisWasm` (validates `response.ok` and uses streaming
instantiation with `arrayBuffer()` fallback).

The initializer checks for Wasm ABI version 2 and rejects a missing or
incompatible version with `WebAssembly.LinkError`. Use the binary and wrapper
shipped together.

`qa.shake256(data, outLen)` accepts integer lengths from 0 to 2,147,483,647,
subject to available memory. Other lengths raise `RangeError` before allocation.
All secret-handling paths (`Envelope`, `HpkeBase`, `Cms`, `AgileKem`, KEMs,
signatures, SHA-3, and SHAKE) wipe their secret buffers in Wasm linear memory
via `freeSecret` and scrub the 128 KiB Wasm shadow stack. Clear sensitive
JavaScript-owned `Uint8Array` copies with `.fill(0)` after use.

QuantAegis is pre-1.0 and awaits an independent cryptographic audit.
[Security policy](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md) ·
[JavaScript and WebAssembly guide](https://pyrin-c.github.io/quantaegis/en/wasm.html)
