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

In Node.js, read the compiled module with `readFile` and pass the bytes to `initQuantAegisWasm`, exported by `wasm/quantaegis.mjs`. In a browser, pass the `ArrayBuffer` returned by the fetched Wasm response. Key generation, KEM encapsulation and randomized signing require `globalThis.crypto.getRandomValues`.

On the initialized instance, `qa.XWing.keygen()` returns `{ ek, dk }`. Calling `qa.XWing.encaps(ek)` returns `{ ct, sharedSecret }`. The recipient can recover the shared secret with `qa.XWing.decaps(dk, ct)`. Keys and ciphertexts are `Uint8Array` values. A signature mismatch throws an exception. Native failures expose a numeric code via `QuantAegisWasmError.code`. [TypeScript declarations](wasm-declarations.md)

This release implements X-Wing draft-11. ML-KEM and X-Wing decapsulation return 32 bytes even for an invalid capsule of the correct length. A returned secret alone cannot authenticate a message. Keep secret keys, seeds and shared secrets in `Uint8Array` buffers and clear each owned copy with `.fill(0)` after use. Wiping Wasm memory cannot clear copies on the JavaScript heap.

For a runnable zero-bundler browser Wasm <-> Python FastAPI demo (with `QAEN` v1 envelopes, `MLDSA65-Ed25519-SHA512` binary-framed signatures, and live `SecurityPolicy` cutover), see [`examples/web-wasm-fastapi/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/web-wasm-fastapi).
