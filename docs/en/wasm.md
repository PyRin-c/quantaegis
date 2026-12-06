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

Use the ESM wrapper and binary from the same package. The initializer checks for Wasm ABI version 1 and rejects a missing or incompatible version with `WebAssembly.LinkError`.

On the initialized instance, `qa.XWing.keygen()` returns `{ ek, dk }`. Calling `qa.XWing.encaps(ek)` returns `{ ct, sharedSecret }`. The recipient can recover the shared secret with `qa.XWing.decaps(dk, ct)`. Keys and ciphertexts are `Uint8Array` values. A signature mismatch throws an exception. Native failures expose a numeric code via `QuantAegisWasmError.code`. [TypeScript declarations](wasm-declarations.md)

`qa.shake256(data, outLen)` takes an integer from 0 to 2,147,483,647. Out-of-range or non-integer values raise `RangeError` before allocation. Allowed lengths are subject to available memory. Raw hash exports return `-1` for a required null pointer and `-2` for an invalid length. Empty hash input and empty SHAKE output may use a null pointer with length zero.

This release implements X-Wing draft-11. ML-KEM and X-Wing decapsulation return 32 bytes even for an invalid capsule of the correct length. A returned secret alone cannot authenticate a message. On the current `main` checkout, the wrapper wipes its Wasm copies of SHA-3 and SHAKE inputs and outputs and scrubs the Wasm shadow stack (the published npm `@quantaegis/wasm@0.1.1` package releases SHA-3 and SHAKE buffers via `freePublic` without `scrubStack()`). Keep sensitive values in `Uint8Array` buffers and clear each JavaScript-owned copy with `.fill(0)` after use.

For a runnable zero-bundler browser Wasm <-> Python FastAPI demo (with `QAEN` v1 envelopes, `MLDSA65-Ed25519-SHA512` binary-framed signatures, live `SecurityPolicy` cutover, and both published `@quantaegis/wasm@0.1.1` and local checkout `QUANTAEGIS_DEMO_LOCAL=1` modes), see [`examples/web-wasm-fastapi/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/web-wasm-fastapi).
