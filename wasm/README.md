# QuantAegis WebAssembly

The package includes an ESM wrapper, TypeScript declarations and the compiled
WebAssembly module. Pass the module bytes or a `WebAssembly.Module` to
`initQuantAegisWasm`. Key generation, encapsulation and randomized signing
require WebCrypto.

In a Node.js 20+ ESM module:

```js
import { readFile } from "node:fs/promises";
import { initQuantAegisWasm } from "@quantaegis/wasm";

const url = new URL(import.meta.resolve("@quantaegis/wasm/quantaegis_wasm.wasm"));
const qa = await initQuantAegisWasm(await readFile(url));
console.log(Buffer.from(qa.sha3_256("abc")).toString("hex"));
```

In a browser, serve the included Wasm file and pass the result of
`Response.arrayBuffer()` to the same initializer.

The initializer checks for Wasm ABI version 1 and rejects a missing or
incompatible version with `WebAssembly.LinkError`. Use the binary and wrapper
shipped together.

`qa.shake256(data, outLen)` accepts integer lengths from 0 to 2,147,483,647,
subject to available memory. Other lengths raise `RangeError` before allocation.
SHA-3 and SHAKE wipe their input and output buffers in Wasm linear memory and
scrub the Wasm shadow stack. Clear sensitive JavaScript-owned `Uint8Array` copies
with `.fill(0)` after use.

QuantAegis is pre-1.0 and awaits an independent cryptographic audit.
[Security policy](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md) ·
[JavaScript and WebAssembly guide](https://pyrin-c.github.io/quantaegis/en/wasm.html)
