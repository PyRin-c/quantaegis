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

QuantAegis is pre-1.0 and awaits an independent cryptographic audit.
[Security policy](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md) ·
[JavaScript and WebAssembly guide](https://pyrin-c.github.io/quantaegis/en/wasm.html)
