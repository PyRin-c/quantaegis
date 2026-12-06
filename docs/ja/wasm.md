# JavaScript / WebAssembly の初期化と型

`@quantaegis/wasm` が公開されているリリースでは、`npm install @quantaegis/wasm` で ESM ラッパー、TypeScript 型宣言、ビルド済み Wasm を取得できます。次の例は Node.js 20 以降の ESM から実行できます。

```js
import { readFile } from "node:fs/promises";
import { initQuantAegisWasm } from "@quantaegis/wasm";

const url = new URL(import.meta.resolve("@quantaegis/wasm/quantaegis_wasm.wasm"));
const qa = await initQuantAegisWasm(await readFile(url));
console.log(Buffer.from(qa.sha3_256("abc")).toString("hex"));
```

Rust で生成した Wasm モジュールを ESM ラッパーに渡します。鍵生成・カプセル化・通常の署名には `globalThis.crypto.getRandomValues` が必要です。リポジトリのルートでビルドし、Node.js の統合テストを実行できます。

```sh
rustup target add wasm32-unknown-unknown
cargo build --locked -p quantaegis-wasm --target wasm32-unknown-unknown --release
node --test wasm/test/quantaegis.test.mjs
```

次の例はリポジトリのルートに置いた `.mjs` ファイルから実行できます。

```js
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { initQuantAegisWasm } from "./wasm/quantaegis.mjs";

const bytes = await readFile("target/wasm32-unknown-unknown/release/quantaegis_wasm.wasm");
const qa = await initQuantAegisWasm(bytes);
const { ek, dk } = qa.XWing.keygen();
const { ct, sharedSecret } = qa.XWing.encaps(ek);
assert.deepEqual(qa.XWing.decaps(dk, ct), sharedSecret);
```

ブラウザでは `fetch` で取得した Wasm の `ArrayBuffer` を同じ初期化関数に渡します。鍵とカプセルは `Uint8Array` です。署名の `verify` は成功時に正常終了し、署名が一致しない場合は例外を送出します。ネイティブのエラーコードは `QuantAegisWasmError.code` で確認できます。[JS/WASM の型宣言](wasm-declarations.md) · [X-Wing の入出力](x-wing.md)

ESM ラッパーとバイナリは同じパッケージから取得してください。初期化関数は Wasm ABI バージョン 1 を確認し、バージョンのエクスポートがない場合や互換性がない場合に `WebAssembly.LinkError` を送出します。

`qa.shake256(data, outLen)` の出力長は 0 から 2,147,483,647 までの整数です。範囲外の値や整数以外の値には、メモリ確保前に `RangeError` が発生します。範囲内でも利用できるメモリに依存します。生のハッシュ関数は必須ポインタが NULL のとき `-1`、長さが不正なとき `-2` を返します。空のハッシュ入力と空の SHAKE 出力では長さ 0 と NULL を指定できます。

ML-KEM と X-Wing の `decaps` は、正しい長さの不正なカプセルからも 32 バイトの値を返します。得られた値だけで通信相手や本文の正当性は確認できません。現行の `main` チェックアウトでは、ラッパーが SHA-3 と SHAKE の入出力の Wasm 内コピーを消去し、Wasm のシャドウスタックも消去します（公開済み npm `@quantaegis/wasm@0.1.1` では SHA-3 / SHAKE バッファを `freePublic` で解放し `scrubStack()` は呼び出しません）。機密値には `Uint8Array` を使い、使用後に JavaScript 側で所有するコピーを `.fill(0)` で消去してください。

バンドラ不要のブラウザ Wasm ⇔ Python FastAPI 連携デモ（`QAEN` v1 エンベロープ、`MLDSA65-Ed25519-SHA512` バイナリフレーム署名、`SecurityPolicy` 切替。公開 npm `@quantaegis/wasm@0.1.1` と現行チェックアウト `QUANTAEGIS_DEMO_LOCAL=1` の両モードに対応）は [`examples/web-wasm-fastapi/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/web-wasm-fastapi) を参照してください。
