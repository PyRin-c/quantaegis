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

ブラウザでは `fetch("/quantaegis_wasm.wasm")`（`Response` または `Promise<Response>`。初期化関数が `response.ok` を検証し、`WebAssembly.instantiateStreaming` と `arrayBuffer()` フォールバックを実行）、`WebAssembly.Module`、または `BufferSource` をそのまま `initQuantAegisWasm` に渡せます。

ESM ラッパーとバイナリは同じパッケージから取得してください。初期化関数は Wasm ABI バージョン 2 を確認し、バージョンのエクスポートがない場合や互換性がない場合に `WebAssembly.LinkError` を送出します。

認証付き暗号化には、WebCrypto AEAD に依存せず WASM 内で同期完結するネイティブ `qa.Envelope`（`QAEN` v1 および `QAEN` v2、`AES-256-GCM` / `ChaCha20-Poly1305`）、`qa.AgileKem`、`qa.SecurityPolicy`、および実験的単発 IETF HPKE Base の `qa.HpkeBase`（`ML-KEM-768` / `MLKEM768-X25519`）を利用できます。

```js
const { publicKey, secretKey } = qa.Envelope.generateKeypair({
  algorithm: "x-wing",
  policy: qa.SecurityPolicy.HYBRID_REQUIRED,
});
const packet = qa.Envelope.sealV2(publicKey, "confidential payload", {
  aad: "order=42",
  aead: "aes-256-gcm",
  kidMode: "derived",
  policy: qa.SecurityPolicy.HYBRID_REQUIRED,
});
const plaintext = qa.Envelope.openAuto(secretKey, packet, {
  aad: "order=42",
  allowV1: false,
  requireKid: true,
  policy: qa.SecurityPolicy.HYBRID_REQUIRED,
});
```

鍵ローテーションには従来の `qa.Envelope.openWithKeyring(secretKeys, packet, ...)` に加え、QAEN v2 の O(1) `kid` 索引に対応し `close()` 時に保持鍵を線形メモリから消去する `qa.Envelope.createKeyring({ maxAttempts })` ハンドル（`addKey`・`open`・`openWithMetadata`・`openStream`・`close`）を利用できます。大容量データには QAEN v2 ストリーミング API（`qa.Envelope.createStreamSealer` / `createStreamOpener` および Web Streams の `createSealTransformStream` / `createOpenTransformStream`。非終端 1 MiB・既定上限 4 GiB / 最大 64 GiB。`finish()` / ストリーム完了で EOF を確認するまで出力片は仮出力として扱う）を提供します。外部標準との相互運用には、単発 HPKE の `qa.HpkeBase.seal` / `open`（および `sealConcat` / `openConcat`）に加え、複数受信者向け標準 CMS `AuthEnvelopedData`（`RFC 9629` + `RFC 9936`）の `qa.Cms.encrypt` / `encryptPem` / `decrypt` / `decryptPem` を使用します。低レベル KEM API では `validateEk(ek)`（ML-KEM / X-Wing）および `validateDk(dk)`（ML-KEM）による単体鍵検証も利用可能です。ネイティブのエラーコードは `QuantAegisWasmError.code` で確認できます（`-11`: ポリシー違反、`-12`: 未対応アルゴリズム、`-13`: 未対応バージョン、`-14`: 認証失敗、`-15`: 暗号化失敗）。[JS/WASM の型宣言](wasm-declarations.md) · [X-Wing の入出力](x-wing.md)

`qa.shake256(data, outLen)` の出力長は 0 から 2,147,483,647 までの整数です。範囲外の値や整数以外の値には、メモリ確保前に `RangeError` が発生します。範囲内でも利用できるメモリに依存します。生のハッシュ関数は必須ポインタが NULL のとき `-1`、長さが不正なとき `-2` を返します。空のハッシュ入力と空の SHAKE 出力では長さ 0 と NULL を指定できます。

ML-KEM と X-Wing の `decaps` は、正しい長さの不正なカプセルからも 32 バイトの値を返します。得られた値だけで通信相手や本文の正当性は確認できないため、認証付き暗号化には `qa.Envelope` を使ってください。すべての秘密処理パス（`Envelope`・`AgileKem`・各 KEM・署名・SHA-3・SHAKE）は Wasm 線形メモリ内の秘密バッファを `freeSecret` で消去し、128 KiB の Wasm シャドウスタック（`quantaegis_wasm_scrub_stack`）も消去します。機密値には `Uint8Array` を使い、使用後に JavaScript 側で所有するコピーを `.fill(0)` で消去してください。

バンドラ不要のブラウザ Wasm ⇔ Python FastAPI デモは、既定で公開 v0.2.0 パッケージを使います。公開版とチェックアウト版のどちらも QAEN v1 にネイティブの `qa.Envelope` と `qa.AgileKem` を使い、`MLDSA65-Ed25519-SHA512` バイナリフレーム署名と `SecurityPolicy` の切替を試せます。[デモのセットアップ](https://github.com/PyRin-c/quantaegis/blob/main/examples/web-wasm-fastapi/README.ja.md)
