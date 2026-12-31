# 言語別の対応表

まず目的の行で言語の対応を確認し、各言語のページで呼び出し方とエラーの扱いを調べてください。

| 機能 | Rust | Python | C ABI | JS/WASM |
| --- | --- | --- | --- | --- |
| ML-KEM-512 / 768 / 1024、X-Wing | 全方式 | 全方式 | 全方式 | 全方式 |
| ML-DSA-44 / 65 / 87、MLDSA65-Ed25519-SHA512 | 全方式 | 全方式 | 全方式 | 全方式 |
| SLH-DSA-SHAKE（128 / 192 / 256） | s・f | s・f | s・f | f |
| SHA3-256 / 512、SHAKE128 / 256 | 4 種 | 4 種 | 4 種 | SHA3-256、SHAKE256 |
| Envelope、ポリシー、鍵ローテーション | SDK（`QAEN` v1/v2、`KemKeyring` O(1) `kid`） | SDK（`QAEN` v1/v2、`KemKeyring` O(1) `kid`） | — | Envelope（`QAEN` v1/v2、`createKeyring` ハンドル）・AgileKem・SecurityPolicy |
| ストリーミング認証暗号（`QAEN` v2 `FLAG_STREAM`） | SDK（`EnvelopeStreamSealer` / `EnvelopeStreamOpener`、`KemKeyring::open_stream`） | `EnvelopeStreamSealer` / `EnvelopeStreamOpener`、`seal_stream_iter` / `open_stream_iter`、`KemKeyring.open_stream` | — | `Envelope.createStreamSealer` / `createStreamOpener`、`ring.openStream`、Web Streams `createSealTransformStream` / `createOpenTransformStream` |
| 実験的 IETF HPKE Base 単発（`ML-KEM-768`、`MLKEM768-X25519`） | SDK（`hpke` feature、既定 OFF） | `HpkeBase` | — | `HpkeBase` |
| 標準複数受信者 CMS（`RFC 9629` + `RFC 9936` `AuthEnvelopedData`、ML-KEM-512/768/1024） | SDK（`cms` feature、既定 OFF） | `CmsAuthEnvelopedData`（DER / PEM） | — | `qa.Cms`（DER / PEM） |
| 生の鍵・署名と Agile フレームの相互変換 | SDK | SDK | — | AgileKem |
| ML-KEM・ML-DSA・SLH-DSA の SPKI / PKCS#8（DER / PEM） | SDK | SDK | — | — |
| SHA-256、HMAC-SHA-256、HMAC_DRBG の直接呼び出し | drbg クレート | — | — | — |

[**Rust** の型とクレート](rust.md) · [**Python** のクラスと例外](python.md) · [**C ABI** のヘッダとバッファ](c.md) · [**JS/WASM** の初期化と型](wasm.md)

鍵や暗号文は同じ方式でも API によって表現が違います。たとえば Python の `MlKem768.keygen()` は素の鍵バイト列を返し、`Envelope.generate_keypair()` は方式を識別するヘッダ付きの鍵を返します。保存した鍵を読み戻す際は、生成時に使った形式に対応する API を選びます。

Rust SDK、Python、JS/WASM は QuantAegis 固有の `QAEN` v1/v2 単発・ストリーミングエンベロープおよび `AgileKem`（`QAPK`/`QASK`）形式、実験的な単発 IETF `HpkeBase` API（`RFC 9180` + `draft-ietf-hpke-pq-05`: `ML-KEM-768` `0x0041` および `MLKEM768-X25519` `0x647A`、`HKDF-SHA256`、`AES-256-GCM`）、および標準複数受信者 CMS `AuthEnvelopedData`（`RFC 9629` + `RFC 9936` DER / PEM、ML-KEM-512/768/1024）を共有します。Agile 署名フレーム（`QAVK`/`QASG`/`QADS`）は Rust SDK と Python で共有します。C ABI で交換するのは各方式の生の鍵・カプセル・署名です。DER/PEM コーデックの対象は表の 3 系列です。Python の ML-KEM・ML-DSA 用 PKCS#8 エンコーダはそれぞれ 64・32 バイトのシードを受け取ります。`keygen()` が返す展開済み秘密鍵を直接渡すことはできません。

| 個別機能 | 対応範囲 |
| --- | --- |
| ML-DSA の External-μ（ストリーミング） | Rust のプリミティブ、Python |
| KEM 鍵の単体検査 | Rust（`validate_bytes` と型によるパース）、Python、C、JS/WASM（ML-KEM/X-Wing の `validateEk`、ML-KEM の `validateDk`） |
| テスト用の決定論的 KEM | Rust・C・Python は ML-KEM と X-Wing。JS/WASM の `qa.hazmat` は X-Wing |
| SHA-3 / SHAKE のストリーミング | Rust。他のバインディングは一括処理。Python の SHAKE 出力は 1 回あたり最大 16 MiB |
