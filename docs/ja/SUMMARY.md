# 目次

[QuantAegis を使う](index.md)

[ガイドを検索](search.md)

# チュートリアル

- [従来の暗号からポスト量子暗号へ移行する](legacy-migration.md)
- [SDK を使う](sdk.md)
- [受信者にメッセージを送る](encrypt.md)
- [配布ファイルに署名する](sign.md)
- [ユースケース別サンプル一覧](examples.md)

# 暗号の基礎と方式

- [鍵・暗号化・署名の役割](basics.md)
- [ML-KEM](ml-kem.md)
  - [ML-KEM はどうやって同じ鍵を作るのか](ml-kem-mechanism.md)
- [X-Wing](x-wing.md)
  - [X-Wing の二つの鍵共有](x-wing-mechanism.md)
- [AES-256-GCM と ChaCha20-Poly1305](aead.md)
  - [AES-256-GCM の暗号化とタグ](aes-gcm-mechanism.md)
  - [ChaCha20 の鍵ストリームと Poly1305](chacha20-poly1305-mechanism.md)
- [ML-DSA](ml-dsa.md)
  - [ML-DSA の問いと応答](ml-dsa-mechanism.md)
- [SLH-DSA](slh-dsa.md)
  - [SLH-DSA のハッシュの鎖と木](slh-dsa-mechanism.md)
- [MLDSA65-Ed25519-SHA512](composite.md)
  - [ML-DSA と Ed25519 を結び付けるしくみ](composite-mechanism.md)
- [SHA-3 と SHAKE](sha3.md)
  - [SHA-3 のスポンジ構造](sha3-mechanism.md)
  - [SHAKE が出力の続きを作るしくみ](shake-mechanism.md)
- [SHA-256・HMAC・HMAC_DRBG](drbg.md)
  - [SHA-256 のブロック処理](sha256-mechanism.md)
  - [HMAC-SHA-256 の二重のハッシュ](hmac-mechanism.md)
  - [HMAC_DRBG の生成と再シード](hmac-drbg-mechanism.md)

# 公開 API

- [言語別の対応表](api.md)
- [Rust](rust.md)
- [Python](python.md)
  - [Python の型宣言](python-declarations.md)
- [C ABI](c.md)
  - [C 関数・定数の一覧](c-declarations.md)
- [JavaScript / WebAssembly](wasm.md)
  - [JS/WASM の型宣言](wasm-declarations.md)

# 設計と検証

- [構成とエンベロープ形式](architecture.md)
- [テストと監査状況](verification.md)
