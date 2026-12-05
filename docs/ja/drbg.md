# SHA-256・HMAC・乱数生成の役割

鍵生成には予測困難な乱数が必要です。Rust の `quantaegis-drbg` は SHA-256、HMAC-SHA-256 と、それを内部で使う決定論的乱数生成器 HMAC_DRBG を公開しています。SDK 経由で鍵を生成するチュートリアルでは、SDK が OS の乱数源を使います。

しくみを読む　[SHA-256 のブロック処理](sha256-mechanism.md) · [HMAC-SHA-256 の二重のハッシュ](hmac-mechanism.md) · [HMAC_DRBG の生成と再シード](hmac-drbg-mechanism.md)

| 型 | 入力 | 得られるもの |
| --- | --- | --- |
| `Sha256` | 最大 2⁶¹ − 1 バイトのデータ | 32 バイトのダイジェスト。SHA-3 とは別のハッシュ関数 |
| `HmacSha256` | 共有鍵とデータ | 鍵を共有する相手が照合できる認証コード |
| `HmacDrbgSha256` | 初期化時のエントロピーなど | 秘密の内部状態を更新しながら生成する疑似乱数列 |

HMAC は同じ秘密鍵を持つ人が生成・検証します。検証鍵を公開して第三者にも検証を任せる配布物では、[デジタル署名](sign.md)を使います。HMAC_DRBG の出力の予測困難性は初期化と再シードに使うエントロピーに依存します。初期化条件、出力の上限、再シード要求は Rust API で確認できます。[乱数生成クレートの API](../rustdoc/quantaegis_drbg/index.html) · [NIST SP 800-90A Rev. 1](https://doi.org/10.6028/NIST.SP.800-90Ar1)

`Sha256` と `HmacSha256` を段階的に使う場合、`try_update` と `try_finalize_into` の `Result` で状態や入力のエラーを確認できます。`HmacSha256::verify` の戻り値は `Choice` です。公開してよい検証結果を判定する箇所で `.into_bool()` を使います。

`HmacDrbgSha256` をプリミティブの `CryptoRng` として渡すにはアダプターが必要です。アダプターは `DrbgReseedRequired` を扱い、16 KiB の累積出力上限などで求められる再シードに新しいエントロピーを供給します。
