# 構成とエンベロープ形式

プリミティブ層は鍵や署名を型で区別し、ML-KEM、ML-DSA、SLH-DSA、SHA-3 などを `no_std` で提供します。`quantaegis-drbg` は SHA-256、HMAC、HMAC_DRBG と生のノイズ源のヘルステストを提供します。ハイブリッド層はプリミティブを古典暗号と組み合わせ、SDK は方式識別子、鍵の保存形式、ポリシー、エンベロープを扱います。Python はこの SDK 全体を公開し、JS/WASM は個別の方式に加えてネイティブの `QAEN` v1 エンベロープ・`AgileKem`・`SecurityPolicy` を公開します。C ABI は個別の方式を生バッファで呼び出せるようにします。[言語別の対応表](api.md)

## エンベロープ v1 を開くまで

`QAEN` は Rust SDK、Python、JS/WASM が共有する QuantAegis 固有の形式です。C ABI の公開 API は個別のプリミティブを扱います。

| 順序 | 格納するもの |
| --- | --- |
| 固定ヘッダ（10 バイト） | マジック `QAEN`、バージョン、KEM ID、AEAD ID、KEM カプセル長 |
| 可変長ヘッダ | KEM のカプセル |
| 本文 | AEAD 暗号文と 16 バイトの認証タグ |

1. 送信者の `seal` は毎回カプセル化を実行し、ヘッダと共有秘密を用途専用ラベル付きの SHAKE256 に入力して 32 バイトの AEAD 鍵と 12 バイトの nonce を得ます。
2. AES-256-GCM または ChaCha20-Poly1305 で本文を暗号化します。ヘッダ全体と長さ付きの呼び出し元 AAD を認証対象に含めます。
3. 受信側の `inspect` は復号前の振り分けに使えます。ヘッダの真正性が確定するのは、対応する秘密鍵と同じ AAD で `open` が成功したときです。

鍵を更新する期間は新しい公開鍵で暗号化し、受信側の `open_with_keyring` には新旧の秘密鍵を渡せます。ポリシーを先に厳しくして旧方式を禁止すると、その方式の保存済みデータも開けなくなります。[Rust のエンベロープ仕様](../rustdoc/quantaegis_sdk/envelope/index.html) · [Python の呼び出し方](python.md)
