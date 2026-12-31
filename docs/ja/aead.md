# AES-256-GCM と ChaCha20-Poly1305 で本文を守る

認証暗号（AEAD）は、本文を読める人を鍵の保有者に限定し、受信した内容の変更も検出します。QuantAegis では `Envelope` が KEM の共有秘密から AEAD の鍵と nonce を導出します。利用者が指定するのは本文、受信者、必要に応じて注文番号などの追加認証データ（AAD）です。

しくみを読む　[AES-256-GCM の暗号化とタグ](aes-gcm-mechanism.md) · [ChaCha20 の鍵ストリームと Poly1305](chacha20-poly1305-mechanism.md)

| SDK の識別名 | 本文を暗号化する仕組み | 変更を検出する仕組み |
| --- | --- | --- |
| `aes-256-gcm` | 256 ビット鍵の AES をカウンタモードで使用 | GHASH を用いて認証タグを計算 |
| `chacha20-poly1305` | ChaCha20 が生成した鍵ストリームと本文を組み合わせる | Poly1305 を用いて認証タグを計算 |

どちらも `QAEN` v1・v2 エンベロープで 12 バイトの nonce と 16 バイトの認証タグを使います（QAEN v2 ストリーミングでは各レコードの 12 バイト nonce を `base_nonce XOR (0^8 || i_BE)` で導出します）。パケットを交換する両者が対象の `QAEN` 形式（ヘッダ、鍵導出、AAD の組み立て方）に対応していることが前提です。AAD は送受信者間で一致させます。秘密にしたい値は本文に入れてください。

```python
from quantaegis import Envelope

public_key, secret_key = Envelope.generate_keypair("x-wing")
packet = Envelope.seal(public_key, b"invoice", aead="chacha20-poly1305")
assert Envelope.open(secret_key, packet) == b"invoice"
```

[エンベロープ形式](architecture.md) · [NIST SP 800-38D（GCM）](https://doi.org/10.6028/NIST.SP.800-38D) · [RFC 8439（ChaCha20-Poly1305）](https://www.rfc-editor.org/rfc/rfc8439.html)
