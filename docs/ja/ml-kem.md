# ML-KEM で共有秘密を作る

ML-KEM は FIPS 203 が定める鍵カプセル化機構です。受信者は公開するカプセル化鍵 `ek` と保管する秘密鍵 `dk` を作ります。送信者は `ek` でカプセル化して、送信用の暗号文 `ct` と手元に残す共有秘密を得ます。受信者が `dk` で `ct` を開くと、同じ 32 バイトの共有秘密を得ます。安全性の基礎に、雑音を加えた格子上の方程式から秘密を求める問題があります。

しくみを読む　[ML-KEM はどうやって同じ鍵を作るのか](ml-kem-mechanism.md)

| パラメータ | 公開鍵 (B) | カプセル (B) | Python クラス |
| --- | ---: | ---: | --- |
| ML-KEM-512 | 800 | 768 | `MlKem512` |
| ML-KEM-768 | 1184 | 1088 | `MlKem768` |
| ML-KEM-1024 | 1568 | 1568 | `MlKem1024` |

```python
from quantaegis import MlKem768

ek, dk = MlKem768.keygen()
ct, sender_secret = MlKem768.encaps(ek)
assert MlKem768.decaps(dk, ct) == sender_secret
```

正しい長さのカプセルが内部の整合性検査に失敗すると、暗黙的棄却により秘密鍵とカプセルから導出した代替の 32 バイトを返します。戻り値から検査の成否は判定できません。本文を送る用途では、認証タグの検証まで行う SDK の `Envelope.open` を使います。[本文を暗号化する例](encrypt.md) · [Rust API](../rustdoc/quantaegis_ml_kem/index.html) · [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203)
