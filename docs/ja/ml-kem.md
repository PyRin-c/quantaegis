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

## Rust でバッファと借用した入力を使う

バイト列から一度だけ共有秘密を取り出す場合は、`MlKem768::decaps_bytes_into` に秘密鍵とカプセルのスライス、出力先の `SharedSecret` の可変参照を渡します。秘密鍵を検査してからカプセルの長さを確認し、エラー時は出力を変更しません。正しい長さのカプセルには暗黙的棄却が適用されます。入力した秘密鍵のバイト列は呼び出し側が所有し、使用後の消去も呼び出し側が行います。

同じ秘密鍵を繰り返し使う場合は、`DecapsulationKey::from_bytes` で一度読み込み、型付きのカプセルとともに `decaps_into` に渡します。鍵をコピーせずに検査する場合は `EncapsulationKey::validate_bytes` または `DecapsulationKey::validate_bytes`、用意した領域に鍵を生成する場合は `keygen_into` を使えます。いずれも全 3 方式で利用できます。[ML-KEM-768 の Rust API](../rustdoc/quantaegis_ml_kem/ml_kem_768/index.html)

検査済みの秘密鍵とカプセルのバイト列がある場合は、`MlKem768::decaps_ciphertext_into` に鍵の参照と `&[u8; CT_LEN]`、共有秘密の出力先を渡せます。可変長のスライスは `try_into()` で長さを確認してから渡します。未初期化・消去済みの鍵は拒否され、出力は変わりません。

送信側では `EncapsulationKeyRef::from_bytes` が公開鍵の長さと係数を検査し、元のバイト列を借用します。返された値の `encaps_into` に乱数源と `Ciphertext`、`SharedSecret` の可変参照を渡します。乱数の取得が失敗した場合は両方の出力が保持されます。どちらの方法も全 3 方式で使えます。

ワークスペースの FIPS モジュールでは、`FipsModule::ml_kem_keygen_with` に `MlKemParam::ek_len()` とコールバックを渡すと、鍵ペアの整合性検査とハンドル登録の後に公開鍵を受け取れます。`ml_kem_encaps_with` には `ct_len()`、共有秘密の出力先、暗号文を受け取るコールバックを渡します。コールバックは成功時に 1 回だけ実行され、その間だけバイト列を借用できます。共有秘密はコールバックが戻った後に書き込みます。出力先がスライスの場合は、従来の `ml_kem_keygen` と `ml_kem_encaps` を使えます。

試験ベクトルやプロトコル実装向けの `hazmat` 機能には、全 3 方式で `keygen_internal_into` と `encaps_internal_into` があります。前者は指定した公開鍵と秘密鍵に書き込み、後者は検査済みの `EncapsulationKeyRef` から暗号文と共有秘密を出力します。シードとカプセル化用の乱数は呼び出し側が管理します。固定値や再利用した値を本番では使わず、通常は乱数源を渡す API を使ってください。
