# X-Wing で二つの鍵共有方式を使う

X-Wing は ML-KEM-768 と楕円曲線鍵共有 X25519 を組み合わせたハイブリッド KEM です。送信者は、受信者の複合公開鍵を使って ML-KEM のカプセルと X25519 の一時公開鍵を作ります。仕様で定めた結合関数が二つの共有値などを処理し、両者が共通の 32 バイトを得ます。

しくみを読む　[X-Wing の二つの鍵共有](x-wing-mechanism.md)

QuantAegis が実装する版は Internet-Draft の第 11 版です。公開鍵は 1,216 バイト、秘密鍵は 32 バイト、カプセルは 1,120 バイトです。相互運用先とはこの仕様版も合わせます。

Rust で鍵をコピーせずに形式を確認するには、`xwing::EncapsulationKey::validate_bytes` で公開鍵の長さと ML-KEM 部分を検査します。`xwing::DecapsulationKey::validate_bytes` は秘密鍵シードが 32 バイトかを確認します。

Agile KEM 鍵と `QAEN` v1/v2 エンベロープは draft-11 の識別子 `0x0201` を保存します。最終 RFC に互換性がない場合は新しい識別子を割り当て、`0x0201` の draft-11 データは引き続き読み取れるようにします。[リリース互換性方針](https://github.com/PyRin-c/quantaegis/blob/main/RELEASING.md#4-draft-standard-compatibility-policy)

```python
from quantaegis import XWing

ek, dk = XWing.keygen()
ct, shared = XWing.encaps(ek)
assert XWing.decaps(dk, ct) == shared
```

本文を送る場合は、暗号化チュートリアルの鍵生成で `Envelope.generate_keypair("x-wing")` を指定できます。SDK の `hybrid_required` ポリシーは KEM を X-Wing に限定します。[暗号化の例](encrypt.md) · [Rust API](../rustdoc/quantaegis_hybrid/xwing/index.html) · [X-Wing draft-11](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11)

Rust では、型付きの秘密鍵と受信した暗号文のスライスを `XWing::decaps_bytes` に渡せます。暗号文は 1,120 バイトであることを確認してから借用します。長さが異なる場合は `Ciphertext::from_bytes` と同じ `Error::InvalidLength` が返ります。
