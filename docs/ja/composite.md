# MLDSA65-Ed25519-SHA512 で複合署名を検証する

移行期間に ML-DSA-65 と Ed25519 の両方による検証を要求したい場合は、RFC 10073 の複合署名を使えます。QuantAegis が扱う組み合わせは `MLDSA65-Ed25519-SHA512` です。

Rust で受信したバッファを直接検証するには `mldsa65_ed25519::VerifyingKey::verify_encoded(pk, msg, ctx, sig)` を使います。公開鍵と署名を借用し、Ed25519 と ML-DSA-65 の両方の検証に成功した場合にのみ受理します。

しくみを読む　[ML-DSA と Ed25519 を結び付けるしくみ](composite-mechanism.md)

入力は本文、コンテキスト、複合署名鍵です。署名処理は本文の SHA-512 ハッシュに方式専用のラベルとコンテキストを結び付け、両方式で署名します。結果は 3,373 バイトの複合署名です。検証者は対応する二つの公開鍵成分を使い、両方の署名が有効なときに受理します。

Python では `MlDsa65Ed25519.keygen()` で鍵を作り、署名チュートリアルと同様に `sign` と `verify` を呼びます。各成分には複合署名専用の新しい鍵を使います。既存の単独署名鍵やそのシードを成分鍵に流用すると、方式間の鍵分離が失われます。公開鍵や署名を保存するときは複合方式の識別子と一緒に扱います。[署名の例](sign.md) · [Rust API](../rustdoc/quantaegis_hybrid/mldsa65_ed25519/index.html) · [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html)
