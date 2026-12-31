# Rust の型とクレート

SDK が crates.io に公開されているバージョンでは、アプリケーションに `cargo add quantaegis-sdk` で追加できます。

本文の暗号化には高水準の `quantaegis-sdk` を使います。チェックアウトしたワークスペースのルートで `cargo run --locked -p quantaegis-sdk --example envelope` を実行すると、次の例が復号した本文を確認して終了します。

```rust
{{#include ../../crates/quantaegis-sdk/examples/envelope.rs}}
```

`Envelope::seal` は `Result<Vec<u8>>` を返します。鍵、ポリシー、暗号文のエラーは `quantaegis_core::Error` で扱えます。新規導入では `Envelope::seal_v2` / `Envelope::open_auto`（受信者公開鍵結合・コミットメント・任意の 16 バイト `kid`・`EnvelopeOptions` 上限）や、大容量データ向けの `EnvelopeStreamSealer` / `EnvelopeStreamOpener` を推奨します。実験的な単発 IETF HPKE Base（`HpkeBase`）や標準複数受信者 CMS（`CmsAuthEnvelopedData`、`RFC 9629` + `RFC 9936`）を使う場合は、オプトイン feature を有効にしてください（`cargo add quantaegis-sdk --features hpke,cms`）。[Envelope のメソッド](../rustdoc/quantaegis_sdk/envelope/struct.Envelope.html) · [エラーの種類](../rustdoc/quantaegis_core/error/enum.Error.html)

| 用途 | rustdoc |
| --- | --- |
| 鍵の生成・ローテーション・標準形式への変換 | [quantaegis_sdk](../rustdoc/quantaegis_sdk/index.html) |
| 共通トレイト、乱数源、秘密値の型 | [quantaegis_core](../rustdoc/quantaegis_core/index.html) |
| 鍵カプセル化 | [quantaegis_ml_kem](../rustdoc/quantaegis_ml_kem/index.html) · [quantaegis_hybrid](../rustdoc/quantaegis_hybrid/index.html) |
| 署名と検証 | [quantaegis_ml_dsa](../rustdoc/quantaegis_ml_dsa/index.html) · [quantaegis_slh_dsa](../rustdoc/quantaegis_slh_dsa/index.html) · [複合署名](../rustdoc/quantaegis_hybrid/mldsa65_ed25519/index.html) |
| ハッシュ、XOF、疑似乱数生成 | [quantaegis_sha3](../rustdoc/quantaegis_sha3/index.html) · [quantaegis_drbg](../rustdoc/quantaegis_drbg/index.html) |

ML-DSA のストリーミングでは `VerifyingKey::mu_hasher_from_bytes` と `SigningKey::mu_hasher_from_bytes` で、鍵のバイト列を借用して処理を開始できます。

スタック容量が限られる場合は、[ML-DSA](ml-dsa.md) と [SLH-DSA](slh-dsa.md) の `sign_into`、`sign_deterministic_into`、`verify_bytes` で呼び出し側の署名バッファを使えます。

X-Wing への移行とポリシーの切り替えは[Rust の SDK 使用例](sdk.md#rust-で同じ移行を試す)を参照してください。

ファイルの作成元も確認するには、[Rust ファイル保管 CLI](https://github.com/PyRin-c/quantaegis/blob/main/examples/rust-vault-cli/README.ja.md) を試してください。レコード ID と本文に対する署名を検証してから、平文または移行後の暗号文を書き出します。

個別のプリミティブで乱数を必要とする操作には `CryptoRng` 実装を渡します。上の SDK 例では鍵生成とカプセル化の乱数を SDK が OS から取得します。

`Envelope::open` は本文の認証前に、ヘッダの KEM とポリシー・受信鍵を照合します。この段階で `Error::PolicyViolation` または `Error::InvalidDecapsulationKey` が返ることがあります。

## SHAKE の出力と状態の再利用

`quantaegis_sha3` の `Shake128` と `Shake256` では、`update` に分割した入力を順に渡せます。必要な出力を一度に取得するには `finalize_xof_into` を使います。出力後に内部状態が消去され、次の `update` は新しいメッセージの先頭から始まります。以前の版では出力後の再利用が定義されていなかったため、旧版でも動かすコードではメッセージごとに新しいインスタンスを作ってください。

同じ入力から出力を分けて読み取る場合は、`finalize_xof` が返すリーダーの `squeeze` を繰り返し呼び出します。
