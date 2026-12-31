# SDK を使う

Rust の `quantaegis-sdk` と Python の `quantaegis` は、本文の暗号化、署名、方式の制限、鍵の更新をアプリケーションから扱うための API を提供します。新旧の鍵や方式が共存する期間を設けたいときに使えます。

| やりたいこと | 使う API |
| --- | --- |
| 受信者向けのメッセージや保存レコードを保護し、注文 ID などに結び付ける | `Envelope.seal_v2` と `Envelope.open_auto`（または凍結版 v1 の `seal` / `open`）。本文の暗号化・AAD・任意の `kid`・サイズ上限をまとめて扱えます |
| 大容量ファイルやストリームを全量バッファせずに暗号化・復号する | QAEN v2 ストリーミング（Rust / Python の `EnvelopeStreamSealer` / `EnvelopeStreamOpener`、Python の `seal_stream_iter` / `open_stream_iter`、JS/WASM の `createSealTransformStream` / `createOpenTransformStream`）。`finish()` で EOF を確認するまで各チャンク出力は仮出力として扱ってください |
| 外部の標準 HPKE 実装（Go `crypto/hpke` 等）と単発で相互運用する | `HpkeBase.seal` / `HpkeBase.open`（Rust では `hpke` feature、Python / JS・WASM では `HpkeBase`）。`ML-KEM-768` と `MLKEM768-X25519` に対応 |
| 標準 RFC に基づく複数受信者向け CMS ファイル（`RFC 9629` + `RFC 9936`）を扱う | `CmsAuthEnvelopedData`（Rust では `cms` feature、Python では `CmsAuthEnvelopedData`、JS/WASM では `qa.Cms`）。ML-KEM-512/768/1024 の `KEMRecipientInfo`・`HKDF-SHA256`・`AES-KW`・`AES-GCM`（DER / PEM）に対応 |
| 既存データを読みながら新しい方式や鍵に切り替える | `Envelope.open_with_keyring` と `SecurityPolicy`。新旧の鍵で復号できる期間と、古い方式を拒否する時点を決められます |
| 配布物の署名鍵を更新し、更新前後の署名を検証する | `AgileSignature`（Python）、`AgileSigningKey` と `AgileVerifyingKey`（Rust） |
| 既存のツールから公開鍵を受け取る | 対象方式の SPKI コーデックで読み込み、SDK の鍵型に変換します |
| 既存のプロトコルが定める形式で鍵カプセルや署名を扱う | プロトコルの実装と、各方式の生の鍵・署名を扱う API を使います |

高水準の `QAEN` v1/v2 単発・ストリーミングエンベロープ・実験的単発 `HpkeBase`・標準複数受信者 CMS（`CmsAuthEnvelopedData` / `qa.Cms`）・`AgileKem`・`SecurityPolicy` API は Rust・Python・JS/WASM で利用できます（Agile 署名鍵リングと標準 DER/PEM コーデックは Rust と Python で提供）。方式別および QAEN v2 の O(1) `kid` 索引・試行上限が必要な場合は、Rust / Python の `KemKeyring` または JS/WASM の `Envelope.createKeyring()`（`close()` で消去）、署名には `SignatureKeyring` を使ってください。言語別の対応範囲は[言語別の対応表](api.md)を参照してください。

## 基本操作

暗号化では、受信者が生成した公開鍵を送信者が信頼できる経路で受け取ります。送信者は `seal`（v1）または `seal_v2`（受信者公開鍵結合・コミットメント・任意の 16 バイト `kid`・`EnvelopeOptions` 上限付き v2）に公開鍵、本文、必要に応じて AAD を渡し、受信者は自分の秘密鍵と同じ AAD で `open` / `open_auto` します。たとえば別の注文 ID を指定すると、受信側は本文を受け付けません。AAD はアプリケーション側で管理します。[暗号化の基本例](encrypt.md)

`Envelope` は QuantAegis 間で利用する凍結版 `QAEN` v1 および `QAEN` v2（単発・ストリーミング）形式の両方に対応します。相手先と suite・`info` を合意して標準規格で相互運用する場合は `HpkeBase`、標準 RFC に基づく複数受信者 PKI/CMS ファイル（`RFC 9629` + `RFC 9936`）を扱う場合は `CmsAuthEnvelopedData`（JS/WASM では `qa.Cms`）を使います。`inspect` / `inspect_detailed` は暗号文ヘッダから未認証のメタデータを取り出します（Rust の `EnvelopeHeader` は `version()`・`kem()`・`aead()`・`kem_ct_len()`・`flags()`・`kid()`・`has_kid()` を提供）。受信したヘッダの値は振り分けに使い、本文を利用するのは認証付き復号が成功した後にします。AEAD 認証失敗は Rust では `Error::AuthenticationFailed`（Python では `DecryptionError`、WASM ではコード `-14`）になります。[エンベロープの構成](architecture.md) · [Python の例外とポリシー](python.md)

## 保存済みの暗号文を X-Wing に切り替える

この節では、すでに QuantAegis で保存した暗号文を扱います。RSA などを使う既存システムについては[従来の暗号からの移行手順](legacy-migration.md)を参照してください。

ML-KEM-768 で暗号化済みの注文レコードを保存しているサービスを想定します。新規書き込みと読み込みに別々のポリシーを渡すと、保存済みデータを読み続けながら新規書き込みを先に X-Wing へ切り替えられます。

1. 先に読み込み側へ新旧の秘密鍵を配備します。移行中は、ML-KEM-768 と X-Wing の両方を許可する `CRYPTREC_CATEGORY3_PLUS` で読み込みます。
2. 新規書き込みには X-Wing の公開鍵と `HYBRID_REQUIRED` を指定します。
3. 保存済みレコードを元の AAD で認証付き復号し、X-Wing で再暗号化します。置換前に新しい暗号文を読み戻せることを確認します。
4. 移行対象と必要なバックアップの扱いを確認してから、読み込み側も `HYBRID_REQUIRED` に切り替えます。旧鍵が鍵リングに残っていても、元の ML-KEM エンベロープは `PolicyViolationError` で拒否されます。

[Python 環境を準備](encrypt.md#準備)し、リポジトリのルートで実行します。例はレコードをメモリ上で作ります。実際の保管先への書き込みと置換はアプリケーションが担当します。

```sh
python docs/examples/migrate_envelopes.py
```

```python
{{#include ../examples/migrate_envelopes.py}}
```

### Rust で同じ移行を試す

Rust では `AgileKeyPair` と `SecurityPolicy` を使い、結果を `quantaegis_core::Error` で判定します。

```sh
cargo run --locked -p quantaegis-sdk --example envelope_migration
```

```rust
{{#include ../../crates/quantaegis-sdk/examples/envelope_migration.rs}}
```

## 配布物の署名鍵を更新する

配布元が ML-DSA-65 から `MLDSA65-Ed25519-SHA512` に切り替える例です。新方式で署名した配布物を出す前に、利用者へ信頼できる経路で新しい検証鍵を配ります。移行中の利用者は新旧の検証鍵を保持し、同じ `ctx` を指定して両方の署名を検証します。署名対象が実ファイルなら、配布元と利用者は同じファイルのバイト列を使います。

```sh
python docs/examples/rotate_signing_keys.py
```

```python
{{#include ../examples/rotate_signing_keys.py}}
```

`HYBRID_REQUIRED` が制限するのは方式です。同じ方式で旧鍵の受け付けを終了する場合は、信頼する鍵リングからその鍵を外します。過去の配布物を引き続き検証する運用では、その配布物用の検証鍵とポリシーを維持してください。この例の `AgileSignature.sign` は方式識別子付きの QuantAegis 署名を返します。生の ML-DSA 署名が必要な場合は、個別 API の[署名の例](sign.md)を使えます。[Rust の署名 API](../rustdoc/quantaegis_sdk/signature_agility/index.html)

### Rust で署名をコピーせずに検証する

`AgileSignatureRef::from_wire_bytes` は方式識別子付きの署名、`from_raw` は方式と生の署名を受け取り、長さを確認して元のバイト列を借用します。解析しただけでは署名の正当性は確認できません。メッセージとコンテキスト、ポリシーを指定して、単一の検証鍵なら `AgileVerifyingKey::verify_ref`、鍵のリストなら `verify_with_keyring_ref`、構造化鍵リングなら `SignatureKeyring::verify_ref_with_metadata` で検証します。鍵リングの試行上限は所有型を渡す場合と同じです。

署名、検証鍵、署名鍵の `wire_header()` は 11 バイトのヘッダーを返します。署名は `AgileSignatureRef` を使います。ヘッダーに続けて生のバイト列を書けば、中間の `Vec` を確保せずに同じ形式で出力できます。署名鍵を出力した場合、出力先の保護と消去は呼び出し側で行ってください。

### Rust で KEM 鍵のバッファを再利用する

`AgilePublicKey` と `AgileSecretKey` の `parse_wire_bytes(policy, bytes)` は、ヘッダー、ポリシー、鍵本体を検査し、方式と入力内の鍵への参照を返します。秘密鍵の `wire_algorithm` はヘッダーのみを読みます。

生の鍵から書き出すときは `checked_wire_header(policy, algorithm, raw)` が返す 7 バイトの直後に、検査した同じ `raw` を書き込みます。すでに鍵オブジェクトがあれば `wire_header()` を使えます。秘密鍵を格納した入出力バッファは呼び出し側が保護し、使用後に消去してください。

## 既存の公開鍵を SDK に取り込む

受信者の ML-KEM 公開鍵を SPKI PEM で受け取った場合は、まずコーデックで方式名と生の公開鍵を取り出します。次に `AgileKem.public_from_raw` で `Envelope.seal` が受け取る鍵形式に変換します。例では受信者が手元でサンプル鍵を作り、送信者に渡す PEM を用意します。

```sh
python docs/examples/import_recipient_key.py
```

```python
{{#include ../examples/import_recipient_key.py}}
```

標準コーデックに渡す生の公開鍵は `AgileKem.public_to_raw` で取り出せます。Rust は `AgileSignature::from_raw` で生の署名を格納し、`raw_bytes` で取り出せます。変換した署名の認証には検証鍵を使います。DER 鍵コーデックは長さフィールドを最大 3 オクテットまで扱います。PEM の読み取りも、復号した DER に同じ上限を適用します。[Python の変換一覧](python.md#生の鍵署名を変換する) · [対応方式と鍵形式](api.md)

この版は 1.0 未満の評価版です。公開 API の成熟度、独立監査、検証の範囲は[セキュリティ方針](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#maturity--production-readiness-status)で確認できます。
