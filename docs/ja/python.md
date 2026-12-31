# Python のクラスと例外

`from quantaegis import Envelope, MlDsa65` のように公開モジュールから読み込みます。引数と戻り値の詳細は、このサイトと同じビルドの型定義で確認できます。[ネイティブ API の型定義](python-declarations.md) · [公開名と SecurityPolicy の定義](../reference/__init__.py)

| 呼び出し | 入力と結果 |
| --- | --- |
| `Envelope.generate_keypair(algorithm, policy=...)` | 指定方式のヘッダ付き公開鍵・秘密鍵を、この順のタプルで返す |
| `Envelope.seal(public_key, plaintext, *, aad=..., aead=..., policy=...)` | 本文と追加データを受け取り、QAEN v1 エンベロープを `bytes` で返す |
| `Envelope.seal_v2(public_key, plaintext, *, aad=..., aead=..., kid_mode=..., kid=..., policy=...)` | 公開鍵結合・コミットメント・任意の 16 バイト `kid` 付きの QAEN v2 エンベロープを返す |
| `Envelope.open(secret_key, envelope, *, aad=..., policy=...)` / `Envelope.open_auto(...)` | QAEN v1/v2 の認証済み本文を返す（`open` は v0.3.1 互換の無制限、`open_auto` は版・AEAD・`kid`・サイズ上限を強制） |
| `Envelope.open_with_keyring(secret_keys, envelope, ...)` | ローテーション中に同方式の鍵を順に試し、復号した本文を返す |
| `Envelope.inspect(envelope)` / `Envelope.inspect_detailed(envelope)` | 認証前ヘッダを取得（`inspect` は従来の 3 要素、`inspect_detailed` は版・`flags`・`kid` を追加） |
| `EnvelopeStreamSealer` / `EnvelopeStreamOpener` / `seal_stream_iter` / `open_stream_iter` | QAEN v2 ストリーミング暗号化・復号（非終端 1 MiB、必須終端レコード、`KemKeyring.open_stream`、コンテキストマネージャによる終了時消去）。`finish()` で EOF と余剰バイトなしを確認するまで各片は仮出力として扱う |
| `HpkeBase.seal(public_key, plaintext, *, suite=..., info=..., aad=..., policy=...)` | 実験的 IETF HPKE Base 単発 `(enc, ct_tag)`（`ML-KEM-768` は `open` に 2,400 B 展開済み秘密鍵を使用・64 B 標準シードではない、`MLKEM768-X25519` は 32 B シード。生鍵または `QAPK`/`QASK` 対応、`seal_concat` / `open_concat` も提供） |
| `CmsAuthEnvelopedData.encrypt(recipients, plaintext, ...)` / `decrypt(...)` | 標準規格の複数受信者 CMS `AuthEnvelopedData`（`RFC 9629` + `RFC 9936`）。ML-KEM-512/768/1024、`AES-256-GCM` / `AES-128-GCM`、`AES-KW`、`HKDF-SHA256`、任意 `ukm`・`auth_attrs_der`、DER / PEM に対応（`QAPK`/`QASK` または RFC 9935 SPKI/PKCS#8 DER 鍵を受付） |
| `MlDsa65.sign(sk, msg, ctx=...)` | 本文と用途名への署名を `bytes` で返す |
| `MlDsa65.verify(pk, msg, sig, ctx=...)` | 成功時は `None`。本文または署名の不一致で `VerificationError` |

`AgileKem` と `AgileSignature` は方式識別子付きの鍵を扱います。公開鍵を標準形式で交換する場合は、たとえば `ml_kem_public_to_spki_pem("ml-kem-768", ek)` に素の公開鍵を渡します。SPKI は公開鍵、PKCS#8 は秘密鍵を格納する形式で、DER はバイナリ、PEM はテキスト表現です。

保存した暗号文の移行、署名鍵の更新、PEM 公開鍵の取り込みは[SDK の使用例](sdk.md)を参照してください。

## 生の鍵・署名を変換する

| データ | 生のバイト列から Agile フレームへ | 生のバイト列を取り出す |
| --- | --- | --- |
| KEM 公開鍵 | `AgileKem.public_from_raw` | `AgileKem.public_to_raw` |
| KEM 秘密鍵 | `AgileKem.secret_from_raw` | `AgileKem.secret_to_raw` |
| 検証鍵 | `AgileSignature.verifying_from_raw` | `AgileSignature.verifying_to_raw` |
| 署名鍵 | `AgileSignature.signing_from_raw` | `AgileSignature.signing_to_raw` |
| 署名 | `AgileSignature.signature_from_raw` | `AgileSignature.signature_to_raw` |

生のバイト列から変換する際は方式名を渡します。既定ポリシーは `cryptrec_category3_plus` で、禁止された方式には `PolicyViolationError` が発生します。不正な鍵には `InvalidKeyError`、不正な署名長や署名フレームには `VerificationError` が発生します。署名の変換では形式と長さを確認します。本文の認証には `AgileSignature.verify` を使います。署名鍵には各方式の API が返すバイト列を渡します。`MlDsa65Ed25519` ではそのバイト列が複合シードで、長さは `MlDsa65Ed25519.SEED_LEN` です。

## 受信時のエラーと鍵のローテーション

`Envelope.open` は認証タグを検証する前に、エンベロープヘッダの解析と宣言 KEM のポリシー検証を先に行い、続いて受信鍵のポリシー検証と方式一致確認を行います（`AgileSignature.verify` も同様に署名の方式ポリシー検証を先に行います）。未知のアルゴリズム wire ID や未知・非対応 OID には `UnsupportedAlgorithmError`、禁止された方式には `PolicyViolationError`、許可方式どうしの不一致には `InvalidKeyError`（署名では `VerificationError`）が発生します。AAD の不一致・タグ検証失敗・不正ヘッダ・未対応バージョンは `DecryptionError` です。`inspect` でも不正ヘッダ・未対応バージョンには `DecryptionError`、未知 KEM/AEAD wire ID には `UnsupportedAlgorithmError` が発生します。

`Envelope.open_with_keyring` と `AgileSignature.verify_with_keyring` には新旧の方式が混在する `bytes` の鍵列を渡せます。各鍵のヘッダを検査し、方式一致鍵のみを既定上限（方式あたり最大 64 本）まで試行します。`ignore_unknown_algorithms=True` を指定すると、構造上妥当な未知アルゴリズムの鍵フレームをスキップしつつ、破損・切り詰めフレームは引き続き `InvalidKeyError` で拒否します。方式別および QAEN v2 の O(1) `kid` 索引（`add_wire_key_with_kid`・`add_wire_key_with_derived_kid`・`open_with_options`・`open_with_metadata` / `verify_with_metadata`）が必要な場合は構造化鍵リング `KemKeyring` / `SignatureKeyring` を利用してください。QAEN v2 に `kid` がある場合は最大 1 鍵のみ試行し、不一致時に線形探索へフォールバックしません。旧方式を禁止する前に保存済みデータを移行してください。

`Envelope.generate_keypair`・`AgileKem.generate_keypair`・`AgileSignature.generate_keypair` は `algorithm=None`（省略時）に指定ポリシーの既定方式を選びます（KEM は `X-Wing`、署名は `hybrid_required` で `MLDSA65-Ed25519-SHA512`、それ以外で `ML-DSA-65`）。禁止方式を明示指定した場合は従来どおり `PolicyViolationError` になります。

`Envelope.seal`、`Envelope.open`、`Envelope.open_with_keyring` の戻り値の `bytes` を Python が確保できない場合は `MemoryError` が発生します。Python の SHAKE 出力は 1 回あたり最大 16 MiB です。バインディングは Python 側へ結果をコピーした後、一時出力を消去します。

## SDK のポリシー

| `policy` | この版で許可する方式 |
| --- | --- |
| `cryptrec_category3_plus` | 鍵生成・復号・鍵のデコードなどの既定値。Category 3 以上。ML-KEM-512、ML-DSA-44、SLH-DSA-SHAKE-128s/f は対象外 |
| `permissive` | 実装済みの全方式 |
| `nist_post_2030` | 現在実装する全方式。Category 1・2 も含むため、既定値より許容範囲が広い |
| `hybrid_required` | KEM は X-Wing、署名は MLDSA65-Ed25519-SHA512 のみ |

Python の DER/PEM エンコーダは `permissive` で動作します。たとえば ML-KEM-512 の公開鍵を PEM に書き出せても、既定値で読み込むと `PolicyViolationError` になります。その方式を許可する運用ではデコーダにも明示的にポリシーを渡します。方式名を調べる `AgileKem.inspect_public_key` と `AgileSignature.inspect_verifying_key` の既定値は `permissive` です。

RFC 9935 / RFC 9881 のシード形式 PKCS#8 へ書き出す場合は、`keygen()` が返す展開済み秘密鍵ではなく CSPRNG シードを渡します（展開済み秘密鍵を渡すと案内付きの `InvalidKeyError` になります）。

```python
import os
from quantaegis import MlDsa65, ml_dsa_seed_to_pkcs8_pem, ml_kem_seed_to_pkcs8_pem, ml_kem_private_from_pkcs8_pem

dsa_seed = os.urandom(32)
dsa_pk, dsa_sk = MlDsa65.from_seed(dsa_seed)
dsa_pkcs8_pem = ml_dsa_seed_to_pkcs8_pem("ml-dsa-65", dsa_seed)

kem_seed = os.urandom(64)
kem_pkcs8_pem = ml_kem_seed_to_pkcs8_pem("ml-kem-768", kem_seed)
_, kem_dk = ml_kem_private_from_pkcs8_pem(kem_pkcs8_pem)
```

署名時と検証時の `ctx` は最大 255 バイトです。超過時は `QuantAegisError`、検証鍵の解析失敗時は `InvalidKeyError` が発生します。秘密鍵、共有秘密、復号した本文、秘密鍵 PEM を保持する Python の `bytes` と `str` は不変で、ライブラリから消去できません。コピーと保持時間を最小限にしてください。[暗号化の例](encrypt.md) · [署名の例](sign.md)
