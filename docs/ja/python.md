# Python のクラスと例外

`from quantaegis import Envelope, MlDsa65` のように公開モジュールから読み込みます。引数と戻り値の詳細は、このサイトと同じビルドの型定義で確認できます。[ネイティブ API の型定義](python-declarations.md) · [公開名と SecurityPolicy の定義](../reference/__init__.py)

| 呼び出し | 入力と結果 |
| --- | --- |
| `Envelope.generate_keypair(algorithm, policy=...)` | 指定方式のヘッダ付き公開鍵・秘密鍵を、この順のタプルで返す |
| `Envelope.seal(public_key, plaintext, *, aad=..., aead=..., policy=...)` | 本文と追加データを受け取り、送信用のエンベロープを `bytes` で返す |
| `Envelope.open(secret_key, envelope, *, aad=..., policy=...)` | 認証済みの本文を `bytes` で返す |
| `Envelope.open_with_keyring(secret_keys, envelope, ...)` | ローテーション中に同方式の鍵を順に試し、復号した本文を返す |
| `Envelope.inspect(envelope)` | 認証前のヘッダから KEM 名、AEAD 名、カプセル長を返す |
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

`open` は認証タグを検証する前に、ヘッダが指定する KEM とポリシー・受信鍵を照合します。禁止された方式なら `PolicyViolationError`、許可された方式でも受信鍵の方式と異なれば `InvalidKeyError` になります。AAD の不一致やタグ検証失敗は `DecryptionError` です。`inspect` も解釈できないヘッダには `DecryptionError` を返します。外部から受け取ったパケットを拒否する処理では、アプリ側の鍵・引数を確認した上で基底例外 `QuantAegisError` を扱えます。

`open_with_keyring` には新旧の方式が混在する `bytes` の鍵を渡せます。各鍵のヘッダを読み、パケットと方式が一致する鍵をすべて解析してから復号を試します。読めない鍵ヘッダや、同方式で壊れた鍵があれば `InvalidKeyError` になります。旧方式を禁止する前に保存済みデータを移行してください。署名の鍵更新には `AgileSignature.verify_with_keyring` を使えます。

`Envelope.seal`、`Envelope.open`、`Envelope.open_with_keyring` の戻り値の `bytes` を Python が確保できない場合は `MemoryError` が発生します。Python の SHAKE 出力は 1 回あたり最大 16 MiB です。バインディングは Python 側へ結果をコピーした後、一時出力を消去します。

## SDK のポリシー

| `policy` | この版で許可する方式 |
| --- | --- |
| `cryptrec_category3_plus` | 鍵生成・復号・鍵のデコードなどの既定値。Category 3 以上。ML-KEM-512、ML-DSA-44、SLH-DSA-SHAKE-128s/f は対象外 |
| `permissive` | 実装済みの全方式 |
| `nist_post_2030` | 現在実装する全方式。Category 1・2 も含むため、既定値より許容範囲が広い |
| `hybrid_required` | KEM は X-Wing、署名は MLDSA65-Ed25519-SHA512 のみ |

Python の DER/PEM エンコーダは `permissive` で動作します。たとえば ML-KEM-512 の公開鍵を PEM に書き出せても、既定値で読み込むと `PolicyViolationError` になります。その方式を許可する運用ではデコーダにも明示的にポリシーを渡します。方式名を調べる `AgileKem.inspect_public_key` と `AgileSignature.inspect_verifying_key` の既定値は `permissive` です。

署名時と検証時の `ctx` は最大 255 バイトです。超過時は `QuantAegisError`、検証鍵の解析失敗時は `InvalidKeyError` が発生します。秘密鍵、共有秘密、復号した本文、秘密鍵 PEM を保持する Python の `bytes` と `str` は不変で、ライブラリから消去できません。コピーと保持時間を最小限にしてください。[暗号化の例](encrypt.md) · [署名の例](sign.md)
