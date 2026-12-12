# 外部で作成した ML-DSA-65 署名をオフラインで検証する

[English](README.md)

[verify.py](verify.py) は、SPKI 公開鍵、その DER の信頼済み SHA-256 フィンガープリント、元ファイル、分離署名を受け取ります。検証には QuantAegis の Python バインディングと標準ライブラリだけを使います。秘密鍵、OpenSSL、クラウドアカウント、ネットワーク接続は不要です。

## 公開サンプルを試す

[環境構築と CI](#環境構築と-ci) に従ってチェックアウトから wheel をインストールし、リポジトリのルートで実行します。[サンプル](fixtures/) は合成データです。原文は `00…ff` を 16 回繰り返し、末尾に `00` を付けた 4,097 バイトです。QuantAegis が計算した 64 バイトの μ に OpenSSL 3.6.1 が使い捨て鍵で署名しました。公開可能なデータだけを収録しています。

```sh
python examples/external-key-interop/verify.py --format der --key examples/external-key-interop/fixtures/public.der --pin de36db17c442b76b6356099eb474fe853383f0e5a2387615981c731ea0fc766d --message examples/external-key-interop/fixtures/message.bin --signature examples/external-key-interop/fixtures/signature.bin
```

PEM を使う場合は `--format der` を `--format pem` に、`public.der` を `public.pem` に変更します。ピンは共通です。5 つの引数をそれぞれ 1 回だけ指定してください。同じ値の繰り返しや `--名前 値` と `--名前=値` を混ぜた重複指定も構文エラー（終了コード 2）です。入力不正、ファイル読み込み失敗、署名不正は 1 です。

自動化では引数列を固定し、パスを個別の値として渡します。信頼できない追加引数は連結しないでください。終了コードが 0 で、標準出力が `Verified Pure ML-DSA-65` の 1 行だけの場合に検証成功と判定します。標準の `-h` と `--help` も終了コード 0 を返しますが、ヘルプを表示するだけです。

**ピンは信頼できる別経路で配布します。** 署名者、環境、用途に対応する鍵を認証済みの経路で登録します。ピンは SPKI DER 全体の SHA-256 を表す 16 進 64 文字です。未確認のファイルに同梱された鍵からその場でピンを作ると、鍵と署名をまとめて差し替えられても検出できません。鍵の更新・失効やデータの鮮度は別途管理してください。このコマンドは証明書チェーン検証や鍵の現在の状態の照会を行いません。検証から利用まで内容が変わらないローカルファイルを使い、差し替え可能なパスの再読み込みを避けてください。

## 検証プロファイル

- **公開鍵** — RFC 9881 の `id-ml-dsa-65`（`2.16.840.1.101.3.4.3.18`）に限定します。パラメータは省略必須で、NULL も拒否します。BIT STRING の未使用ビットは 0、生鍵は 1,952 バイトです。単一の DER オブジェクト、または SDK 形式の `PUBLIC KEY` PEM 1 ブロック（Base64 は 64 桁折り返し、LF または CRLF、最後の改行は省略可）を渡します。この例は鍵入力を 8 KiB に制限します。SDK の既定ポリシーと鍵コーデックを使い、アルゴリズムと正規エンコードの一致を確認します。
- **原文** — 改行を含む全バイトをそのまま渡します。`MlDsa65.mu_hasher(pk, ctx=b"")` に 64 KiB ずつ読み込み、自分で計算した μ を `verify_mu` で検証します。Pure ML-DSA の μ は生公開鍵、コンテキスト、原文に依存します。この例はコンテキストを空に固定します。他のプロトコルでは最大 255 バイトのコンテキストを使えるため、両者の合意が必要です。
- **分離署名** — 3,309 バイトの生署名のみを受け付けます。ASN.1 ラッパー、JWS、Base64 テキスト、SDK エンベロープは対象外です。外部 μ は Pure 署名の処理を分担する方法で、通常の原文検証と互換です。別のドメインと事前ハッシュ識別子を使う HashML-DSA（PreHash、FIPS 204 アルゴリズム 4・5）は対象外です。ダイジェストや μ を原文として渡すと二重にハッシュされ、署名対象が変わります。受信した μ で原文検証を代用しないでください。

[RFC 9881 §§2–4](https://www.rfc-editor.org/rfc/rfc9881.html#section-2) · [Appendix D](https://www.rfc-editor.org/rfc/rfc9881.html#appendix-D) · [FIPS 204 §§5–6, Table 2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) · [OpenSSL ML-DSA](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/) · [pkeyutl](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/) · [dgst](https://docs.openssl.org/3.5/man1/openssl-dgst/)

## AWS KMS との対応関係（資料上のみ）

AWS へのリクエスト、認証情報の利用、サービスのエミュレーションは行っていません。ローカルの OpenSSL による確認範囲は暗号演算とデータ形式です。実機の保証には及びません。

1. 認証済みの `GetPublicKey` の結果で、想定する鍵 ARN、`KeySpec=ML_DSA_65`、`KeyUsage=SIGN_VERIFY`、`SigningAlgorithms` に `ML_DSA_SHAKE_256` が含まれることを確認します。署名結果の鍵 ARN とアルゴリズムも照合します。アルゴリズム名だけでは鍵サイズを特定できません。`PublicKey` の内容は SPKI DER です。
2. この用途で使うのは `RAW`（API の長さ制約に合わせ 1～4,096 バイト）または `EXTERNAL_MU`（長い原文でも必ず 64 バイト）です。μ の計算には同じ公開鍵と空コンテキストを使います。Sign に独立したコンテキスト欄はありません。汎用の `DIGEST` や独自の事前ハッシュは使いません。検証側は署名からどちらの経路で署名したかを判定できません。乱数を使う署名では実行ごとに署名値が変わり得ます。
3. HTTP JSON や CLI 出力の `PublicKey` と `Signature` は Base64 を一度だけ復号して保存します。SDK がバイナリで返す場合はそのまま使います。認証済み DER のピン、保存したファイル、原文を上記コマンドに渡します。検証 CLI は AWS メタデータを読みません。

[GetPublicKey](https://docs.aws.amazon.com/kms/latest/APIReference/API_GetPublicKey.html) · [Sign](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html) · [Offline verification](https://docs.aws.amazon.com/kms/latest/developerguide/offline-operations.html) · [AWS ML-DSA example](https://aws.amazon.com/blogs/security/how-to-create-post-quantum-signatures-using-aws-kms-and-ml-dsa/)

## 対応表

Windows x64、CPython 3.13.5、QuantAegis 0.2.0（ローカルの PyO3 wheel）、OpenSSL CLI・ライブラリ 3.6.1 および 4.1.0（`default` provider）で測定しました。実測行は両バージョンで確認しています。3.5 LTS 系は [Ubuntu CI の対象](https://github.com/actions/runner-images/blob/main/images/ubuntu/Ubuntu2604-Readme.md)です。クラウドの行は 2026-12-12 に確認した AWS KMS API 資料に基づきます。

| 方向 | 形式と操作 | 根拠 |
| --- | --- | --- |
| OpenSSL → Python | ML-DSA-65 SPKI DER/PEM、4,096 バイトの原文署名と 131,073 バイトの原文の μ に対する `pkeyutl -pkeyopt mu:1` 署名。ストリーミングと一括で検証 | 実測 |
| Python → OpenSSL | ML-DSA-65 SPKI DER/PEM。`sign` と `sign_mu` の各署名を `pkeyutl` で原文・μ のそれぞれに対して検証し、各改変を拒否。`dgst` でも原文を検証 | 実測 |
| Python ↔ OpenSSL | ML-KEM-768 SPKI DER/PEM、両方向のカプセル化・脱カプセル化と同長の暗号文改変に対する暗黙的拒否 | 実測 |
| AWS KMS → オフライン検証 | 通信形式を復号した `GetPublicKey` の DER と `Sign` の生署名 | 資料上のみ |
| 外部でのカプセル化 → AWS KMS | `ML_KEM_768`、`ENCAPSULATE_DECAPSULATE`、`ML_KEM`、`Decapsulate` | 資料上のみ |

[既存の Rust 試験](../../tests/interop/README.md) は公開鍵と PKCS#8 を交換します。本例では各実装がそれぞれの秘密鍵を保持します。Python からの外部 μ の受け渡しと分離ファイルの検証により、[X.509](../openssl-x509-interop/README.ja.md)、[JWT](../pqc-jwt-backchannel/README.ja.md)、[C11 複合署名](../c11-ffi-quickstart/README.ja.md) の各例を補います。

負例の一つでは、SHA-512 を使う HashML-DSA 用の入力（FIPS 204 アルゴリズム 4）を OpenSSL の試験専用オプション `message-encoding:0` で署名します。Pure 検証でその署名が拒否されることを確認します。HashML-DSA 自体の相互運用は未検証です。

ML-KEM は署名検証 CLI とは独立の試験です。RFC 9935 の OID は `2.16.840.1.101.3.4.4.2` でパラメータは省略します。生鍵は 1,184 バイト、暗号文は 1,088 バイト、共有秘密は 32 バイトです。受信者の公開鍵は別途認証します。正しい長さの暗号文が改ざんされた場合も、暗黙的拒否により 32 バイトが返り得ます。利用前に鍵の一致を確認してください。

[RFC 9935](https://www.rfc-editor.org/rfc/rfc9935.html) · [FIPS 203 §7, Table 3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) · [AWS KMS ML-KEM](https://docs.aws.amazon.com/kms/latest/developerguide/pqkeys.html) · [Decapsulate](https://docs.aws.amazon.com/kms/latest/APIReference/API_Decapsulate.html)

## 環境構築と CI

Python 3.13 と Rust 1.88 以降を使用します。リポジトリのルートで `python -m venv .venv` により新しい仮想環境を作成し、POSIX では `. .venv/bin/activate`、PowerShell では `.\.venv\Scripts\Activate.ps1` を実行します。初回の構築にはダウンロードが必要な場合があります。Cargo の依存をキャッシュ済みなら maturin に `--offline` を追加できます。

```sh
python -m pip install --require-hashes -r .github/requirements/requirements-maturin.txt -r .github/requirements/requirements-ci-test.txt
maturin build --locked --jobs 1 --out dist
```

生成された単一の wheel をインストールします。POSIX では `python -m pip install --no-index --no-deps dist/quantaegis-*-cp310-abi3-*.whl`、PowerShell では `python -m pip install --no-index --no-deps (Get-Item dist/quantaegis-*-cp310-abi3-*.whl).FullName` を使います。

以下の検査はオフラインで実行できます。最初のコマンドは公開サンプルとインストール済みの Python バインディングで動きます。全件を実行するには OpenSSL 3.5 以降を PATH に置くか、信頼済みの実行ファイルを `QUANTAEGIS_OPENSSL` に指定します。未導入や非対応バージョンは失敗になります。Windows の OpenSSL 連携試験では[一時ディレクトリのアクセス制限](https://docs.python.org/3.13/library/os.html#os.mkdir)のため CPython 3.13 以降を使います。

```sh
python -I -m unittest discover -s examples/external-key-interop -p test_verify.py -v
python -I -m unittest discover -s examples/external-key-interop -v
python -m mypy --strict examples/external-key-interop
```

[専用ワークフロー](../../.github/workflows/external-key-interop.yml) は main 宛ての関連 PR と `workflow_dispatch` でチェックアウトから wheel を構築し、全試験と型検査を実行します。鍵の差し替え、OID 違い、NULL パラメータ、余分なデータ、長さ不正、コンテキスト不一致、二重ハッシュ、改ざんも確認します。OpenSSL の使い捨て秘密鍵はアクセス制限した一時ディレクトリに置きます。KEM の共有秘密はパイプで受け取り、値を表示せずに比較します。後片付けはファイルや Python オブジェクトの完全消去を保証しません。

## OpenSSL で署名を相互確認する

以下のコマンドは信頼済みサンプルの暗号演算を確認するためのものです。信頼済みピンとの一致、正規形式の SPKI が 1 個だけであること、署名が厳密に 3,309 バイトであることは `verify.py` で検査してください。一部の [`dgst` 実装](https://github.com/openssl/openssl/blob/openssl-3.5.5/apps/dgst.c#L404-L408) は鍵の最大署名サイズまでしか読み込まないため、正しい署名の末尾に余分なデータがあっても `Verified OK` と表示する場合があります。この挙動はビルドによって異なり得ます。PATH 上の OpenSSL でダイジェストオプションを付けずに実行します。

```sh
openssl dgst -provider default -verify examples/external-key-interop/fixtures/public.der -signature examples/external-key-interop/fixtures/signature.bin examples/external-key-interop/fixtures/message.bin
```
