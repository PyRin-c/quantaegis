# 移行時の暗号利用状況を比較し、CBOM を出力する

[English](README.md)

リポジトリのルートで Python 3.10 以上を使います。実行時は標準ライブラリだけで、
ローカルの移行レポート 1 件をオフラインで処理します。鍵は不要です。
SDK や既存の依存関係 SBOM とは独立しています。

```console
python -I -S tools/cbom/cbom.py compare tools/cbom/fixtures/comparison.json
python -I -S tools/cbom/cbom.py current tools/cbom/fixtures/comparison.json current.cdx.json
python -I -S tools/cbom/cbom.py candidate tools/cbom/fixtures/comparison.json candidate.cdx.json
```

入力に `-` を指定すると標準入力から読みます。通常のブロッキングパイプを使い、
1 文書を送ったら書き口を閉じてください。処理には入力終端（EOF）の確認が必要です。
非ブロッキング入力で EOF の前に読み取り待ちになると、出力せず終了コード 1 を返します。
出力ファイル名を省略すると、
標準出力に JSON 文書を 1 件だけ書きます。ファイル名を指定すると UTF-8 で新規作成し、
既存ファイルの上書きやシェルによる文字コードの変換を避けられます。
上記は合成例です。機微なレポートは作業ツリー外の非公開ローカルディレクトリに保存し、
POSIX では作成前に `umask 077` を設定し、Windows では親ディレクトリから継承する
アクセス許可（ACL）を確認してください。

終了コードは成功が 0、入出力エラーまたは処理中のメモリ不足が 1、入力または引数の不正が 2 です。
必要な標準ストリームの欠落や出力パイプの切断は、ヘルプ表示時も入出力エラーです。
標準エラーが使えない場合も元の終了コードを保ち、診断を標準出力に転送しません。
エラーで書きかけのファイルが残った場合は破棄してください。

## 比較表の読み方

[合成例](fixtures/comparison.json)では、検証に成功し、ポリシーが許可した
ML-KEM-768 の件数は現行の 7 件から候補の 2 件に減ります。X-Wing は 0 件から 5 件に増え、
同じ状態の KEM 小計は 7 件のままです。別行の拒否された ML-KEM-768 の 1 件は
どちらの CBOM にも入りません。

```text
[kem]
algorithm              evidence   decision     current   candidate        delta
ML-KEM-1024            unverified unknown            0           3           +3
ML-KEM-768             verified   allow              7           2           -5
ML-KEM-768             verified   reject             1           0           -1
X-Wing                 verified   allow              0           5           +5
```

- `delta` は候補から現行を引いた値です。片側に行がなければ、その側の
  **報告された観測件数**を 0 とします。未観測の利用状況は判断できません。
- `all algorithms` は役割、プロファイル、検証状態、判定が同じ行だけの小計です。
  該当する方式名 `unknown` も含みます。小計と内訳の重複加算や、複数の役割を足して
  元レコード数・全条件の成功件数を推定することはできません。
- 指定プロファイルの `verified` かつ `allow` の行だけを CBOM に載せます。
  候補の検証結果はそのシナリオに限ります。設定候補、ヘッダーの主張、失敗、欠落、
  拒否、判定不明から資産を作ることはありません。対象行がなければ `components` は空です。
  検証状態は生成元の報告に依存します。このツールは出所の認証や SDK の再実行を行いません。

## 入力の検査

`quantaegis-usage-v1` の正本は移行 CLI 側です。[共通の合成サンプル](fixtures/usage-v1.json)
では、現行の CBOM は空、候補には ML-KEM-768 が 1 件入ります。
コミット `13dc98b74a6e4f1c58fbcd9104d70772194572af` の
`migration-check cryptrec_category3_plus hybrid_required demo --usage` による
[合成デモの実出力](fixtures/migration-demo.json) は現行 6 方式、候補 3 方式になります。
読み込み時に次を検査します。

- BOM なし UTF-8 JSON、最大 1 MiB。最上位は `schema` と `observations` のみです。
  配列は最大 4,096 グループ、各行はサンプルの 6 項目だけです。
  JSON デコード前に最上位と各行の項目数に上限を設けます。重複キー、項目内の
  入れ子、`count` 以外が同じ重複行を拒否します。件数は 1 ～ 4,294,967,295 の整数表記です。
- プロファイルは `current` と `candidate`、方式は下表の [SDK 正規名](../../crates/quantaegis-sdk/src/algorithm.rs)
  を使います。未認識・値なしの場合、生成側が文字列 `unknown` を設定します。
  任意の名前、別名、追加項目、パス、外部参照は拒否します。
- 検証状態は既知方式で SDK 処理が成功した `verified`、ヘッダーの主張に限る `declared`、
  `failed`、`unverified`、`absent`（方式は `unknown`）です。
  判定は `allow`（`verified` が必要）、`reject`、`unknown` です。
  検証に成功しても拒否された行は区別します。全体を検査してから書き出し、
  エラーには入力内容やパスを含めません。

## CycloneDX 1.7 への変換

[CBOM 公式ガイド](https://cyclonedx.org/guides/OWASP_CycloneDX-Authoritative-Guide-to-CBOM-en.pdf)
と [1.7 JSON リファレンス](https://cyclonedx.org/docs/1.7/json/) に従い、
`type` を `cryptographic-asset`、`cryptoProperties.assetType` を `algorithm` とします。
[暗号名登録簿](https://cyclonedx.org/registry/cryptography/) のファミリー名と方式名の
パターンを確認し、条件に合ったグループごとに SDK 正規名とプロファイル別の
`bom-ref` を持つコンポーネントを 1 つ作ります。

| 役割 | SDK 正規名とバリエーション | primitive | ファミリーと追加情報 |
| --- | --- | --- | --- |
| kem | ML-KEM-512、ML-KEM-768、ML-KEM-1024 | kem | ML-KEM、パラメーター 512、768、1024 |
| kem | X-Wing | kem | ファミリーを省略 |
| aead | AES-256-GCM | ae | AES、パラメーター 256、モード gcm |
| aead | ChaCha20-Poly1305 | ae | ChaCha20 |
| signature | ML-DSA-44、ML-DSA-65、ML-DSA-87 | signature | ML-DSA、パラメーター 44、65、87 |
| signature | SLH-DSA-SHAKE-128s、-128f、-192s、-192f、-256s、-256f | signature | SLH-DSA、パラメーター SHAKE-128s など |
| signature | MLDSA65-Ed25519-SHA512 | signature | ファミリーを省略 |

固定した登録簿に該当ファミリーがないハイブリッド 2 方式は、任意項目
`algorithmFamily` を省略し、内部方式を別資産として推測しません。
プロファイルと抽出条件はメタデータの独自プロパティ
`quantaegis:usage:profile` と `quantaegis:usage:selection`、件数はコンポーネントの
`quantaegis:usage:count` に十進文字列で記録します。独自項目を無視する読者もいるため、
現行と候補のファイルを分けて管理してください。比較表全体や判定に CBOM 標準の意味は
ないため、端末表示に留めます。出力は決定的で、時刻、シリアル番号、外部リンクを含みません。
実在の鍵、証明書、利用箇所、導入状況、認証・規格適合、依存関係、全社の網羅性は判断できません。

## 検査の再現

標準ライブラリだけの検査は準備なしで実行できます。

```console
python -m unittest discover -s tools/cbom -p test_cbom.py -v
```

[専用 CI](../../.github/workflows/cbom.yml) と同じ検査には、Windows または Linux
（glibc）上のクリーンな CPython 3.13 x86-64 環境を使います。通信が必要なのは
先頭 2 コマンドだけです。いずれも利用状況のデータを受け取りません。

```console
python -m pip install --require-hashes --only-binary=:all: -r .github/requirements/requirements-cbom.txt
python -I -S tools/cbom/prepare_schemas.py
python -m unittest discover -s tools/cbom -v
```

[準備用スクリプト](prepare_schemas.py) は [CycloneDX 1.7.2 の公式ファイル](https://github.com/CycloneDX/specification/tree/349314a9d7671d7d2ca5b711a725f49a73979da6/schema)
の SHA-256 を固定し、`.cache/cbom/` に保存します。対象は Draft 7 の BOM スキーマ、
暗号名登録簿とそのスキーマ、JSF 0.82、SPDX v1.1-3.29.0 です。
テスト用パッケージとキャッシュを残せば、再検査はオフラインで実行できます。
検査は全ファイルのハッシュを再確認し、スキーマの全参照をメモリ内で解決します。
JSON を読み戻してプロファイル、版、項目、方式、件数、除外条件を照合します。
欠落・改変があれば検査は失敗します。変換処理はキャッシュを読みません。
