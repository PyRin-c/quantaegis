# ポリシー切替前に読み出しへの影響を調べる

[English](README.md) · [利用状況 JSON v1](USAGE.md) · [vault 形式](../rust-vault-cli/README.ja.md) · [SDK のポリシー](../../crates/quantaegis-sdk/src/policy.rs) · [安全性の現状](../../SECURITY.md)

使い捨ての合成データ専用です。この Rust 1.88 以降の独立したサンプルは、同じ入力バイト列を現行と候補の `SecurityPolicy` で読み出し、結果を比較します。このチェックアウトの SDK を使います。入力の再署名・再暗号化・書き換え、平文の出力、鍵の探索を行いません。実行時のネットワーク接続や外部サービスは不要です。

## 試す

このディレクトリでビルドします。ロック済みの依存関係がそろえばオフラインで実行できます。

```sh
cargo build --locked -j 1 --target-dir ../../target
../../target/debug/migration-check cryptrec_category3_plus hybrid_required demo
../../target/debug/migration-check cryptrec_category3_plus hybrid_required demo --usage
```

どちらのデモも意図どおりに動けば終了コードは **1** です。SDK で毎回新しい鍵と暗号文をメモリ内に生成し、同じ集計結果を再現します。

| デモの入力 | 現行の読み出し | 候補の読み出し |
| --- | --- | --- |
| ML-KEM-768 の旧 vault、AES-256-GCM | 成功 | KEM を拒否し、内側の署名は未検証 |
| X-Wing の vault、AES-256-GCM | 成功 | 成功 |
| X-Wing、ChaCha20-Poly1305、外側に ML-DSA-65 署名 | 成功 | 署名方式を拒否し、復号を実行しない |

先頭行は `records=3 lost_reads=2 read_became_unknown=0 incomplete_pairs=2` です。両方に `cryptrec_category3_plus` を指定すると終了コードは 0 です。`--usage` を付けると標準出力は [UTF-8 の集計 JSON](USAGE.md) だけになります。JSON が得られた場合も終了コードを確認してください。リダイレクト先には新規のファイルを指定します。

### Windows PowerShell 5.1 で UTF-8 のまま保存する

PowerShell 5.1 の `>` は出力を UTF-16LE に変換することがあります。同じディレクトリから次の例を実行すると、元の UTF-8 を新規ファイルにだけ保存し、`$cliExit` に CLI の終了コード（このデモでは 1）を残せます。既存ファイルや書き込みエラーの場合は 3 です。書きかけの出力は破棄してください。

```powershell
python -c "import subprocess, sys
p = subprocess.run(['../../target/debug/migration-check', 'cryptrec_category3_plus', 'hybrid_required', 'demo', '--usage'], stdout=subprocess.PIPE)
if p.returncode in (0, 1, 2):
    try:
        with open('demo-usage.json', 'xb') as f:
            f.write(p.stdout)
    except OSError:
        sys.exit(3)
sys.exit(p.returncode)"
$cliExit = $LASTEXITCODE
```

## 入力を指定する

```text
migration-check CURRENT CANDIDATE MODE [--recipient FILE] [--trusted FILE] [--usage]
```

現行と候補をそれぞれ `permissive`、`nist_post_2030`、`cryptrec_category3_plus`、`hybrid_required` から選びます。信頼できるアプリケーション側の情報から形式と期待する AAD を決めます。形式、受信者、検証鍵ごとに入力を分けます。送信者にモード、検証鍵、期待 ID を選ばせてはいけません。

| モード | 標準入力の1行 | 読み出し成功に必要な処理 |
| --- | --- | --- |
| `vault` | `ID_HEX QAEN_HEX` | 期待する UTF-8 の ID（1～255 バイト）を AAD として復号し、内側の正規フレーム、ID の一致、固定した複合署名の検証鍵による署名を確認 |
| `signed` | `AAD_HEX QAEN_HEX QADS_HEX` | エンベロープ全体の元のバイト列とコンテキスト `quantaegis-migration-envelope-v1` に対する SDK の署名を先に検証。成功時だけ指定 AAD で復号。署名欠落・失敗の場合は復号しない |
| `qaen` | `AAD_HEX QAEN_HEX` | 署名のない QAEN v1 を認証付き復号。署名必須モードで失敗したときの再試行には使用しない |

`vault` では旧 ML-KEM-768 の移行元と X-Wing に対し、SDK の両 AEAD でポリシーを比較します。[元の vault CLI](../rust-vault-cli/src/main.rs) の通常の `open` は従来どおり X-Wing 限定です。[元のフレーム検証処理](../rust-vault-cli/src/frame.rs) は選んだポリシーに加えて `HybridRequired` も適用します。内側の署名の対象は版、ID、平文です。想定した受信者は証明しません。外側の署名はエンベロープを対象とし、外部 AAD は復号時に確認します。どちらの署名も最新性、法的な本人性、再送の防止は保証しません。受信者の公開鍵を持つ人は誰でも暗号化できます。

1 バイトを半角の16進数2文字で表し、単一の半角スペースで区切ります。空の値は `-`、改行は LF または CRLF、最後の改行は任意です。単独の CR は末尾でも構文違反となり、終了 3 で標準出力は空です。`signed` の末尾項目を省略すると署名欠落として扱います。行の構文違反はバッチ全体をエラーにします。正しい16進表記の中で暗号文が壊れていれば、その結果を集計して次へ進みます。

| 対象 | 上限 |
| --- | ---: |
| 件数 | 256 件 |
| 標準入力全体（改行込み） | 16 MiB |
| 1行（改行込み） | 2,220,000 バイト |
| デコード後の AAD または ID | 255 バイト |
| デコード後のエンベロープ | 1,053,815 バイト。vault には元のより小さい上限も適用 |
| デコード後の外側の署名 | 50,000 バイト |
| ローカルの試験用鍵 | 1ファイル 4,096 バイト |

次の例は SDK 付属の保存済み試験データを受信鍵なしで渡し、ヘッダーだけを調べます。終了コードは 2 です。`declared` として集計し、検証成功には数えません。

```sh
python -c "from pathlib import Path; print(b'quantaegis-fuzz-aad'.hex(), Path('../../crates/quantaegis-sdk/tests/fixtures/envelope_v1/corpus/aes-256-gcm.bin').read_bytes().hex())" | ../../target/debug/migration-check cryptrec_category3_plus hybrid_required qaen --usage
```

実際の検証には、第三者が書き換えられないローカルの非公開ディレクトリで、明示した試験用ファイルだけを使います。`--recipient` には QASK 形式の受信鍵1個、署名必須モードの `--trusted` には QAVK 形式の検証鍵1個を指定します。必要な鍵を省いた場合は不明、指定ファイルが読めない場合や空・上限超過の場合は設定エラーです。鍵の値を引数や標準入力に入れないでください。鍵の探索、署名用秘密鍵の受け取り、鍵の出力は行いません。Rust 側は1件ずつ処理し、鍵の読み込みバッファと復号で得たバイト列を `Zeroizing` で破棄します。すべての一時コピーの消去やファイルの安全な削除は保証しません。[回帰試験での呼び出し例](tests/interop.py) は使い捨ての合成データだけを一時ファイルに置きます。

### 複数の問題が重なる場合

`qaen` と外側の署名検証に成功した `signed` では、ヘッダー解析とエンベロープの KEM ポリシー検査を先に行い、同じポリシーで受信鍵を読み込みます。SDK の `Envelope::open` は鍵と KEM の一致を確認してから KEM 暗号文の長さを調べます。例えば ML-KEM-768 の長さ欄だけを 1,087 に変えた場合、対応する鍵があれば `cryptrec_category3_plus` では `Malformed`、`hybrid_required` では `Policy` です。鍵を省略した場合はエンベロープのポリシー検査後に長さを確認し、構造上妥当な場合だけ `MissingRecipient` とします。vault では対応 KEM、期待 ID、サイズ上限を先に確認します。

QASK・QAVK の未知の方式と未知の版は `Unsupported`（不明）、既知の鍵の読み込みで検出した長さ違反などの破損は `InvalidKey`（拒否）です。判定はその鍵を必要とする処理に適用します。受信鍵を読み込めなくても、検証済みの外側署名は成功のままです。[異常時の利用状況 JSON](USAGE.md#failure-examples) も参照してください。

## 結果の見方

各処理の成功・拒否・不明を固定の理由分類とともに集計します。`create_kem` と `create_signature` は、観測した方式や形式が要求する方式を**新規作成時**に許可するかを SDK の `validate_kem` と `validate_signature` で判定します。未認証のヘッダーも参照するため、適合だけでは読めることを証明できません。独立した AEAD 用ポリシー判定 API はありません。

`open` と `verify` は既存データの復号と署名検証、`read` は形式ごとに必須の処理を順番に適用した総合結果です。`Blocked` は前提を満たせず未実施、`Authentication` は誤鍵・誤 AAD・改ざん等を区別しない認証失敗、`Unsupported` は未知の形式や方式です。署名のない `qaen` では検証が `NoSignature` で不明になります。`lost_reads` は成功から拒否に変わる件数、`read_became_unknown` は成功から不明に変わる件数です。既に壊れていた入力は新たな読み出し失敗に含めません。

| 終了コード | 意味 |
| --- | --- |
| 0 | 両プロファイルですべての必須処理に成功 |
| 1 | 成功から拒否に変わるレコードが1件以上。他の失敗が混在しても優先 |
| 2 | 既存の不具合や不明など、その他の未完了を含む |
| 3 | 引数・空入力・構文・上限・設定・入出力エラー。出力は破棄 |

## CI の再現

Rust、rustfmt、Clippy、`wasm32-unknown-unknown` ターゲット、CPython 3.13、Node 24 を用意し、リポジトリのルートで次を実行します。依存キャッシュがある場合は `CARGO_NET_OFFLINE=true` を指定できます。

```sh
python -B examples/migration-check/verify.py
```

[専用ワークフロー](../../.github/workflows/migration-check.yml) も同じコマンドを使います。ビルドは1ジョブ、テストは直列です。整形、Clippy、Rust の試験に加えて、チェックアウトからビルドした CLI、Python 拡張、Wasm で同じ入力を確認します。[試験コード](tests/interop.py) は新しい合成データのほか、両 AEAD の保存済み QAEN v1 試験データも使います。両出力モード、入力不変性、異常系、[CBOM 共有サンプル](tests/usage-v1.json) を検査します。

試験側は既知の合成メッセージを使います。Rust と Python はポリシー付き署名検証、Wasm は署名の生バイト列とポリシー付きエンベロープ処理を確認します。Wasm には QAVK の解析と署名ポリシーの API がないため、この範囲は**未検証**です。QAVK の異常3ケースの両ポリシーと、`hybrid_required` による ML-DSA-65 拒否の計7条件を明示して除外します。

| 入力 | Rust SDK | Python | Wasm の受信鍵またはエンベロープ |
| --- | --- | --- | --- |
| 未知の鍵方式 | `UnsupportedAlgorithm` | `UnsupportedAlgorithmError` | `-12` |
| 未知の鍵の版 | `UnsupportedVersion` | `InvalidKeyError` | `-13` |
| 既知の鍵の切り詰め | `InvalidLength` | `InvalidKeyError` | `-2` |
| KEM 暗号文の長さ不正 | `InvalidLength` | `DecryptionError` | `-2` |
| 認証失敗 | `AuthenticationFailed` | `DecryptionError` | `-14` |
| 禁止された KEM | `PolicyViolation` | `PolicyViolationError` | `-11` |

Python の `DecryptionError` だけから認証タグの不一致とは断定できません。専用ワークフローでは独立したロックファイルにもリポジトリの `deny.toml` を適用し、Dependabot が毎週更新を確認します。
