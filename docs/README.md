# QuantAegis 利用ガイド

[日本語ガイドの入口](ja/index.md) · [English guide](en/index.md) · [章一覧](ja/SUMMARY.md)

## ローカルで読む

Rust 1.88 以降、Python 3.11 以降、mdBook 0.5.2 を使用します。リポジトリのルートで次を実行します。

```sh
cargo install mdbook --version 0.5.2 --locked
python -m pip install -r docs/requirements.txt
python docs/build.py
python -m http.server 8000 --bind 127.0.0.1 --directory target/site
```

ブラウザで `http://127.0.0.1:8000/` を開きます。ビルド時にワークスペースのバージョンをサイト名に付け、同じチェックアウトから rustdoc と各言語の宣言を取り込みます。

## 原稿を更新する

章と目次は `docs/ja/` と `docs/en/` に置きます。対訳のある章には共通のファイル名を使い、各言語の `SUMMARY.md` に登録します。ビルド時に同じ章を相互にリンクし、翻訳がない章には英訳準備中と表示します。検索対象は表示中の言語の章です。チュートリアルのコードブロックは実行ファイルを mdBook の include で取り込みます。Python パッケージと pytest を入れた環境で `python -m pytest python/tests/test_documentation_examples.py` を実行すると、掲載した暗号化、署名、SDK の例を検証できます。Rust 例は `cargo run --locked -p quantaegis-sdk --example envelope` と `cargo run --locked -p quantaegis-sdk --example envelope_migration` で確認します。

旧方式からの移行例は、QuantAegis をインストールした同じ Python 環境で実行します。CI の Ubuntu／Python 3.12 ジョブも、次の手順で両方の例を実行します。

```sh
python -m pip install --require-hashes --only-binary=:all: -r docs/examples/legacy-migration-requirements.txt
python docs/examples/migrate_legacy_records.py
python docs/examples/migrate_legacy_sqlite.py
```

## GitHub Pages

リポジトリの Settings → Pages → Build and deployment で Source に GitHub Actions を指定します。`.github/workflows/docs.yml` が PR のビルドを検証し、main への反映後に同じ手順でサイトを生成して公開します。main 上の手動実行でも再公開できます。
