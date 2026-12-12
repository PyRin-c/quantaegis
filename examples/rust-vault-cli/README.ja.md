# Rust ファイル保管 CLI

[English](README.md) · [ユースケース別サンプル一覧](https://pyrin-c.github.io/quantaegis/ja/examples.html)

小さなファイルの署名と暗号化、検証後の出力、明示的な鍵移行を**使い捨てのテストデータだけ**で試します。公開版の `quantaegis-sdk = "=0.2.0"` を使う独立した Rust 1.88 以降のパッケージです。ローカルの非公開の一時ディレクトリを使える環境で、このディレクトリから実行してください。

```sh
cargo run --locked -- demo
cargo test --locked --all-targets
cargo test --locked --test cli migrate_preserves_every_signed_byte_and_legacy_is_input_only
```

`demo` は SDK の OS 乱数源で一時鍵を作り、サンプルデータを暗号化します。未認証のヘッダーを表示し、復号・署名検証後のデータが元どおりであることを確認して一時ディレクトリを削除します。移行テストは旧方式の署名済みデータを作り、実際の CLI で通常の復号が拒否されることと、移行前後の署名フレームが 1 バイトも変わらないことを確認します。鍵や暗号文のファイルは同梱しません。

## コマンドと信頼する情報

```text
rust-vault-cli seal ID INPUT XWING_PUBLIC SIGNING_SECRET OUTPUT
rust-vault-cli open ID INPUT XWING_SECRET TRUSTED_VERIFYING_KEY OUTPUT
rust-vault-cli migrate ID INPUT MLKEM768_SECRET TRUSTED_VERIFYING_KEY XWING_PUBLIC OUTPUT
rust-vault-cli inspect INPUT
```

ID 以降はファイルパスです。鍵は SDK のバイナリ形式（公開鍵は `to_wire_bytes()`、秘密鍵は `expose_wire_bytes()`）を使います。一時鍵の生成と呼び出し方は [demo](src/main.rs) と[テスト](tests/cli.rs)を参照してください。受信者の公開鍵と、あらかじめ固定した送信者の検証鍵は暗号文と別の信頼できる場所に保管します。入力ファイルや送信者が指定した検証鍵を使わないでください。鍵ファイル自体は暗号化されません。実運用では鍵の保管・アクセス制御・復旧・更新の仕組みが別途必要です。

呼び出し側が信頼できる外部の記録から、`record-7` のような**不変の論理レコード ID** を指定します。UTF-8 の同じ 1～255 バイトを署名対象と外部追加認証データ（AAD）の両方に使います。QAEN には外部 AAD が保存されず、暗号化されたフレーム内の ID も復号前には取り出せません。パスや更新時刻は使わず、文字列の正規化も避けてください。コマンドラインから見える ID に機密情報は含めません。同じ ID の古い正当なデータも検証を通るため、ロールバックの検出にはレコードごとの最新の版などを別の信頼できる場所で管理する必要があります。

- `seal` は版・ID・平文を用途別コンテキスト `quantaegis-vault-cli-v1` の下で `MlDsa65Ed25519` により署名します。続いて `HybridRequired` で X-Wing と AES-256-GCM を使い、署名済みフレームを QAEN v1 に封入します。
- `open` は X-Wing と `HybridRequired` を必須とします。受信者の公開鍵を知る人は誰でも新しい暗号文を作れます。`Envelope::open` で暗号文と AAD を認証した後、フレーム形式と期待する ID を照合し、信頼済みの鍵で内側の署名を検証します。出力はその後に限ります。
- `migrate` だけが、同じ署名済みフレームを ML-KEM-768 で封入した QAEN v1 を移行元として受け付けます。`CryptrecCategory3Plus` の使用はこの移行元に限定し、署名を `HybridRequired` で検証した後、**元の署名済みバイト列をそのまま**新しい X-Wing 受信者向けに再封入します。再署名や署名なしの移行は行いません。元ファイルは残ります。
- `inspect` が表示する版・KEM・AEAD・`kem_ct_len` は棚卸し用の**未認証の申告値**です。破損した暗号文でも表示できるため、信頼する鍵やポリシー、移行の判断には使えません。

`open` と `migrate` は、それぞれの必須 KEM と組み合わせて、SDK 0.2.0 が対応する 2 種類の AEAD（AES-256-GCM と ChaCha20-Poly1305）を受け付けます。`seal` と `migrate` が出力する暗号文には常に AES-256-GCM を使います。

内側の署名は版・ID・平文を認証します。**署名者が意図した受信者までは保証しません。** 受信者が復号した署名済みフレームを同じ ID のまま別の受信者向けに再封入しても、元の署名は検証を通ります。

## フレームと上限

`field(x)` は符号なし 4 バイトのビッグエンディアンで表すバイト長と、その長さの `x` です。署名は SDK の RFC 10073 複合署名で、上記のコンテキストを使います。

```text
message = field([0x01]) || field(ID) || field(plaintext)
frame   = message || field(raw_signature(message))
```

| 入力 | 最大バイト数 |
| --- | ---: |
| 平文（空も可） | 1,048,576 |
| 署名済みフレーム（固定部分 17 バイト、ID、署名 3,373 バイトを含む） | 1,052,221 |
| X-Wing 暗号文または inspect 入力（10 + 1,120 + フレーム + 16） | 1,053,367 |
| ML-KEM-768 移行元（10 + 1,088 + フレーム + 16） | 1,053,335 |
| 各鍵ファイル | 4,096 |

実際の読み込み時に上限を 1 バイト超えるまで調べます。復号後のフレームと平文の上限も個別に確認し、余分な末尾データを拒否します。SDK はファイルをメモリ上で一括処理します。大容量バックアップやストリーム処理は対象外です。

## ファイルの公開と失敗時の動作

親ディレクトリを含めて信頼でき、第三者や一時ファイル清掃処理が介入しない非公開の場所で実行します。出力先と同じディレクトリに一時ファイルを排他的に作り、書き込みと `sync_all` を済ませ、既存のファイルを上書きせずに完成品を原子的に公開します。

- Unix では `0600`（umask 適用）で作り、ハードリンクを作成して一時名を削除します。ハードリンクに対応したファイルシステムが必要です。
- Windows では作成時から共有を禁止します。書き込み前に保護された DACL を設定・照合し、唯一の許可エントリで実行ユーザーにアクセスを許可します。昇格したセッションで作成すると、組み込みの Administrators グループがファイルの所有者になる場合があります。Windows では所有者にセキュリティ記述子の読み取り権限（`READ_CONTROL`）と DACL の変更権限（`WRITE_DAC`）が暗黙に付与されます。NTFS など永続 ACL 対応の環境で使います。固定した `tempfile` の `persist_noclobber` は置換指定なしの [MoveFileExW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw) を使います。

失敗時は非ゼロで終了します。鍵・署名・ID の検証に失敗すると出力ファイルを作りません。書き込み失敗や競合時は一時ファイルを掃除します。ハードリンク作成後に一時名の削除だけが失敗した場合は、完成した出力がすでに存在します。異常終了では一時ファイルが残る可能性があります。クラッシュ時のディレクトリ更新の永続性や安全な消去は保証しません。

## リポジトリでの検証

Python 3.11 以降と Rust、rustfmt、Clippy、cargo-deny を用意し、リポジトリのルートから実行します。

```sh
python .github/scripts/verify-rust-vault.py
python -B .github/scripts/test-verify-rust-vault.py
cargo deny --manifest-path examples/rust-vault-cli/Cargo.toml --all-features --locked --config ./deny.toml check
```

公開 SDK と `Cargo.lock` の確認後、一時ワークスペースにソースとテストをコピーし、チェックアウトした SDK の絶対パスと[専用の CI ロック](ci/Cargo.lock)を使います。両方で `cargo metadata --locked` の解決先を照合し、書式・Clippy・テスト・デモを検証します。この例の依存関係は個別に監視し、ルートのワークスペース・SBOM・第三者ライセンス表示・Python sdist の対象から外しています。

通常の検証では、公開版ロックの SHA-256 指紋を、再生成時に `ci/Cargo.lock` に記録した指紋と照合します。改行コードの違いは無視し、指紋が欠けているか一致しない場合は失敗します。この照合ではどちらのロックも書き換えません。Cargo が両方の依存関係を個別に検証するため、開発版 SDK はローカルクレートや異なるバージョンの依存クレートを使えます。

ロックファイルだけを変更する Dependabot PR も含め、依存関係の更新内容を確認したら、公開版のロックから CI ロックを再生成します。差分を確認して通常の検証を再実行し、再生成した CI ロックも同じ PR に含めてください。

```sh
python .github/scripts/verify-rust-vault.py --refresh-lock
git diff -- examples/rust-vault-cli/ci/Cargo.lock
python .github/scripts/verify-rust-vault.py
```
