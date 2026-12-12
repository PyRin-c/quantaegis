# QuantAegis を使う

QuantAegis は、耐量子の鍵確立とデジタル署名を扱う Rust 製ツールキットです。既存システムの段階的な移行は、従来の暗号文を読む経路を維持しながら、新規データの暗号化に耐量子方式を導入する手順から始められます。

| やりたいこと | 読み始めるページ |
| --- | --- |
| RSA などで保護した保存データを耐量子方式に移す | [従来の暗号からポスト量子暗号へ移行する](legacy-migration.md) |
| アプリに暗号化・署名を組み込み、方式や鍵を段階的に更新する | [SDK を使う](sdk.md) |
| 受信者の公開鍵で本文を暗号化し、秘密鍵で開く | [受信者にメッセージを送る](encrypt.md) |
| 配布したファイルの作成元と内容を確かめる | [配布ファイルに署名する](sign.md) |
| Rust ファイル保管 CLI、OpenSSL 3.5 X.509 連携、RFC 9964 ML-DSA-65 JWT、C11 FFI、WebAssembly + FastAPI など独立サンプルを試す | [ユースケース別サンプル一覧](examples.md) |
| 鍵共有・署名・ハッシュの違いをつかむ | [鍵・暗号化・署名の役割](basics.md) |
| 手元の言語で使える方式、型、エラーを調べる | [言語別の対応表](api.md) |
| 実装の境界や検証の範囲を調べる | [構成とエンベロープ形式](architecture.md) · [テストと監査状況](verification.md) |

[キーワードでガイドを検索](search.md)

この版は 1.0 未満の評価版で、公開 API は変更されることがあります。独立した第三者監査は未完了です。現在の成熟度と検証範囲はセキュリティ方針で確認できます。[セキュリティ方針](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#maturity--production-readiness-status)
