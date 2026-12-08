# ユースケース別サンプル一覧

QuantAegis は、このガイド内に埋め込んだ短いチュートリアルコードに加えて、独立して実行できるサンプル群をリポジトリの `examples/` ディレクトリで提供しています。独立サンプルは公開ドキュメントサイト外にあるため、以下のリンクは GitHub リポジトリ上の該当ディレクトリ／README を直接指します。

| やりたいこと（ユースケース） | 構成 | サンプル |
| --- | --- | --- |
| 既存の X.509 PKI（CA / CSR / leaf 証明書検証）と QuantAegis の ML-DSA-65 アプリ署名を連携する | Python + OpenSSL 3.5 LTS（`default` provider） | [`examples/openssl-x509-interop/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/openssl-x509-interop) · [README（日本語）](https://github.com/PyRin-c/quantaegis/blob/main/examples/openssl-x509-interop/README.ja.md) |
| ブラウザ WebAssembly と Python FastAPI 間で `QAEN` v1 暗号化・複合署名・`SecurityPolicy` 切替を試す | ブラウザ `@quantaegis/wasm` + Python FastAPI | [`examples/web-wasm-fastapi/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/web-wasm-fastapi) · [README（日本語）](https://github.com/PyRin-c/quantaegis/blob/main/examples/web-wasm-fastapi/README.ja.md) |
| RSA などで保護した保存データを X-Wing へ段階移行する | Python（`cryptography` + `quantaegis`） | [従来の暗号からポスト量子暗号へ移行する](legacy-migration.md) |
| 既存の QuantAegis エンベロープ移行・署名鍵ローテーション・SPKI 公開鍵の取り込みを行う | Python / Rust SDK | [SDK を使う](sdk.md) |
| C11 共有ライブラリから主要アルゴリズムを一通り呼び出す | C11（`libquantaegis_ffi`） | [C ABI ガイド](c.md) · [`smoke.c`](../reference/smoke.c) |

## OpenSSL 3.5 LTS との X.509 PKI 連携（`examples/openssl-x509-interop/`）

証明書発行やトラストパス検証を既存の X.509 ツール（OpenSSL 3.5 LTS）に任せ、QuantAegis で RFC 9881 鍵コーデックと用途別 `ctx` 付き `ML-DSA-65` アプリ署名を扱う場合は、[`examples/openssl-x509-interop/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/openssl-x509-interop) を参照してください。

- **鍵生成と PKCS#8 出力**: OS CSPRNG から CA 用・leaf 用の別々の 32 バイトシードを生成し、`MlDsa65.from_seed(seed)` で鍵対を導出するとともに、同じシードを `ml_dsa_seed_to_pkcs8_pem("ml-dsa-65", seed)` で RFC 9881 PKCS#8 PEM に出力します（`MlDsa65.keygen()` の 4,032 バイト展開済み秘密鍵はシード引数に渡せません。また、32 バイトシードと PKCS#8 PEM のいずれも秘密鍵本体です）。
- **OpenSSL 3.5+ による証明書発行・厳格検証**: `default` provider のみを有効化した専用 [`openssl.cnf`](https://github.com/PyRin-c/quantaegis/blob/main/examples/openssl-x509-interop/openssl.cnf) と権限制限付き一時ディレクトリを使い、`subprocess.run` の引数配列でローカル CA 自己署名証明書（`CA:TRUE`・`keyCertSign`・`SKI`）、leaf CSR 生成と自己署名検証（`openssl req -verify -noout`）、CSR 拡張コピー禁止（`-copy_extensions none`）での leaf 証明書発行（`CA:FALSE`・`digitalSignature`・`AKI`）、およびローカル CA のみを信頼アンカーとする厳格チェーン検証（`openssl verify -provider default -no-CAfile -no-CApath -no-CAstore -trusted <ca.pem> -x509_strict <leaf.pem>`）を行います。
- **アプリ層への受け渡し**: チェーン検証成功後に `openssl x509 -pubkey -noout` で抽出した SPKI PEM を `alg, raw_pk = ml_dsa_public_from_spki_pem(pem)` で復号し、`alg == "ML-DSA-65"` かつ `raw_pk == expected_leaf_pk` を照合したうえで、用途固有 `ctx = b"quantaegis-example-x509-app-v1"` を付けた別アプリメッセージの署名を検証します。
- **負例テスト**: 構文妥当な CSR の署名バイト 1-bit 改ざん拒否、別 CA 発行 leaf 証明書の拒否、CSR 側からの `CA:TRUE` 拡張注入拒否、アプリ本文／署名 1-bit 改ざん・誤 `ctx` の拒否を自動テストに含めています。
- **対象外**: 公開 CA 信頼・ブラウザ / WebPKI 受理、TLS ハンドシェイク・ホスト名 / SAN / EKU 検証・失効確認（CRL / OCSP）、RFC 9935 ML-KEM 証明書、RFC 9909 SLH-DSA 証明書、RFC 10073 複合証明書、FIPS 140-3 認証。

詳しい手順と設計境界は [日本語 README](https://github.com/PyRin-c/quantaegis/blob/main/examples/openssl-x509-interop/README.ja.md)（[English README](https://github.com/PyRin-c/quantaegis/blob/main/examples/openssl-x509-interop/README.md)）を参照してください。

## ブラウザ WebAssembly ⇔ Python FastAPI デモ（`examples/web-wasm-fastapi/`）

バンドラ不要のブラウザアプリから FastAPI バックエンドへ `QAEN` v1 エンベロープ（`X-Wing` / `ML-KEM-768` + `AES-256-GCM`）を送信し、`MLDSA65-Ed25519-SHA512` 署名と `SecurityPolicy` の無停止切替（`CRYPTREC_CATEGORY3_PLUS` → `HYBRID_REQUIRED`）を確認したい場合は、[`examples/web-wasm-fastapi/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/web-wasm-fastapi) を参照してください。

詳しい手順と信頼モデルの境界は [日本語 README](https://github.com/PyRin-c/quantaegis/blob/main/examples/web-wasm-fastapi/README.ja.md)（[English README](https://github.com/PyRin-c/quantaegis/blob/main/examples/web-wasm-fastapi/README.md)）を参照してください。

この版は 1.0 未満の評価版です。公開 API の成熟度、独立監査、検証の範囲は[セキュリティ方針](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#maturity--production-readiness-status)で確認できます。
