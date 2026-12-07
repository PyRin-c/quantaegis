# QuantAegis ⇔ OpenSSL 3.5+ ML-DSA-65 X.509 連携サンプル

[English](README.md) · [日本語](README.ja.md) · [サンプル一覧ガイド](https://pyrin-c.github.io/quantaegis/ja/examples.html)

Python 標準ライブラリ＋`quantaegis` のみを使い、**既存 PKI / X.509 ツール（OpenSSL 3.5 LTS default provider）** と **QuantAegis のアプリケーション層 ML-DSA-65 署名** を橋渡しする最小構成サンプルです。

- **責務の明確な分離**: QuantAegis は FIPS 204 `ML-DSA-65` 鍵生成、RFC 9881 SPKI / PKCS#8 PEM コーデック、用途別 `ctx` 付きアプリ署名を担い、X.509 証明書発行・PKCS#10 CSR 検証・厳格なトラストパス検証は OpenSSL 3.5+ の default provider に委ねます。
- **余分な外部依存ゼロ**: 依存パッケージはハッシュ固定した `quantaegis==0.2.0`（[`requirements.txt`](requirements.txt)）と Python 標準ライブラリのみです。ワークスペースへ `openssl` / `openssl-sys` クレートは一切追加しません。

> [!NOTE]
> **プレ `1.0.0` 評価用サンプル — 本番 PKI にはそのまま使用しないでください。** QuantAegis は独立した第三者暗号監査が未完了であり、本サンプルは FIPS 140-3 認証対象外です。成熟度と検証範囲は [`SECURITY.md`](../../SECURITY.md#maturity--production-readiness-status) を参照してください。

---

## エンドツーエンド処理フロー

1. **別々の 32 B シード生成と RFC 9881 PKCS#8 PEM 出力（QuantAegis）**
   - OS の CSPRNG（`secrets.token_bytes(MlDsa65.SEED_LEN)`）からローカル CA 用と leaf 用の別々の 32 バイトシードを生成します。
   - 各シードから `MlDsa65.from_seed(seed)` で鍵対を導出し、**同一シード**を `ml_dsa_seed_to_pkcs8_pem("ml-dsa-65", seed)` で RFC 9881 PKCS#8 PEM に出力します。
   - **API および秘密鍵取り扱い上の注意点**:
     - `MlDsa65.keygen()` が返す `sk` は **4,032 バイトの展開済み秘密鍵**であり、32 バイトのシード `xi` を要求する `ml_dsa_seed_to_pkcs8_pem()` には渡せません（渡すと `InvalidKeyError` が送出されます）。
     - **32 バイトシードと PKCS#8 PEM のいずれも秘密鍵本体です。** どちらか一方を入手した第三者は完全な ML-DSA-65 署名鍵を復元できます。
     - QuantAegis は Rust 側の内部秘密バッファを終了時にゼロ化しますが、Python に返された `bytes` / `str`（`seed`・`sk`・`pkcs8_pem`）は不変オブジェクトで Python アロケータ管理下にあるため、ライブラリからはゼロ化できません。
2. **X.509 ローカル CA・CSR・leaf 証明書発行と厳格なチェーン検証（OpenSSL 3.5+ default provider）**
   - OpenSSL の呼び出しはすべて `subprocess.run([...], check=True)`（引数配列・`shell=False`）、`default` provider のみを有効化した専用 [`openssl.cnf`](openssl.cnf)、および権限制限付き一時ディレクトリで行います（POSIX ではディレクトリ `0700`・秘密鍵ファイル `0600`。Windows では `tempfile.TemporaryDirectory()` の所有者限定 ACL 保護（CVE-2024-4030 修正）に依存するため、CPython `< 3.10.15`・`3.11.0–3.11.9`・`3.12.0–3.12.3`・`3.13.0a6` などのプレリリース版および非 CPython 実装を実行時に明示拒否します）。
   - ローカル CA の自己署名証明書を生成します（`req -x509`、`basicConstraints = critical, CA:TRUE`、`keyUsage = critical, keyCertSign`、`subjectKeyIdentifier = hash`）。
   - leaf 用の PKCS#10 CSR を生成し、`openssl req -provider default -in <leaf.csr.pem> -verify -noout` で自己署名を検証します。
   - CA が leaf 証明書を発行します（`x509 -req -CA`、`basicConstraints = critical, CA:FALSE`、`keyUsage = critical, digitalSignature`、`authorityKeyIdentifier = keyid,issuer`、さらに `-copy_extensions none` で CSR 任せの拡張コピーを禁止）。
   - 信頼アンカーをローカル CA のみに限定し、`openssl verify -provider default -no-CAfile -no-CApath -no-CAstore -trusted <ca.crt.pem> -x509_strict <leaf.crt.pem>` で厳格検証します。X.509 / CSR 署名はすべて pure ML-DSA-65・空 `ctx`・外部 digest 指定なしです。
3. **SPKI 抽出と用途別 `ctx` 付きアプリ署名検証（QuantAegis）**
   - チェーン検証の成功後、`openssl x509 -provider default -in <leaf.crt.pem> -pubkey -noout` で leaf 公開鍵を SPKI PEM として抽出します。
   - `alg, raw_pk = ml_dsa_public_from_spki_pem(leaf_spki_pem)` で復号し、**`alg == "ML-DSA-65"` かつ `raw_pk == expected_leaf_pk`** を照合します。
   - 用途固有の FIPS 204 コンテキスト（`ctx = b"quantaegis-example-x509-app-v1"`）を付けた別アプリメッセージを leaf 鍵で署名し、抽出した `raw_pk` で検証します。

---

## クイックスタート

### 前提環境

- **Python 3.10 以降**（Windows では一時ディレクトリへ所有者限定 ACL を適用するため **CPython 安定版（`releaselevel == "final"`）の 3.10.15+ / 3.11.10+ / 3.12.4+ / 3.13.0+** が必須であり、未修正版・プレリリース版・非 CPython 実装は実行時に拒否されます）
- **OpenSSL 3.5 LTS 以降**（CLI とリンクされた `libcrypto` の両方が `>= 3.5` であること。例: Ubuntu 26.04 LTS の `/usr/bin/openssl`、Homebrew OpenSSL 3.5+、OpenSSL-Win64 3.5+）
  - `PATH` 上の先頭に OpenSSL 3.5+ がない場合は、環境変数 `QUANTAEGIS_OPENSSL` に実行ファイルのフルパスを指定してください。

### インストールと実行（PyPI 公開 wheel・ハッシュ固定）

`examples/openssl-x509-interop/` 配下で実行します。

- **Linux / macOS**:
  ```bash
  cd examples/openssl-x509-interop
  python3 -m venv .venv
  .venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements.txt
  .venv/bin/python x509_interop.py
  .venv/bin/python -m unittest discover -s tests -v
  ```
- **Windows (PowerShell)**:
  ```powershell
  cd examples\openssl-x509-interop
  python -m venv .venv
  .venv\Scripts\python.exe -m pip install --require-hashes --only-binary=:all: -r requirements.txt
  $env:QUANTAEGIS_OPENSSL = "C:\Program Files\OpenSSL-Win64\bin\openssl.exe"
  .venv\Scripts\python.exe x509_interop.py
  .venv\Scripts\python.exe -m unittest discover -s tests -v
  ```

### ローカルチェックアウト検証モード（PR / CI 向け）

未公開チェックアウトからビルドした wheel を検証する場合は、公開 pin で上書きしないよう `--no-deps` で導入します。

```bash
.venv/bin/python -m pip install --no-deps --force-reinstall path/to/quantaegis-*.whl
QUANTAEGIS_OPENSSL=/usr/bin/openssl .venv/bin/python examples/openssl-x509-interop/x509_interop.py
QUANTAEGIS_OPENSSL=/usr/bin/openssl .venv/bin/python -m unittest discover -s examples/openssl-x509-interop/tests -v
```

---

## 自動テスト内容

`tests/test_x509_interop.py` は Python 標準ライブラリの `unittest` で動作し、正常系と負例を網羅します。

1. **正常系 & X.509v3 拡張確認**: CA → CSR → leaf 発行 → 厳格検証 → SPKI 抽出 → アプリ署名検証の通し実行に加え、`ML-DSA-65`・`critical` 付き `Basic Constraints` / `Key Usage`・CA 側 `CA:TRUE` + `keyCertSign` + `SKI`・leaf 側 `CA:FALSE` + `digitalSignature` + `AKI` を確認します。
2. **負例 1 — 署名バイト改変 CSR の拒否**: ASN.1 構文を壊さずに CSR の `BIT STRING` 署名バイトだけ 1-bit 反転し（`openssl req -noout -subject` で構文妥当を確認済み）、`openssl req -verify -noout` が拒否することを確認します。
3. **負例 2 — 別 CA 発行 leaf 証明書の拒否**: 信頼していない別 CA で署名した leaf 証明書が、`openssl verify -provider default -no-CAfile -no-CApath -no-CAstore -trusted <trusted_ca.pem> -x509_strict` で拒否されることを確認します。
4. **負例 3 — アプリ本文・署名・`ctx` 改ざんの拒否**: アプリメッセージの 1-bit 改ざん、署名の 1-bit 改ざん、空 `ctx = b""`、誤 `ctx` のすべてで QuantAegis が `VerificationError` を送出することを確認します。
5. **CSR 拡張コピー禁止の実効確認**: 競合する拡張（`CA:TRUE` / `keyCertSign`）に加えて、leaf プロファイルに含まれない拡張（`subjectAltName = DNS:rogue.example.invalid`、`extendedKeyUsage = serverAuth`）を要求する CSR を生成し、CSR 側にそれらが含まれること、`-copy_extensions none` による発行 leaf には一切コピーされないこと、および `-copy_extensions copy` の対照発行ではコピーされることを確認します。
6. **API・プラットフォーム・権限ガード**: `MlDsa65.keygen()` の展開済み 4,032 B 秘密鍵を `ml_dsa_seed_to_pkcs8_pem()` へ渡すと `InvalidKeyError` になること、Windows CPython 安定版の一時ディレクトリ保護境界（`3.10.15` / `3.11.10` / `3.12.4` / `3.13.0+` および `3.13.0a6` 等のプレリリース拒否）、CLI＋ライブラリ版数判定、および POSIX での `0700` / `0600` 権限を確認します。

`tests/test_ci_trigger.py` ではリポジトリの CI ステップ判定スクリプト（`.github/scripts/check_example_trigger.py`）も検証します。`git` を直接起動する統合テストは、`PATH` に `git` がない環境やサンプル単体をリポジトリ外へ取り出して実行した場合は自動でスキップされます。

---

## 境界・対象外（Out of Scope）

本サンプルはローカル環境での ML-DSA-65 X.509 証明書チェーン検証と SPKI 抽出に範囲を限定しています。以下はいずれも**対象外**です。

- **公開 CA 信頼・ブラウザ / WebPKI 受理**: 証明書は一時的なローカル CA による署名であり、ブラウザや OS のルートストアには信頼されません。
- **TLS および実運用 PKI 検証項目**: TLS ハンドシェイク、ホスト名検証、`subjectAltName`（SAN）、`extendedKeyUsage`（EKU）、失効確認（CRL / OCSP / OCSP Stapling）、Certificate Transparency、パス長制限・Name Constraints は対象外です。
- **RFC 9935 ML-KEM 証明書**: ML-KEM は署名方式ではなく KEM であり、`keyUsage` を付与する場合の許可ビットは `keyEncipherment` のみ、CSR の所有証明（PoP）にも自己署名とは別の仕組みが必要です。
- **RFC 9909 SLH-DSA 証明書**: 本サンプルの対象外です（SLH-DSA-SHAKE の SPKI / PKCS#8 相互運用テストは [`tests/interop/README.md`](../../tests/interop/README.md) を参照してください）。
- **RFC 10073 複合証明書**: 複合ハイブリッド署名（`MLDSA65-Ed25519-SHA512`）による X.509 証明書は対象外です。
- **FIPS 140-3 認証**: 本サンプルおよび Python `quantaegis` パッケージはいずれも CAVP / CMVP 認証を取得していません（詳細は [`SECURITY.md`](../../SECURITY.md#fips-140-3-validation-status-three-tier-distinction)）。
