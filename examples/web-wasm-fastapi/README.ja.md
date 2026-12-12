# QuantAegis PQC Secure Drop & Policy Cutover（Web/Wasm ⇔ Python FastAPI）

[English](README.md) · [日本語](README.ja.md)

JS バンドラ不要のブラウザ WebAssembly（`@quantaegis/wasm@0.2.0`、約 442 KiB / `452,796` バイト）⇔ Python FastAPI（`quantaegis==0.2.0`）デモです。以下をローカルで体験・検証できます。

- **ブラウザ内 `QAEN` v1 ハイブリッド暗号化**は、ネイティブの `qa.Envelope` と `qa.AgileKem`（Wasm ABI v2）で `X-Wing` / `ML-KEM-768` + `AES-256-GCM` のエンベロープを生成します。Python は `Envelope.open_with_keyring` で復号します。必要な API が Wasm ビルドにない場合は初期化エラーになります。
- **RFC 10073 `MLDSA65-Ed25519-SHA512` 署名**: Key Bundle・提出物・受領証の 3 種ペイロードを長さプレフィックス付きバイナリフレームで署名・検証します（PQ 側・Ed25519 側の各 1-bit 改ざん拒否実験を含む）。
- **無停止 `SecurityPolicy` 切替（Cutover）**: 鍵リングを変更せず `CRYPTREC_CATEGORY3_PLUS` → `HYBRID_REQUIRED` へ切り替え、旧方式 `ML-KEM-768` の `422 PolicyViolationError` 拒否と `X-Wing` の継続受理を確認します。
- **誠実な信頼モデルとメモリ衛生境界**: 成熟度と検証範囲は [`SECURITY.md`](../../SECURITY.md#maturity--production-readiness-status) に準拠します。

> [!NOTE]
> **プレ `1.0.0` 評価用デモ — 実運用の機密データは投入しないでください。** QuantAegis は独立した第三者による暗号監査が未完了です。現在の成熟度ステージと検証範囲の唯一の参照先は [`SECURITY.md`](../../SECURITY.md#maturity--production-readiness-status) です。

---

## クイックスタート（公開済み PyPI + npm、Rust・JS バンドラ不要）

必要なもの: **Python 3.10+** および **Node.js 20+**（`npm ci` 用）。`examples/web-wasm-fastapi/` で実行します。

```bash
cd examples/web-wasm-fastapi
npm ci --ignore-scripts
python -m venv .venv
```

ハッシュ固定済み Python 依存を導入し、単一ワーカーで起動します。

- **Linux / macOS**:
  ```bash
  .venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements.txt
  .venv/bin/python app.py
  ```
- **Windows (PowerShell)**:
  ```powershell
  .venv\Scripts\python.exe -m pip install --require-hashes --only-binary=:all: -r requirements.txt
  .venv\Scripts\python.exe app.py
  ```

ブラウザで **`http://127.0.0.1:8000`** を開いてください。起動画面に Wasm ABI v2 と Python quantaegis 0.2.0 が表示されます。

### ライブポリシー切替を有効化する場合（`DEMO_ALLOW_POLICY_TOGGLE=1`）

`POST /api/v1/admin/policy` は **既定無効（`403`）** です。ローカル環境でポリシー切替（`CRYPTREC_CATEGORY3_PLUS` ⇔ `HYBRID_REQUIRED`）を試す場合のみ明示的に有効化します。

- **Linux / macOS**:
  ```bash
  DEMO_ALLOW_POLICY_TOGGLE=1 .venv/bin/python app.py
  ```
- **Windows (PowerShell)**:
  ```powershell
  $env:DEMO_ALLOW_POLICY_TOGGLE = "1"
  .venv\Scripts\python.exe app.py
  ```

起動時に標準エラー出力（`stderr`）へ表示される `QUANTAEGIS_DEMO_ADMIN_TOKEN=<token>` を UI の入力欄に貼り付けて使用します（トークンは JS メモリのみに保持され `pagehide` 時にクリアされます）。本番環境では `SecurityPolicy` を設定管理や KMS で管理し、HTTP エンドポイントとして公開しないでください。

### ローカルチェックアウト検証モード（PR / CI 用）

リポジトリルートで専用の仮想環境を作成し、wheel と Wasm をチェックアウトからビルドします。Rust、`wasm32-unknown-unknown` ターゲット、maturin が必要です。FastAPI とテスト用の依存は CI と同じロックから導入します。

```bash
rustup target add wasm32-unknown-unknown
cargo build --locked -p quantaegis-wasm --target wasm32-unknown-unknown --release
python -m venv target/demo-venv
vpy="$PWD/target/demo-venv/bin/python"
"$vpy" -m pip install maturin
"$vpy" -m maturin build --locked --release --interpreter "$vpy" --out target/demo-wheels
"$vpy" -m pip install --require-hashes --only-binary=:all: -r .github/requirements/requirements-demo-ci.txt
"$vpy" -m pip install --no-deps target/demo-wheels/quantaegis-*.whl
QUANTAEGIS_DEMO_LOCAL=1 "$vpy" examples/web-wasm-fastapi/app.py
```

Windows の Python は `target\demo-venv\Scripts\python.exe` です。pip にはビルドした wheel のファイル名を指定し、サーバ起動前に `$env:QUANTAEGIS_DEMO_LOCAL = "1"` を設定してください。この設定でチェックアウトの JS と Wasm を選びます。Python パッケージは使用する仮想環境で決まります。

---

## 信頼モデルと暗号プロトコル設計

### 信頼起点の誠実な整理
- **起動時生成 signer によるローカル同一オリジン信頼デモ**: `app.py` は起動時に `MLDSA65-Ed25519-SHA512` 鍵対を生成します。ブラウザが `/api/v1/bootstrap` のレスポンス自身に含まれる `server_sig_pk` でバンドル署名を検証する処理は **自己整合性の確認に留まり**、能動 MITM 攻撃やオリジン改ざんを防御しません。能動 MITM 防御には **TLS** と **事前共有・ピン留めされた信頼検証鍵**（および SRI 等の独立配布）が前提です。
- **アプリ層 PQC が守る対象**: TLS 終端後・中継プロキシ・保存データに対する HNDL（Harvest-Now-Decrypt-Later）耐性、および事前信頼鍵のもとでの暗号学的受領証の事後検証性です。
- **エフェメラル `client_vk` の位置づけ**: ブラウザがセッション内で生成する `MLDSA65-Ed25519` 鍵は鍵所持確認に限定され、長期的な利用者本人認証にはなりません。署名必須/任意モードはチャレンジ発行時にサーバ側で固定され（`require_client_signature`）、`client_vk_b64u` と `client_sig_b64u` の片方のみ欠損した提出は `400` で拒否します。

### 長さプレフィックス付きバイナリ署名フレームとコンテキスト
3 種の署名ペイロードはすべてタグ・フィールド数・全可変長フィールドに **u32 Big-Endian 長さプレフィックス** を付与し（`framing.py` と `static/framing.mjs`）、共通テストベクタ（`tests/framing_vectors.json`）で Python ⇔ JS のバイト完全一致を検証しています。

| ペイロード | `MLDSA65-Ed25519` コンテキスト（UTF-8 <= 255 B） | 署名対象フィールド |
| :--- | :--- | :--- |
| **Key Bundle** | `quantaegis-demo-keybundle-v1` | `service`, `purpose`, `bundle_id`, `issued_at`, `expires_at`, `"X-Wing"` + 生 1,216 B `ek`, `"ML-KEM-768"` + 生 1,184 B `ek` |
| **提出物（Submit）** | `quantaegis-demo-submit-v1` | `challenge_id`, `submission_id`, `sha3_256(envelope)`（32 B） |
| **受領証（Receipt）** | `quantaegis-demo-receipt-v1` | `submission_id`, `challenge_id`, `kem_name`, `aead_name`, `active_policy`, `policy_epoch`, `sha3_256(envelope)`（32 B）, `received_at`, `client_signed` |

- **SPKI の等価性検証**: `ML-KEM-768` の RFC 9935 SPKI PEM は署名済みの生 `ML-KEM-768` 公開鍵からブラウザ側で直接導出し、`/api/v1/bootstrap` の値との完全一致を確認します。
- `X-Wing` 公開鍵は署名済み Key Bundle フレーム内で生バイトとして交換します。サーバの複合署名検証鍵 `MLDSA65-Ed25519-SHA512`（`server_sig_pk`、OID `1.3.6.1.5.5.7.6.48`、RFC 10073）は、署名フレーム外の `/api/v1/bootstrap` トップレベルフィールド `server_sig_pk_b64u` に Base64url エンコード済み生バイトとして配信します。
- **受領証の厳密照合**: ブラウザは `server_sig_pk` で署名を検証するだけでなく、送信時の `submission_id` / `challenge_id` / `kem_name` / `aead_name` / `sha3_256(envelope)` / `client_signed` との厳密一致を確認します。

### `QAEN` v1 形式と提出物検証順序
- ブラウザ側ブリッジ（`static/qaen.mjs`）は `Envelope.open_with_keyring` と互換な `QAEN` v1 エンベロープを生成します（許可 suite は `X-Wing`/1120 B または `ML-KEM-768`/1088 B ＋ `AES-256-GCM` のみ）。
- `POST /api/v1/submissions` の検証順序:
  1. **サイズ・形式・許可 suite 検証**: ストリーム上限チェック（`413`）、厳格 JSON スキーマ、正規 Base64url（再エンコード一致）、小文字 UUIDv4、厳密鍵/署名長、`Envelope.inspect` の許可 suite チェック（`400`）。
  2. **生存チャレンジ確認＋有界並列でのクライアント署名検証**: チャレンジ有効期限確認（`409`）、固定された `require_client_signature` モード強制、有界並列セマフォ下での `MLDSA65-Ed25519.verify`（`VerificationError` / `InvalidKeyError` → 汎用 `400`）。
  3. **原子的チャレンジ消費**: ロック内で TTL 再確認と原子的削除を実行（失効・再使用 → `409`）。**消費境界**: ここで消費されたチャレンジは、後続ステップ 4（ポリシー違反・復号失敗）で失敗しても返却されません。再試行には新規チャレンジ取得が必要です。
  4. **サーバ側 AAD 再構築と `policy`/`epoch` 共有復号**: 消費済み `challenge_id` + `submission_id` + 許可済み inspect 値から `expected_aad` を再構築し、取得した `(policy, epoch)` で `Envelope.open_with_keyring` を実行（`PolicyViolationError` → `422`、構造/認証失敗 → 汎用 `400`）。完了時に `policy_epoch` を再確認して即時切替を強制し、同一 `(policy, epoch)` で受領証に署名します。

---

## セキュリティ・運用境界

- **単一ワーカー・`reload=False` 前提**: メモリ内の鍵・有界チャレンジストア（最大 1,024 件・TTL 120 秒・レート制限・同時暗号実行数上限）・ポリシー/エポック状態は単一ワーカー（`workers=1`, `reload=False`, `proxy_headers=False`）を前提とします。
- **Same-Origin 強制・CORS 既定無効**: `Access-Control-Allow-Origin` は発行しません。状態変更エンドポイントは許可ループバック `Host`・厳密 `Origin`・`Sec-Fetch-Site: same-origin`（送信時）・`Content-Type: application/json` を強制し、`X-Forwarded-*` は信用しません。
- **Strict CSP とホワイトリスト静的配信**:
  - `Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`
  - `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` を全レスポンスへ付与します。
  - 静的ファイルおよび `@quantaegis/wasm` は明示ホワイトリストのみで配信し、`.wasm` は `application/wasm` で返却します。
- **平文・秘密値の非出力**: レスポンス JSON・ログ・ValidationError に復号平文・平文プレビュー・平文ハッシュ・秘密鍵は一切出力しません。

---

## メモリ衛生（誠実な適用範囲）

- **WASM の KEM / 署名エクスポート**: `@quantaegis/wasm` は秘密領域を `quantaegis_wasm_zeroize_free` で消去し、128 KiB のシャドウスタックを `quantaegis_wasm_scrub_stack` で消去します。隔離テスト（`wasm/test/quantaegis.test.mjs` および `WebAssembly.instantiate` のモンキーパッチを使わない UI の独立プローブ）では **指定 32 B パターンの検出数 0** を確認しています（ブラウザ・OS メモリ全体での完全無残留を保証するものではありません）。
- **ネイティブ Envelope** では KEM 共有秘密と導出された AEAD 鍵・nonce を Wasm 内で扱います。Wasm 実装は秘密バッファとシャドウスタックを消去します。
- **JS が所有する平文バイト列**は `finally` ブロックで消去します。一時署名鍵は鍵の更新時と `pagehide` 時に消去します。
- DOM の `<textarea>` 文字列、不変 JS 文字列、Python の不変 `bytes`（`dk`、`sk`、復号平文）はアプリコードによるゼロ化の範囲外です。

---

## 自動テストの実行

`examples/web-wasm-fastapi/` で次を実行します。

```bash
# Python FastAPI 単体・セキュリティ境界テスト
.venv/bin/python -m pytest -v tests/test_api.py

# ネイティブ Wasm ⇔ FastAPI の E2E 相互運用テスト
npm test
```

チェックアウトで検証する場合は、両方のテストで `QUANTAEGIS_DEMO_LOCAL=1` を設定し、`npm test` の `DEMO_PYTHON` に専用仮想環境の Python の絶対パスを指定します。アーカイブ済み QAEN v1、両 KEM、不正 AAD、リプレイ、ポリシー切替を検証します。Node テストでは FastAPI が選択モードの JS と Wasm をバイト単位で一致する形で配信することも確認します。

---

## フィードバック

デモの使い勝手や詰まった箇所、PQC 移行ユースケースに関するご意見は [Demo Feedback Issue テンプレート](https://github.com/PyRin-c/quantaegis/issues/new?template=demo_feedback.yml) からお寄せください（脆弱性の疑いは公開 Issue に記載せず [GitHub Private Vulnerability Reporting](https://github.com/PyRin-c/quantaegis/security/advisories/new) をご利用ください）。
