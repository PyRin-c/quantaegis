# QuantAegis RFC 9964 純 ML-DSA-65 バックチャネル JWT・無停止鍵ローテーション・BFF 4 KB Cookie 境界サンプル

[English](README.md) · [日本語](README.ja.md) · [サンプル一覧ガイド](https://pyrin-c.github.io/quantaegis/ja/examples.html)

Python 標準ライブラリと `quantaegis` のみ（追加ランタイム依存ゼロ）で、**RFC 9964 準拠の純 `ML-DSA-65` サービス間（バックチャネル）JWT 発行・厳格検証**、**3 段階の無停止鍵ローテーション**、および **BFF（Backend-for-Frontend）4 KB ブラウザ Cookie 境界**を実演するサンプルです。

- **RFC 9964 §§3–6 純 `ML-DSA-65` のみに厳密準拠**: 複合署名（`MLDSA65-Ed25519`）および独自 JOSE `alg` は完全に除外しています。公開 JWK（`kty: "AKP"`・`alg: "ML-DSA-65"`・raw 1,952 B `pub`）、秘密 JWK（32 B シード `priv`）、pure ML-DSA の空コンテキスト `ctx = b""`、raw 3,309 B 署名、および RFC 7638 / RFC 9964 §6 準拠の AKP JWK Thumbprint（`{"alg","kty","pub"}` 正準 JSON）を厳密に実装しています。
- **外部ランタイム依存ゼロ**: ハッシュ固定した `quantaegis==0.2.0`（[`requirements.txt`](requirements.txt)）と Python 標準ライブラリのみで動作します。

> [!NOTE]
> **プレ `1.0.0` 評価サンプルです。** QuantAegis は第三者による独立暗号監査が未完了であり、FIPS 140-3 認証も取得していません。成熟度ステージと検証範囲は [`SECURITY.md`](../../SECURITY.md#maturity--production-readiness-status) を参照してください。

---

## アーキテクチャ: 2 層検証分離 ＋ BFF 境界

### 1. 層 1 — RFC 9964 純 `ML-DSA-65` JWS 署名検証（`verify_jws_compact`）
- JWS 受信時は JSON を再シリアライズせず、生の ASCII バイト列 `protected64.payload64` をそのまま純 `ML-DSA-65`（空 `ctx = b""`）で検証します。
- 公式 **RFC 9964 Appendix A.1 Figure 4** の ML-DSA-65 テストベクタ（[`fixtures/rfc9964_fig4_mldsa65.json`](fixtures/rfc9964_fig4_mldsa65.json)）を用いて、32 B シード導出・1,952 B 公開鍵・3,309 B 署名・AKP JWK Thumbprint（`Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM`）の完全一致と 1 バイト改変拒否を検証します。

### 2. 層 2 — 厳格バックチャネル JWT 検証器（`BackchannelJwtVerifier`）
- **RFC 9964 Appendix A.1 Figure 4 は意図どおり拒否**します（ヘッダに `typ` がなく、payload も JWT クレームではなく平文のため）。受理・拒否テストはすべて自前の正規バックチャネル JWT で実施します。
- RFC 8725 §3・RFC 7797 に基づく厳格ルール:
  - コンパクト 3 区画の ASCII 文字列であること、および過大入力上限（既定 `12,288` B）をデコード・パース**前**に検証。
  - 厳格な未パディング Base64url（再エンコード一致でパディング `=`・非 Base64url 文字・末尾改行・非正準余剰ビットを拒否）。
  - 厳格な UTF-8 JSON object パースにより、ヘッダ・クレーム・JWK の**重複 JSON メンバー（ネスト含む）**、**非標準 JSON 定数（`NaN` / `Infinity` / `-Infinity`）**、および **`1e400` のような非有限 JSON 数値**（`float()` で `inf` へオーバーフローする値）を拒否（発行側も `allow_nan=False` で非有限浮動小数を拒否）。
  - `typ == "quantaegis-backchannel+jwt"`（RFC 8725 §3.11 明示型付け）および `alg == "ML-DSA-65"` を固定強制。
  - `b64`（RFC 7797）・`crit`・トークン内鍵参照（`jku` / `jwk` / `x5u` / `x5c` / `x5t` / `x5t#S256`）を無条件拒否。
  - 辞書参照**前**に `kid` と `iss` が厳密な非空 `str` 型であることを検証（list/dict 等の非ハッシュ可能型や型混同を遮断）。
  - `(iss, kid)` は**固定ローカル信頼表（`LocalTrustTable`）の索引のみ**に使用し、ヘッダ・JWK・ローカル許可値の 3 点 `alg` 一致を確認したうえで一意の 1 鍵のみを取り出して署名検証を実行（`MlDsa65.verify`、または `AgileSignature.verifying_from_raw` / `signature_from_raw` でその 1 鍵のみを渡す `AgileSignature.verify_with_keyring([vk], ...)`）。
    - **ポリシー注記**: `SecurityPolicy.HYBRID_REQUIRED` は直接検証経路（`MlDsa65.verify`）と `AgileSignature.verify_with_keyring` 経路の**両方**で純 `ML-DSA-65` を `PolicyViolationError` により一貫して拒否します。純 RFC 9964 ML-DSA-65 には既定の `SecurityPolicy.CRYPTREC_CATEGORY3_PLUS` を使用してください。
  - **署名検証成功後に** `iss`–`sub` 許可関係・想定 `aud`・`jti`・厳密整数 `iat`/`exp`/`nbf`（`bool` および明示的な `nbf: null` を拒否）・時計差許容・最大寿命を検証。

### 3. 3 段階の無停止鍵ローテーション
1. **Stage 1（新公開鍵の事前配布）**: 発行側が旧鍵 `k1` で署名を継続している間に、`LocalTrustTable.add_public_key()` で新公開鍵 `k2` を検証側へ追加。
2. **Stage 2（新鍵への発行切替）**: 発行側を `k2` 署名へ切替。検証側には `k1`・`k2` 双方が残るため、発行済み `k1` トークンと新規 `k2` トークンのどちらも無停止で受理。
3. **Stage 3（待機期間経過後の旧鍵撤去）**: 切替時刻から `max_lifetime + clock_skew + cache_ttl` が経過した同一時刻 `t_retire` において以下を実証します。
   - **旧鍵 `k1` の撤去前**: 旧鍵トークンは `TokenExpiredError`（`code="token_expired"`）で拒否され、正規の発行済み旧トークンがすべて自然失効済みであることを確認。
   - **旧鍵 `k1` を `remove_public_key()` で撤去後**: **同一の旧鍵トークン**が期限切れとは明確に異なる `UnknownKeyError`（`code="unknown_or_retired_kid"`）で拒否され、同時刻に新鍵 `k2` のトークンは正常に受理されます。

### 4. BFF 4 KB Cookie 境界と同一 Fixture の ASCII バイト長比較

RFC 9964 純 `ML-DSA-65` JWT は署名だけで raw 3,309 B（Base64url で 4,412 文字）あるため、短い 6 クレーム（`iss`, `sub`, `aud`, `iat`, `exp`, `jti`）だけでも **RFC 6265 §6.1 が定めるユーザーエージェントの最低限の互換性目安である 4,096 B（Chromium 等では `name + value` の上限として採用）を超過**します。そのため、本サンプルでは以下を明確に分離します。

- **ML-DSA-65 JWT はサービス間（バックチャネル）専用とし、ブラウザへは一切送出しない。**
- **ブラウザには 32 バイト CSPRNG 乱数の不透明セッション ID**（未パディング Base64url 43 文字）のみを以下の形式で発行する:
  ```http
  Set-Cookie: __Host-session=<43文字の不透明ID>; Secure; HttpOnly; Path=/; SameSite=Lax
  ```
  （RFC 6265bis `__Host-` 規約に従い `Domain` 属性は省略。属性込みの `Set-Cookie` フィールド値は **98 ASCII バイト**、`Set-Cookie: ` を含む行は CRLF 除き **110 ASCII バイト**。）
- BFF はセッション ID の SHA-256 ダイジェストのみをサーバ側テーブルに保持し、バックエンドサービス呼び出し時にのみ短命な純 `ML-DSA-65` JWT を発行します。**TLS 終端、ログイン／権限変更時のセッション再発行・失効管理、CSRF 対策は BFF の責務**です。

同一 6 クレーム fixture による ASCII バイト長実測比較（`measure_same_fixture_sizes()`）:

| 形式 | Raw 署名長 (B) | コンパクトトークン / ID (ASCII B) | `Set-Cookie` フィールド値 (ASCII B) | `Authorization: Bearer ...` 行 (ASCII B・CRLF 除) | 4,096 B 互換性目安内か |
| :--- | ---: | ---: | ---: | ---: | :---: |
| Ed25519 JWT（RFC 8037 ワイヤ長参照） | 64 | 434 | 489 | 456 | YES |
| ML-DSA-44 JWT（`MlDsa44.sign`） | 2,420 | 3,581 | 3,636 | 3,603 | YES（残余 460 B） |
| **ML-DSA-65 JWT（`MlDsa65.sign`）** | **3,309** | **4,766** | **4,821** | **4,788** | **NO（> 4,096 B）** |
| **BFF 不透明 `__Host-session`** | **0** | **43** | **98** *（行: 110）* | — | **YES** |

---

## クイックスタート

### 公開 PyPI wheel（ハッシュ固定）での実行

`examples/pqc-jwt-backchannel/` で実行します。

- **Linux / macOS**:
  ```bash
  cd examples/pqc-jwt-backchannel
  python3 -m venv .venv
  .venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements.txt
  .venv/bin/python pqc_jwt_backchannel.py
  .venv/bin/python -m unittest discover -s tests -v
  ```
- **Windows（PowerShell）**:
  ```powershell
  cd examples\pqc-jwt-backchannel
  python -m venv .venv
  .venv\Scripts\python.exe -m pip install --require-hashes --only-binary=:all: -r requirements.txt
  .venv\Scripts\python.exe pqc_jwt_backchannel.py
  .venv\Scripts\python.exe -m unittest discover -s tests -v
  ```

### ローカルチェックアウト検証（PR / CI 向け）

未公開チェックアウトを検証する場合は、公開 PyPI ピンで上書きしないよう `--no-deps` でローカル wheel を導入します。

```bash
.venv/bin/python -m pip install --no-deps --force-reinstall path/to/quantaegis-*.whl
.venv/bin/python examples/pqc-jwt-backchannel/pqc_jwt_backchannel.py
.venv/bin/python -m unittest discover -s examples/pqc-jwt-backchannel/tests -v
```

---

## 自動テストと独立 Node.js `>= 24.6` 相互運用

すべて Python 標準ライブラリ `unittest` で動作します（追加テスト依存ゼロ）。

1. **`tests/test_pqc_jwt_backchannel.py`**:
   - RFC 9964 Appendix A.1 Figure 4: 層 1 JWS 正常通過・1 バイト改変拒否（署名・payload・ヘッダ）・非正準 JSON 空白のそのまま検証・層 2 厳格 JWT 拒否。
   - 厳格 JWT 負例回帰: 別 issuer の同一 `kid` 隔離、非文字列 `iss`/`kid` の辞書参照前拒否、誤 `typ`/`alg`/`aud`/`sub`、署名検証がクレーム検証より先に実行されることの確認、重複 JSON キー（ヘッダ・クレーム・ネスト・JWK）、`NaN`/`Infinity` および非有限 JSON 数値（パース時の `1e400`/`-1e400`・発行時の `allow_nan=False`）、`b64`/`crit`/`jwk`/`jku`/`x5u`/`x5c` 混入、パディング／非正準 Base64url・末尾改行、期限切れ、未来 `iat`、最大寿命超過、`bool` 型 `iat`/`exp`、明示的 `nbf: null`、過大入力、および直接検証・`AgileSignature` 両経路での `SecurityPolicy.HYBRID_REQUIRED` による純 ML-DSA-65 拒否。
   - 3 段階鍵ローテーション（切替時刻から `max_lifetime + clock_skew + cache_ttl` 経過後の同一時刻 `t_retire` において、撤去前は旧鍵トークンが `TokenExpiredError` / `token_expired`、撤去後は同一旧トークンが `UnknownKeyError` / `unknown_or_retired_kid` で拒否され、新鍵トークンが受理されることを実証）。
   - BFF Cookie 境界（値 98 B・行 110 B・JWT の Cookie 混入拒否）と同一 fixture サイズ比較。
2. **`tests/test_node_interop.py`（条件付き独立相互運用: Node.js `>= 24.6`）**:
   - [`node_interop_peer.mjs`](node_interop_peer.mjs) を経由し、Node.js `node:crypto` と双方向の純 `ML-DSA-65` AKP JWK / JWS / JWT 相互運用（Python 署名 → Node 検証＋改変拒否、Node 署名 → Python 厳格 JWT 検証＋改変拒否、および Node による RFC 9964 Figure 4 検証）を実行します。
   - Node.js の ML-DSA `KeyObject` / AKP JWK 対応は **Node 24.6.0 以降** のため、現行 CI の Node 22 環境（または Node 未導入環境）では自動的にスキップされます。
3. **`tests/test_ci_trigger.py`**:
   - `.github/scripts/check_pqc_jwt_trigger.py` の回帰テスト（`git` 不在環境やリポジトリ外コピー時は git 統合テストを自動スキップ）。

---

## 運用上の注意・対象外

- **`jti` によるリプレイ防止**: `jti` クレームの形式検査だけでは有効期限内の再送（リプレイ）を防げません。リプレイ防止には検証側での消費済み `jti` 状態管理（TTL 付き共有キャッシュ等）が必要です。
- **サービス間 `Authorization` ヘッダ上限・プロキシ確認**: 短い 6 クレームでも `Authorization: Bearer <jwt>` は約 4.8 KB に達します。リバースプロキシ・API ゲートウェイ・ロードバランサ・サービスメッシュのヘッダ上限（総ヘッダ容量含む）や、クライアント境界のブラウザ実受理条件を事前に確認してください。
- **Python メモリ衛生**: ネイティブ Rust 側の秘密バッファは終了時にゼロ化されますが、Python の `bytes` / `str`（32 B シード・展開済み秘密鍵・秘密 JWK）は不変オブジェクトでありライブラリからゼロ化できません。保持期間を短く保ってください。
- **対象外**:
  - オフラインライセンス配布・長期署名 manifest（用途別バイナリ manifest は [`examples/c11-ffi-quickstart/`](../c11-ffi-quickstart/README.ja.md) を参照してください）。
  - 複合／ハイブリッド JOSE アルゴリズム（`MLDSA65-Ed25519` の JWS 標準は存在しません）。
  - リモート JWKS 取得、OAuth 2.0 / OIDC フロー、ブラウザ側 JWT 保存、FIPS 140-3 認証。
