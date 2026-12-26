# `quantaegis-migrate` — Pure-Rust 暗号移行ツールキット

[English](README.md) · [日本語](README.ja.md) · [CBOM ツール](../cbom/README.ja.md) · [セキュリティ方針](../../SECURITY.md)

QuantAegis の Layer 1 コア（外部監査未完了・[`SECURITY.md`](../../SECURITY.md) 参照）や FIPS 140-3 境界を一切変更せずに、**Discover（発見・診断）→ Inventory（可視化・CBOM）→ Rehearse（移行リハーサル）→ Migrate（段階移行）** を一気通貫で扱う独立 Pure-Rust CLI（`#![forbid(unsafe_code)]`・OpenSSL ゼロ・`deny.toml` 準拠）です。

> [!NOTE]
> **1.0 未満の評価用ツールです。** `tools/migrate/Cargo.toml` はルートワークスペースから独立した Cargo ワークスペースとして分離しており、暗号ライブラリ本体の依存グラフや SBOM には影響しません。リポジトリ全体の成熟度は [`SECURITY.md`](../../SECURITY.md#maturity--production-readiness-status) を参照してください。

---

## サブコマンド一覧

| フェーズ | サブコマンド | 役割 | 外部通信 |
| :--- | :--- | :--- | :---: |
| **1. Discover** | `cert-check` | ローカル X.509 PEM/DER 証明書チェーンのオフライン診断（Chrome 2027年3月15日 P-256 CA 廃止、CNSA 1.0/2.0、NIST IR 8547、CRYPTREC） | なし |
| **1. Discover** | `tls-probe` | 非破壊 TLS 1.3 ハイブリッド PQC プローブ（QuantAegis 自身の `ML-KEM-768` による `X25519MLKEM768` 実ネゴシエーション等）＋証明書チェーン診断 | 明示指定ホストのみ |
| **2. Inventory** | `scan` | リポジトリ／ディレクトリのオフライン静的暗号スキャン（証明書、SPKI/OpenSSH 公開鍵、Nginx/Envoy/OpenSSL/YAML 設定、ソースコード、依存関係）→ Table / JSON / SARIF 2.1.0 / CycloneDX 1.7 CBOM | なし |
| **3. Rehearse** | `rehearse` | SDK `SecurityPolicy` 切替のオフライン影響試算（人間向けサマリまたは [`tools/cbom/cbom.py`](../cbom/README.ja.md) へそのまま渡せる `quantaegis-usage-v1` JSON を出力） | なし |
| **3. Migrate** | `migrate` | 既存ファイルを上書きしない（`create_new`）安全な `QAEN` v1 エンベロープ検査および `KemKeyring` による段階的再暗号化（例: `ML-KEM-768` → `X-Wing`） | なし |

---

## ビルドとクイックスタート

リポジトリルートからビルドします：

```bash
cargo build --manifest-path tools/migrate/Cargo.toml --locked --release
```

### 1. オフライン証明書診断（`cert-check`）

2027年3月15日（Chrome 164+ / Microsoft Edge）に信頼停止対象となる **ECDSA P-256（`secp256r1`）CA 鍵** が中間証明書・ルート証明書（`--root-store` 解決先を含む）に含まれていないかを検査します。

```bash
# ローカル PEM/DER チェーンを診断（既定ポリシー: chrome-2027-03-15）
./tools/migrate/target/release/quantaegis-migrate cert-check fullchain.pem

# ルートストアを指定して、チェーン未送出の Root CA まで含めて解決・検証
./tools/migrate/target/release/quantaegis-migrate cert-check --root-store roots.pem fullchain.pem

# SARIF 2.1.0（GitHub Code Scanning 向け）または CycloneDX 1.7 CBOM 出力
./tools/migrate/target/release/quantaegis-migrate cert-check --format sarif --output cert-audit.sarif fullchain.pem
./tools/migrate/target/release/quantaegis-migrate cert-check --format cbom --output cert-audit.cdx.json fullchain.pem
```

- **Fail-Closed パス連結 & ルート解決**: 証明書 `[0]` から発行元 DN・AKI/SKI・CA 適格性・アルゴリズム整合性を厳密に辿ってパスを構築します（無関係な末尾証明書・非互換な発行者・`--root-store` 未固定の古典自己発行証明書は `UNKNOWN` とし、Ed25519 / ML-DSA / SLH-DSA / 複合署名は実署名検証を実施、古典 RSA/ECDSA 署名は未検証であることを明示）。
- **秘密鍵の即時拒否**: バッファリング前にストリーミング検査し、秘密鍵境界を含む PEM をラベル・本文を一切出力せず終了コード `3` で拒否します。
- **ポリシープロファイル**: `chrome-2027-03-15`（公開 Chrome/Edge WebPKI の P-256 CA 規定。プライベート CA は Chrome Root Program 対象外）、`cnsa-1.0`（RFC 8603 §3・§5.4.2: ECDSA P-384 または `rsaEncryption`/`NULL` パラメータの RSA-3072/4096 かつ奇数指数 `2^16 < e < 2^256`、署名は SHA-384 のみ — `RSASSA-PSS` は SHA-384・MGF1-SHA-384・48 バイトソルト・trailerField 1 を要求）、`cnsa-2.0`（CNSA 2.0 PKIX プロファイル: CA と証明書署名は `ML-DSA-87` のみ、エンドエンティティ鍵は `ML-DSA-87` または `ML-KEM-1024`）、`nist-ir-8547`（鍵・署名とも量子移行準備サブセット）、`cryptrec`（鍵・署名とも Category 3+ PQC 準備サブセット）。

### 2. ライブ TLS 1.3 PQC & 証明書チェーン診断（`tls-probe`）

OpenSSL を使わず Pure Rust で TLS 1.3 ハンドシェイクを実行し、QuantAegis 自身の `quantaegis-ml-kem` + `x25519-dalek` で正当な **`X25519MLKEM768`**（`0x11EC`）鍵共有を送出します。サーバーの暗号化 `Certificate` フライトを復号して証明書チェーンを解析し、さらに `SecP256r1MLKEM768` / `SecP384r1MLKEM1024` / `X25519Kyber768Draft00` の HRR 広告状況も観測します。`--skip-pqc-probe` 指定時はすべての PQC プローブを省略し古典 `X25519` のみを提示します。プロトコル非対応時は TLS 1.2 平文 `Certificate` 取得へフォールバックします（バージョン以外の TLS 1.3 失敗時は `UNKNOWN` を保持）。`--deny-private-ip` は解決された全 IPv4/IPv6 アドレスに IANA パブリックユニキャスト制限を適用します（ループバック・RFC 1918・CGNAT・リンクローカル・ULA・IPv4 射影 IPv6・NAT64・AS112・AMT・ドキュメント／ベンチマーク・マルチキャストを遮断）。

```bash
# 単一エンドポイントを診断
./tools/migrate/target/release/quantaegis-migrate tls-probe example.com:443

# 複数ホストの一括診断（SSRF 防止の --deny-private-ip 付き・CycloneDX 1.7 CBOM 出力）
./tools/migrate/target/release/quantaegis-migrate tls-probe \
  --targets-file domains.txt \
  --concurrency 8 \
  --deny-private-ip \
  --format cbom \
  --output tls-inventory.cdx.json
```

### 3. オフライン静的暗号棚卸し（`scan`）

```bash
# リポジトリ内の証明書・OpenSSH/SPKI 公開鍵・TLS 設定・古典暗号コード・旧依存をスキャン
./tools/migrate/target/release/quantaegis-migrate scan --policy chrome-2027-03-15 .

# SARIF 2.1.0 / CycloneDX 1.7 CBOM を出力
./tools/migrate/target/release/quantaegis-migrate scan --format sarif --output scan.sarif .
./tools/migrate/target/release/quantaegis-migrate scan --format cbom --output scan.cdx.json .
```

### 4. ポリシー切替リハーサル & `tools/cbom` 連携（`rehearse`）

```bash
# 組み込み 3 レコードデモ（hybrid_required で旧 ML-KEM-768 と純 ML-DSA-65 が読めなくなるため終了コード 1）
./tools/migrate/target/release/quantaegis-migrate rehearse cryptrec_category3_plus hybrid_required demo

# quantaegis-usage-v1 JSON を出力し、tools/cbom/cbom.py で差分表示 & CycloneDX 1.7 CBOM 化
./tools/migrate/target/release/quantaegis-migrate rehearse cryptrec_category3_plus hybrid_required demo --usage --output usage.json
python -I -S tools/cbom/cbom.py compare usage.json
python -I -S tools/cbom/cbom.py current usage.json current.cdx.json
python -I -S tools/cbom/cbom.py candidate usage.json candidate.cdx.json
```

### 5. 安全な `QAEN` v1 エンベロープ移行（`migrate`）

```bash
# メモリ内 3 段階移行デモ（ML-KEM-768 封印 → Keyring 復号＋X-Wing 再封印 → HybridRequired 強制）
./tools/migrate/target/release/quantaegis-migrate migrate demo

# エンベロープヘッダの非認証検査
./tools/migrate/target/release/quantaegis-migrate migrate inspect --json record.qaen

# Keyring で旧 ML-KEM-768 を開いて X-Wing へ再封印（--output の既存ファイル上書きを禁止）
./tools/migrate/target/release/quantaegis-migrate migrate reseal \
  --input legacy.qaen \
  --output migrated.qaen \
  --keyring legacy.qask \
  --recipient xwing.qapk \
  --aad "record-42"
```

---

## 終了コード

| 終了コード | 意味 |
| :---: | :--- |
| `0` | 全対象が適合（または `--strict` 無効時の `WARN` のみ） |
| `1` | 必須ポリシー違反（`FAIL`、例: `CHROME_2027_CA_P256`）または `rehearse` で読み込み喪失を検出 |
| `2` | エビデンス不完全（`UNKNOWN`、例: 未送出 Root CA 未解決・通信エラー）または `--strict` 下の `WARN` |
| `3` | 引数不正、入力上限超過、秘密鍵 PEM 拒否、ファイル I/O・上書き禁止エラー |

---

## 検証境界・上限・スコープ外

- **入力・処理上限**: `cert-check` は単一ファイル `4 MiB`・チェーン `16` 枚・単一証明書 `64 KiB`、`scan` は最大 `5,000` ファイル・総読み込み `64 MiB`・検出件数 `10,000` 件（鍵/証明書 `4 MiB`・テキスト `512 KiB`）、`rehearse` は標準入力 `16 MiB`（`256` レコード）、`migrate` は `QAEN` v1 入出力とも最大 `16 MiB`。
- `cert-check` / `tls-probe` は**暗号アルゴリズムと連結された証明書チェーン構造**の適合性を検査します（Ed25519 / ML-DSA / SLH-DSA / 複合署名は暗号署名検証を実施し、古典 RSA/ECDSA 署名は未検証）。ブラウザ全体の信頼判定（Certificate Transparency SCT、OCSP/CRL/CRLSets 失効確認、ホスト名一致、パス長/名前制約）を代替するものではありません。
- `tls-probe` は単一ハンドシェイク締切を強制し、外部 AIA（`caIssuers`）URL の自動取得や HTTP アプリデータの送受信を行いません。
- `scan` は秘密鍵 PEM 境界（`SCAN_PRIVATE_KEY_IN_REPO`）をラベル・本文を出さず固定メッセージで警告し、同一ファイル内の公開証明書・公開鍵ブロックの検査は継続します。
- `rehearse` は `qaen` / `signed` と 3 レコード分離署名 `demo` を扱います（内側署名付き `vault` 形式の試算は [`examples/migration-check/`](../../examples/migration-check/README.ja.md) を参照）。
- `migrate reseal` は `KemKeyring` で `QAEN` v1 エンベロープ認証と AAD を検証し、一時ファイル同期＋上書き禁止リンクで安全に出力します（Unix では `0o600` を設定、Windows は出力先ディレクトリの ACL を継承）。外部送信者署名や vault 内側署名は検証しません（必要な場合は [`examples/rust-vault-cli/`](../../examples/rust-vault-cli/README.ja.md) を利用してください）。

---

## 検証コマンド

```bash
cargo fmt --manifest-path tools/migrate/Cargo.toml -- --check
cargo clippy --manifest-path tools/migrate/Cargo.toml --all-targets --locked -- -D warnings
cargo test --manifest-path tools/migrate/Cargo.toml --all-targets --locked
```
