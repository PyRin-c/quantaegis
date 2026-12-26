# ユースケース別サンプル一覧

QuantAegis は、このガイド内に埋め込んだ短いチュートリアルコードに加えて、独立して実行できるサンプル群をリポジトリの `examples/` ディレクトリで提供しています。独立サンプルは公開ドキュメントサイト外にあるため、以下のリンクは GitHub リポジトリ上の該当ディレクトリ／README を直接指します。

| やりたいこと（ユースケース） | 構成 | サンプル |
| --- | --- | --- |
| X.509/TLS チェーン診断（Chrome 2027-03-15 P-256 CA・`X25519MLKEM768`）、静的スキャン＋CycloneDX 1.7 CBOM/SARIF、ポリシー試算、`QAEN` v1 再封印を一括実行する | Rust（`tools/migrate`・Pure Rust・OpenSSL ゼロ） | [`tools/migrate/`](https://github.com/PyRin-c/quantaegis/tree/main/tools/migrate) · [README（日本語）](https://github.com/PyRin-c/quantaegis/blob/main/tools/migrate/README.ja.md) |
| 既存の出力を上書きせず、小さなファイルの署名・暗号化・移行を試す | Rust（`quantaegis-sdk = "=0.3.0"`） | [Rust ファイル保管 CLI](https://github.com/PyRin-c/quantaegis/tree/main/examples/rust-vault-cli) · [README（日本語）](https://github.com/PyRin-c/quantaegis/blob/main/examples/rust-vault-cli/README.ja.md) |
| 既存の X.509 PKI（CA / CSR / leaf 証明書検証）と QuantAegis の ML-DSA-65 アプリ署名を連携する | Python + OpenSSL 3.5 LTS（`default` provider） | [`examples/openssl-x509-interop/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/openssl-x509-interop) · [README（日本語）](https://github.com/PyRin-c/quantaegis/blob/main/examples/openssl-x509-interop/README.ja.md) |
| RFC 9964 純 `ML-DSA-65` バックチャネル JWT の厳格検証・3 段階無停止鍵ローテ・BFF 4 KB Cookie 境界を試す | Python（`quantaegis` + 標準ライブラリ、任意で Node `>= 24.6` 相互運用） | [`examples/pqc-jwt-backchannel/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/pqc-jwt-backchannel) · [README（日本語）](https://github.com/PyRin-c/quantaegis/blob/main/examples/pqc-jwt-backchannel/README.ja.md) |
| C11 バイナリと Python 間でリリース manifest 検証（`MLDSA65-Ed25519-SHA512`＋`SHA3-256`）と `X-Wing` 鍵交換を行う | C11（`quantaegis-ffi` アーカイブ）+ Python（`quantaegis`） | [`examples/c11-ffi-quickstart/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/c11-ffi-quickstart) · [README（日本語）](https://github.com/PyRin-c/quantaegis/blob/main/examples/c11-ffi-quickstart/README.ja.md) |
| ブラウザ WebAssembly と Python FastAPI 間で `QAEN` v1 暗号化・複合署名・`SecurityPolicy` 切替を試す | ブラウザ `@quantaegis/wasm` + Python FastAPI | [`examples/web-wasm-fastapi/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/web-wasm-fastapi) · [README（日本語）](https://github.com/PyRin-c/quantaegis/blob/main/examples/web-wasm-fastapi/README.ja.md) |
| RSA などで保護した保存データを X-Wing へ段階移行する | Python（`cryptography` + `quantaegis`） | [従来の暗号からポスト量子暗号へ移行する](legacy-migration.md) |
| 既存の QuantAegis エンベロープ移行・署名鍵ローテーション・SPKI 公開鍵の取り込みを行う | Python / Rust SDK | [SDK を使う](sdk.md) |
| C11 共有ライブラリから主要アルゴリズムを一通り呼び出す | C11（`libquantaegis_ffi`） | [C ABI ガイド](c.md) · [`smoke.c`](../reference/smoke.c) |

## 暗号移行ツールキット（`tools/migrate/`）

コア暗号クレートの依存関係を増やさずに **Discover（診断）→ Inventory（CBOM 可視化）→ Rehearse（ポリシー試算）→ Migrate（段階移行）** を一気通貫で実行する場合は、独立 Pure-Rust CLI の [`tools/migrate/`](https://github.com/PyRin-c/quantaegis/tree/main/tools/migrate)（`quantaegis-migrate`）を参照してください。

- **`cert-check` / `tls-probe`**: ローカル PEM/DER チェーンおよびライブ TLS エンドポイントに対し、Chrome 164 / Edge の 2027年3月15日 ECDSA P-256 CA 廃止・CNSA 1.0/2.0・NIST IR 8547・CRYPTREC 適合を判定し、`quantaegis-ml-kem` を使った TLS 1.3 `X25519MLKEM768` 実プローブも実行します。
- **`scan`**: リポジトリ内の証明書・SPKI/OpenSSH 公開鍵・TLS 設定・古典暗号コード・旧依存をオフライン棚卸しし、Table / JSON / SARIF 2.1.0 / CycloneDX 1.7 CBOM で出力します。
- **`rehearse` / `migrate`**: SDK の `SecurityPolicy` 切替影響を試算（[`tools/cbom/cbom.py`](https://github.com/PyRin-c/quantaegis/blob/main/tools/cbom/README.ja.md) 互換の `quantaegis-usage-v1` 出力）し、`KemKeyring` を使って既存ファイルを上書きせず `QAEN` v1 エンベロープを `X-Wing` へ再封印します。

詳しいコマンド例・終了コード・検証境界は [日本語 README](https://github.com/PyRin-c/quantaegis/blob/main/tools/migrate/README.ja.md)（[English README](https://github.com/PyRin-c/quantaegis/blob/main/tools/migrate/README.md)）を参照してください。

## Rust ファイル保管 CLI で小さなファイルに署名する

受信者の公開鍵を知る人は誰でも暗号文を作れます。[Rust ファイル保管 CLI](https://github.com/PyRin-c/quantaegis/blob/main/examples/rust-vault-cli/README.ja.md) は版・外部レコード ID・平文に `MLDSA65-Ed25519-SHA512` で署名します。通常は X-Wing を必須とし、別途信頼した鍵で内側の署名を検証してからファイルを出力します。`migrate` のみが署名済みの ML-KEM-768 レコードを読み、検証済みのバイト列をそのまま再暗号化します。データの鮮度は利用者側で別途管理します。

リポジトリのルートで `cargo run --locked --manifest-path examples/rust-vault-cli/Cargo.toml -- demo` を実行すると、一時鍵で暗号化から復号まで試せます。

## OpenSSL 3.5 LTS との X.509 PKI 連携（`examples/openssl-x509-interop/`）

証明書発行やトラストパス検証を既存の X.509 ツール（OpenSSL 3.5 LTS）に任せ、QuantAegis で RFC 9881 鍵コーデックと用途別 `ctx` 付き `ML-DSA-65` アプリ署名を扱う場合は、[`examples/openssl-x509-interop/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/openssl-x509-interop) を参照してください。

- **鍵生成と PKCS#8 出力**: OS CSPRNG から CA 用・leaf 用の別々の 32 バイトシードを生成し、`MlDsa65.from_seed(seed)` で鍵対を導出するとともに、同じシードを `ml_dsa_seed_to_pkcs8_pem("ml-dsa-65", seed)` で RFC 9881 PKCS#8 PEM に出力します（`MlDsa65.keygen()` の 4,032 バイト展開済み秘密鍵はシード引数に渡せません。また、32 バイトシードと PKCS#8 PEM のいずれも秘密鍵本体です）。
- **OpenSSL 3.5+ による証明書発行・厳格検証**: `default` provider のみを有効化した専用 [`openssl.cnf`](https://github.com/PyRin-c/quantaegis/blob/main/examples/openssl-x509-interop/openssl.cnf) と権限制限付き一時ディレクトリを使い、`subprocess.run` の引数配列でローカル CA 自己署名証明書（`CA:TRUE`・`keyCertSign`・`SKI`）、leaf CSR 生成と自己署名検証（`openssl req -verify -noout`）、CSR 拡張コピー禁止（`-copy_extensions none`）での leaf 証明書発行（`CA:FALSE`・`digitalSignature`・`AKI`）、およびローカル CA のみを信頼アンカーとする厳格チェーン検証（`openssl verify -provider default -no-CAfile -no-CApath -no-CAstore -trusted <ca.pem> -x509_strict <leaf.pem>`）を行います。
- **アプリ層への受け渡し**: チェーン検証成功後に `openssl x509 -pubkey -noout` で抽出した SPKI PEM を `alg, raw_pk = ml_dsa_public_from_spki_pem(pem)` で復号し、`alg == "ML-DSA-65"` かつ `raw_pk == expected_leaf_pk` を照合したうえで、用途固有 `ctx = b"quantaegis-example-x509-app-v1"` を付けた別アプリメッセージの署名を検証します。
- **負例テスト**: 構文妥当な CSR の署名バイト 1-bit 改ざん拒否、別 CA 発行 leaf 証明書の拒否、CSR 側からの `CA:TRUE` 拡張注入拒否、アプリ本文／署名 1-bit 改ざん・誤 `ctx` の拒否を自動テストに含めています。
- **対象外**: 公開 CA 信頼・ブラウザ / WebPKI 受理、TLS ハンドシェイク・ホスト名 / SAN / EKU 検証・失効確認（CRL / OCSP）、RFC 9935 ML-KEM 証明書、RFC 9909 SLH-DSA 証明書、RFC 10073 複合証明書、FIPS 140-3 認証。

詳しい手順と設計境界は [日本語 README](https://github.com/PyRin-c/quantaegis/blob/main/examples/openssl-x509-interop/README.ja.md)（[English README](https://github.com/PyRin-c/quantaegis/blob/main/examples/openssl-x509-interop/README.md)）を参照してください。

## RFC 9964 純 `ML-DSA-65` バックチャネル JWT・無停止鍵ローテ（`examples/pqc-jwt-backchannel/`）

RFC 9964 §§3–6 に厳密準拠した純 `ML-DSA-65`（`alg: "ML-DSA-65"`、`kty: "AKP"`、1,952 B `pub`、32 B シード `priv`、空 `ctx = b""`、3,309 B 署名、RFC 7638 / RFC 9964 §6 `{"alg","kty","pub"}` サムプリント）によるサービス間 JWT と、BFF の 4 KB Cookie 境界設計を確認する場合は [`examples/pqc-jwt-backchannel/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/pqc-jwt-backchannel) を参照してください。

- **2 層検証分離**: 層 1（`verify_jws_compact`）は生の ASCII `protected64.payload64` を再シリアライズせずに RFC 9964 Appendix A.1 Figure 4 の署名検証・1 バイト改変拒否を確認します。層 2（`BackchannelJwtVerifier`）は Figure 4 を意図どおり拒否し、`typ: "quantaegis-backchannel+jwt"`・重複 JSON キーおよび `NaN`/`Infinity`/非有限数値（`1e400`）拒否・`b64`/`crit`/`jku`/`jwk`/`x5u` 拒否・辞書参照前の `(iss, kid)` 文字列型検査・固定ローカル信頼表からの 1 鍵解決・直接検証と `AgileSignature` 両経路での `SecurityPolicy` 一貫強制（`HYBRID_REQUIRED` で純 `ML-DSA-65` 拒否）・署名検証成功後の `iss`–`sub`/`aud`/`exp`/`iat`/`nbf`（`nbf: null` 拒否）検証を強制します。
- **3 段階無停止鍵ローテーション**: 新公開鍵事前配布 → 新鍵署名切替 → `max_lifetime + clock_skew + cache_ttl` 待機後の旧鍵撤去の 3 段階を検証し、同一時刻 `t_retire` において撤去前は `TokenExpiredError`（`token_expired`）、撤去後は同一旧トークンが `UnknownKeyError`（`unknown_or_retired_kid`）で拒否され、新鍵トークンが受理されることを確認します。
- **BFF 4 KB Cookie 境界とサイズ比較**: 短い 6 クレームでも 4,766 B（Cookie 値 4,821 B で RFC 6265 §6.1 の 4,096 B 最低互換性目安・Chromium 等の `name + value` 上限を超過）になる `ML-DSA-65` JWT はブラウザへ流さず、ブラウザには 32 B 乱数の不透明 `__Host-session` Cookie（値 98 B・`Set-Cookie:` 行 110 B・CRLF 除外）のみを返却します。
- **条件付き独立相互運用**: Node.js `>= 24.6` 環境では `node:crypto` との双方向 `ML-DSA-65` AKP JWK / JWS / JWT 相互運用テストを自動実行します（CI の Node 22 環境では自動スキップ）。
- **対象外**: オフラインライセンス配布、複合／独自 JOSE アルゴリズム、リモート JWKS 取得、OAuth 2.0 / OIDC フロー、状態管理なしの `jti` リプレイ防止（消費済み `jti` 管理が別途必要）、FIPS 140-3 認証。

詳しい手順と検証内容は [日本語 README](https://github.com/PyRin-c/quantaegis/blob/main/examples/pqc-jwt-backchannel/README.ja.md)（[English README](https://github.com/PyRin-c/quantaegis/blob/main/examples/pqc-jwt-backchannel/README.md)）を参照してください。

## C11 ⇔ Python FFI クイックスタート（`examples/c11-ffi-quickstart/`）

外部 C 依存ゼロで配布済み `quantaegis-ffi` アーカイブ（`quantaegis.h`・共有ライブラリ・Windows インポートライブラリ）にリンクし、Python（`quantaegis`）サービスと署名付き成果物やハイブリッド鍵交換を連携させる場合は、[`examples/c11-ffi-quickstart/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/c11-ffi-quickstart) を参照してください。

- **Flow 1 — オフライン・リリース manifest 検証（`MLDSA65-Ed25519-SHA512`＋`SHA3-256`）**: Python 側が `MlDsa65Ed25519` で固定ビッグエンディアン形式のバイナリ manifest（`QAMG` v1）に署名し、帯域外ピニング用の公開鍵（`--pk-out`）を出力します。C11 側検証器は、検証前の上限付き読み込み、ピン留め公開鍵での複合署名検証、末尾余剰バイト拒否を含む固定形式パース、`product` / `version` の完全一致確認、ワンショット `quantaegis_sha3_256` による実ファイル検証の 5 段階を厳格に実行します。
- **Flow 2 — ハイブリッド鍵交換（`X-Wing`）**: C11 側で `X-Wing` 鍵対を生成し、Python 側で `XWing.encaps` によるカプセル化、C11 側で `quantaegis_xwing_decaps` によるデカプセル化を実行します。すべての終了経路で `quantaegis_zeroize` による秘密メモリ消去を行い、暗黙拒否（implicit rejection）や不正長の自動テストを含みます。
- **クロスプラットフォーム CI 検証**: Linux（`x86_64`）・macOS（`arm64`）・Windows（`x64` MSVC）の実配布 C ABI アーカイブとチェックアウト Python wheel を使って自動検証しており、Windows CP932 / Unicode パス処理・POSIX `SIGPIPE` 下でのゼロ化・改ざん／出力パス衝突の負例テストを含みます。
- **対象外**: 鍵ローテーション、PKI / 証明書チェーン、TLS などのトランスポート認証、大容量ファイルのストリーミングハッシュ、秘密鍵の暗号化保管。

詳しい手順とビルド方法は [日本語 README](https://github.com/PyRin-c/quantaegis/blob/main/examples/c11-ffi-quickstart/README.ja.md)（[English README](https://github.com/PyRin-c/quantaegis/blob/main/examples/c11-ffi-quickstart/README.md)）を参照してください。

## ブラウザ WebAssembly ⇔ Python FastAPI デモ（`examples/web-wasm-fastapi/`）

バンドラ不要のブラウザアプリから FastAPI バックエンドへ `QAEN` v1 エンベロープ（`X-Wing` / `ML-KEM-768` + `AES-256-GCM`）を送信し、`MLDSA65-Ed25519-SHA512` 署名と `SecurityPolicy` の無停止切替（`CRYPTREC_CATEGORY3_PLUS` → `HYBRID_REQUIRED`）を確認したい場合は、[`examples/web-wasm-fastapi/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/web-wasm-fastapi) を参照してください。

詳しい手順と信頼モデルの境界は [日本語 README](https://github.com/PyRin-c/quantaegis/blob/main/examples/web-wasm-fastapi/README.ja.md)（[English README](https://github.com/PyRin-c/quantaegis/blob/main/examples/web-wasm-fastapi/README.md)）を参照してください。

この版は 1.0 未満の評価版です。公開 API の成熟度、独立監査、検証の範囲は[セキュリティ方針](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#maturity--production-readiness-status)で確認できます。
