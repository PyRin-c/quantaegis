<div align="center">
  <img src="assets/banner.svg" alt="QuantAegis — Post-Quantum Cryptography Toolkit" width="100%" />
</div>

<p align="center">
  <strong>QuantAegis</strong> — Rust製ポスト量子暗号ツールキット（Rust · C ABI · Python · WebAssembly）<br />
  <a href="README.md">English</a> · <a href="README.ja.md">日本語</a> · <a href="SECURITY.md">Security Policy</a> · <a href="RELEASING.md">Releasing</a> · <a href="CHANGELOG.md">Changelog</a> · <a href="CONTRIBUTING.md">Contributing</a> · <a href="LICENSE">Apache-2.0</a>
</p>

<p align="center">
  <a href="https://github.com/PyRin-c/quantaegis/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/PyRin-c/quantaegis/ci.yml?branch=main&style=flat-square&label=CI&labelColor=0B1124" alt="CI" /></a>
  <a href="https://github.com/PyRin-c/quantaegis/actions/workflows/nightly-security.yml"><img src="https://img.shields.io/github/actions/workflow/status/PyRin-c/quantaegis/nightly-security.yml?style=flat-square&label=Security%20Checks&labelColor=0B1124" alt="Security Checks" /></a>
  <a href="https://pyrin-c.github.io/quantaegis/ja/"><img src="https://img.shields.io/github/actions/workflow/status/PyRin-c/quantaegis/docs.yml?branch=main&style=flat-square&label=Docs&labelColor=0B1124" alt="ドキュメント" /></a>
  <a href="https://github.com/PyRin-c/quantaegis/releases"><img src="https://img.shields.io/github/v/release/PyRin-c/quantaegis?include_prereleases&style=flat-square&label=Release&color=22D3EE&labelColor=0B1124" alt="GitHub Release" /></a>
  <a href="https://pypi.org/project/quantaegis/"><img src="https://img.shields.io/pypi/v/quantaegis?style=flat-square&logo=pypi&logoColor=white&label=PyPI&color=38BDF8&labelColor=0B1124" alt="PyPI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-22D3EE?style=flat-square&labelColor=0B1124" alt="License: Apache-2.0" /></a>
  <a href="https://www.bestpractices.dev/projects/17514"><img src="https://www.bestpractices.dev/projects/17514/badge" alt="OpenSSF Best Practices" /></a>
  <br />
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.88%2B-6366F1?style=flat-square&logo=rust&logoColor=white&labelColor=0B1124" alt="Rust MSRV 1.88+" /></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/Python-3.10%2B-38BDF8?style=flat-square&logo=python&logoColor=white&labelColor=0B1124" alt="Python 3.10+" /></a>
  <a href="wasm/package.json"><img src="https://img.shields.io/badge/WebAssembly-wasm32-818CF8?style=flat-square&logo=webassembly&logoColor=white&labelColor=0B1124" alt="WebAssembly wasm32" /></a>
  <a href="crates/quantaegis-ffi/include/quantaegis.h"><img src="https://img.shields.io/badge/C%20ABI-C99%2FC11-C084FC?style=flat-square&logo=c&logoColor=white&labelColor=0B1124" alt="C ABI C99/C11" /></a>
  <br />
  <a href="#実装済み標準規格とステータス"><img src="https://img.shields.io/badge/NIST-FIPS%20202%20%C2%B7%20203%20%C2%B7%20204%20%C2%B7%20205-22D3EE?style=flat-square&labelColor=0B1124" alt="NIST FIPS 202, 203, 204, 205" /></a>
  <a href="SECURITY.md#evidence-for-the-current-stage"><img src="https://img.shields.io/badge/Core-no__std-818CF8?style=flat-square&labelColor=0B1124" alt="Core no_std" /></a>
  <a href="SECURITY.md#evidence-for-the-current-stage"><img src="https://img.shields.io/badge/unsafe-forbidden-C084FC?style=flat-square&labelColor=0B1124" alt="unsafe forbidden" /></a>
  <a href="SECURITY.md#evidence-for-the-current-stage"><img src="https://img.shields.io/badge/Layer%201%20Deps-0-38BDF8?style=flat-square&labelColor=0B1124" alt="Layer 1 外部ランタイム依存ゼロ" /></a>
</p>

[日本語利用ガイド](https://pyrin-c.github.io/quantaegis/ja/) · [English guide](https://pyrin-c.github.io/quantaegis/en/) · [言語別の API 対応表](https://pyrin-c.github.io/quantaegis/ja/api.html) · [Web 版のビルド手順](docs/README.md)

> [!NOTE]
> **プレ `1.0.0` 版（`0.4.0`）— 外部監査未完了。** 第三者による独立した暗号監査はまだ完了していない点に留意してご使用ください。現在の成熟度ステージと、各検証が CI で強制されているか定期／手動実行かの区別は、[SECURITY.md](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#maturity--production-readiness-status) の 1 か所で管理しています。

## QuantAegis を選ぶ理由

- **保存データを段階的に移行できる。** RSA で保護したレコードには既存の読み込み処理を使いながら、新規書き込みを X-Wing に切り替えられます。QuantAegis のエンベロープをすでに保存している場合は、移行中も SDK の鍵リングで既存データを読み続けられます。その移行後は `HybridRequired` で非ハイブリッド方式のエンベロープを拒否できます。[従来の暗号からの移行ガイド](https://pyrin-c.github.io/quantaegis/ja/legacy-migration.html) · [SDK の方式切り替え](https://pyrin-c.github.io/quantaegis/ja/sdk.html#保存済みの暗号文を-x-wing-に切り替える)
- **既存のツールと標準形式で鍵を交換できる。** ML-KEM と ML-DSA は OpenSSL・RustCrypto、SLH-DSA-SHAKE は OpenSSL と、SPKI／PKCS#8 の DER・PEM を双方向で交換できることを CI で検証しています。ML-KEM の共有秘密と ML-DSA の署名は Go 標準ライブラリでも照合します。 [鍵形式の実装](crates/quantaegis-sdk/src/lib.rs) · [相互運用テスト](tests/interop)
- **実行環境が変わっても同じ暗号コアを使える。** Rust・C・Python・WebAssembly が Layer 1 のコアを共有します。コアは `no_std`・`forbid(unsafe_code)` を採用し、ヒープ割り当てと外部ランタイム依存はいずれもゼロです。 [コアの検証範囲](SECURITY.md#evidence-for-the-current-stage)
- **WebAssembly の処理後に秘密値の残留を検査する。** JS バインディングは、自身が WASM 内に確保した秘密バッファと、シャドウスタックの最大 128 KiB を消去します。回帰テストでは、対象の秘密値のバイト列を WASM 線形メモリ全域から検索します。 [WASM の回帰テスト](wasm/test/quantaegis.test.mjs)

## ビジョン

各国政府機関（米国 NSA / CISA / ONCD、NIST IR 8547、日本 CRYPTREC）および世界の大手テック企業が RSA・楕円曲線暗号（ECC）からの移行加速を打ち出す中、**QuantAegis** は **Rust によるゼロからの仕様準拠実装と商用暗号ツールキットの使い勝手を両立したポスト量子暗号（PQC）OSS** を目指しています。

1. **0からの仕様準拠コア実装（Layer 1）**
   NIST FIPS 180-4（`SHA-256`）・FIPS 198-1（`HMAC-SHA-256`）・SP 800-90A Rev. 1（`HMAC_DRBG(SHA-256)`。SP 800-90B §4.4 RCT/APT ヘルスチェックおよび SP 800-90C RBG2 初期化・再シード規約を含む）・NIST PQC 標準（FIPS 202 / 203 / 204 / 205）を外部暗号ライブラリに頼らずゼロから実装し、`#![no_std]`・`#![forbid(unsafe_code)]`・**外部ランタイム依存ゼロ**を貫徹します（CAVP / CMVP 認証は未取得。[SECURITY.md](SECURITY.md#fips-140-3-validation-status-three-tier-distinction) 参照）。
2. **暗号実装としての検証規律**
   公式テストベクタ 6,499 件（NIST ACVP FIPS 180-4/198-1/202/203/204/205・SP 800-90A・C2SP Wycheproof v1・X-Wing `draft-11`・`RFC 10073`）、4 アーキテクチャ（`x86_64` / `aarch64` / `wasm32` / `thumbv7em`）のリリースアセンブリ除算命令検査（CI 強制）、秘密値の自動ゼロ化（WASM 線形メモリ内シャドウスタック消去・0 バイト残留検証を含む）、週次の `dudect` 定数時間統計検定（10 実験）および Valgrind `ctgrind` テイント解析、Rust / C / Python / JS 全言語でのオプトイン `hazmat` 分離、ファジング基盤、ライセンス全文同梱・成果物別 CycloneDX 1.5 SBOM、Go・OpenSSL・RustCrypto との厳格な双方向相互運用テストを備えています。各検証の範囲は [SECURITY.md](SECURITY.md#evidence-for-the-current-stage) を参照してください。
3. **商用移行 SDK と多言語エコシステム展開（Layer 2 / Layer 3）**
   ハイブリッド暗号（CFRG X-Wing、IETF LAMPS Composite `MLDSA65-Ed25519-SHA512`）、ポリシー強制・AEAD エンベロープ・RFC 9935/9881/9909 PEM/DER 鍵交換を Layer 2 に集約し、C ABI・Python（`quantaegis`）・WebAssembly（`@quantaegis/wasm`）へ展開しています。

## レイヤードアーキテクチャ

```mermaid
flowchart TB
    subgraph L3["Layer 3: エコシステム・多言語バインディング"]
        FFI["quantaegis-ffi (C ABI: cdylib / staticlib + quantaegis.h)"]
        PY["quantaegis-python (PyO3 0.30 + maturin: import quantaegis)"]
        WASM["quantaegis-wasm (単体 wasm32 + @quantaegis/wasm ESM/TS)"]
    end

    subgraph L2["Layer 2: 商用移行・暗号アジリティ SDK"]
        SDK["quantaegis-sdk (暗号アジリティ, QAEN v1/v2・ストリーム, HPKE, CMS, ポリシー, RFC 9935/9881/9909)"]
        HYB["quantaegis-hybrid (CFRG X-Wing, LAMPS MLDSA65-Ed25519-SHA512)"]
    end

    subgraph FIPS["FIPS 140-3 モジュール境界（CMVP 未認証）"]
        FIPS_SO["quantaegis-fips-cdylib (Linux x86_64 libquantaegis_fips.so + ELF HMAC)"]
        FIPS_CORE["quantaegis-fips (FSM, HandleTable, CAST, PCT, 外部依存ゼロ)"]
    end

    subgraph L1["Layer 1: コア暗号プリミティブ (no_std, forbid(unsafe_code), 外部依存ゼロ)"]
        MLKEM["quantaegis-ml-kem (FIPS 203)"]
        MLDSA["quantaegis-ml-dsa (FIPS 204)"]
        SLHDSA["quantaegis-slh-dsa (FIPS 205)"]
        SHA3["quantaegis-sha3 (FIPS 202: Keccak / SHA-3 / SHAKE)"]
        DRBG["quantaegis-drbg (FIPS 180-4 / 198-1 / SP 800-90A-C)"]
        CORE["quantaegis-core (共通トレイト, 型安全秘密鍵, 定数時間補助)"]
    end

    FFI --> HYB
    FFI --> SLHDSA
    WASM --> SDK
    PY --> SDK
    SDK --> HYB
    SDK --> MLKEM
    SDK --> MLDSA
    SDK --> SLHDSA
    HYB --> MLKEM
    HYB --> MLDSA
    FIPS_SO --> FIPS_CORE
    FIPS_CORE --> DRBG
    FIPS_CORE --> MLKEM
    FIPS_CORE --> MLDSA
    FIPS_CORE --> SLHDSA
    FIPS_CORE --> SHA3
    DRBG --> CORE
    MLKEM --> SHA3
    MLDSA --> SHA3
    SLHDSA --> SHA3
    MLKEM --> CORE
    MLDSA --> CORE
    SLHDSA --> CORE
    SHA3 --> CORE
```

## 実装済み標準規格とステータス

| 標準規格 | アルゴリズム | 数学的基盤 | 用途 | ステータス |
| :--- | :--- | :--- | :--- | :--- |
| **FIPS 180-4 / 198-1 / SP 800-90A (Rev. 1) + 90B (§4.4) / 90C (RBG2)** | SHA-256, HMAC-SHA-256, `HMAC_DRBG(SHA-256)`（RCT/APT・RBG2 規約含む） | Merkle–Damgård / HMAC | ハッシュ / MAC / DRBG（`quantaegis-drbg`・未認証） | 実装済み |
| **FIPS 202** | SHA3-256 / 512, SHAKE128 / 256 | Keccak スポンジ構造 | ハッシュ / XOF 基盤 | 実装済み |
| **FIPS 203** | **ML-KEM** (512 / 768 / 1024) | モジュール格子（MLWE） | 鍵カプセル化（KEM） | 実装済み |
| **CFRG Draft (`-11`)** | **X-Wing** (`ML-KEM-768` + `X25519`) | 古典 ECDH + 格子暗号 | ハイブリッド KEM | 実装済み |
| **FIPS 204** | **ML-DSA** (44 / 65 / 87) | モジュール格子 | デジタル署名 | 実装済み |
| **FIPS 205** | **SLH-DSA** (`SHAKE-128/192/256 s/f`) | ステートレス・ハッシュ | 非格子バックアップ署名 | 実装済み |
| **RFC 10073** | **`MLDSA65-Ed25519-SHA512`** | 格子 + Ed25519 | 複合ハイブリッド署名 | 実装済み |
| **RFC 5958 / 9935 / 9881 / 9909** | SPKI / PKCS#8 DER & PEM | ASN.1 / OID | 標準鍵フォーマット交換 | 実装済み |
| **RFC 9180 / `draft-ietf-hpke-pq-05`** | **HPKE Base**（`ML-KEM-768`・`MLKEM768-X25519` + `HKDF-SHA256` + `AES-256-GCM`） | KEM + HKDF + AEAD | 標準単発相互運用（`hpke` feature・実験的） | 実装済み |
| **RFC 9629 / 9936 / 5083 / 5084 / 3394** | **CMS `AuthEnvelopedData`**（`KEMRecipientInfo` ML-KEM-512/768/1024 + `HKDF-SHA256` + `AES-KW` + `AES-GCM`） | ASN.1 / KEM + AEAD | 複数受信者 PKI/CMS ファイル（`cms` feature） | 実装済み |
| **FIPS 206 / HQC** | **FN-DSA**, **HQC** | NTRU格子 / 符号ベース | 軽量署名 / 非格子 KEM | 将来拡張 |

実装済みのコンポーネントはすべて同じ成熟度ステージにあり、[SECURITY.md](SECURITY.md#maturity--production-readiness-status) で管理しています。

## ドキュメント・ポリシー

| ドキュメント | 内容 |
| :--- | :--- |
| [SECURITY.md](SECURITY.md) | 成熟度ステージ定義、セキュリティ方針、脆弱性報告プロセス |
| [CONTRIBUTING.md](CONTRIBUTING.md) | コントリビューション指針、暗号実装規約、PRチェックリスト |
| [deny.toml](deny.toml) | サプライチェーンのライセンス・アドバイザリ・ソース固定ポリシー |
| [tests/vectors/PROVENANCE.md](tests/vectors/PROVENANCE.md) | 公式テストベクタ 6,499 件の固定コミット・SHA-256 来歴一覧 |

## クイックスタート（Rust / C ABI / Python / WebAssembly）

[Rust パッケージの導入](https://pyrin-c.github.io/quantaegis/ja/rust.html) · [C ABI アーカイブ](https://pyrin-c.github.io/quantaegis/ja/c.html) · [Wasm パッケージの導入](https://pyrin-c.github.io/quantaegis/ja/wasm.html) · [言語別の API 対応表](https://pyrin-c.github.io/quantaegis/ja/api.html)

Rust と Python はプリミティブ・ハイブリッド・移行 SDK（`QAEN` v1/v2 単発およびストリーミングエンベロープ・`KemKeyring` O(1) `kid` 索引・実験的単発 IETF `HpkeBase`・標準複数受信者 CMS `CmsAuthEnvelopedData`（`RFC 9629`/`RFC 9936`）・SPKI / PKCS#8 の DER / PEM コーデックを含む）の全機能を提供します。WebAssembly はプリミティブに加えてネイティブの `QAEN` v1/v2 単発・ストリーミング `Envelope`（索引付き `createKeyring()` ハンドルと Web Streams 変換を含む）・`HpkeBase`・`Cms`・`AgileKem`・`SecurityPolicy` に対応し、C ABI は Layer 1 / Layer 2 の生プリミティブを提供します。

### Rust ワークスペース & 検証ゲート
```bash
cargo test --all-targets
cargo test --release -- --ignored         # 30,000サイクル FIPS 203 累積 + 全 396 件 SLH-DSA ACVP ベクタ
cargo run --release -p xtask -- asm-audit # Layer 1 リリースアセンブリ監査（除算命令とゼロ化ストア）
cargo run --release -p xtask -- interop   # Go 標準ライブラリ ML-KEM / ML-DSA 双方向検証
cargo run --locked --release -p xtask -- interop --backend openssl --strict  # OpenSSL との鍵交換・演算検証
cargo test --locked --release --manifest-path tests/interop/rustcrypto/Cargo.toml  # RustCrypto 相互運用
cargo run --release -p xtask -- sbom      # サプライチェーン検証 + CycloneDX 1.5 SBOM 生成
cargo run --release -p xtask -- ct-check  # dudect タイミング検定（nightly-security.yml 週次 & 手動実行）
```

Layer 1 の署名処理はヒープを確保しません（`#![no_std]`）。ML-DSA は既定で公開行列 `A` を行単位で展開します。`x86_64-pc-windows-msvc` のリリースビルドで、ML-DSA-44 / 65 / 87 の署名計算（`sign_mu_internal_into`）が単体で確保したスタックは約 31 / 40 / 52 KiB でした。呼び出し元や呼び出し先の分は含みません。スレッドのスタック容量を決める際は、対象環境で呼び出し経路全体を計測してください。

ML-DSA と SLH-DSA では、`sign_into` と `sign_deterministic_into` が呼び出し側のバッファに署名を書き込み、`verify_bytes` が署名のスライスを借用します。これらのメソッドを使うと、SLH-DSA-SHAKE-256f で最大 49,856 バイトになる署名を一時的に値として保持する必要がありません。

### C ABI ランタイム（`crates/quantaegis-ffi`）
動的ライブラリ（`quantaegis_ffi.dll` / `libquantaegis_ffi.so` / `libquantaegis_ffi.dylib`）および静的ライブラリをビルドし、C99/C11 ヘッダ [`crates/quantaegis-ffi/include/quantaegis.h`](crates/quantaegis-ffi/include/quantaegis.h) を提供します。
```bash
cargo build -p quantaegis-ffi --release
```
全アルゴリズム（SHA3-256・ML-KEM-768・X-Wing・ML-DSA-65・複合 `MLDSA65-Ed25519-SHA512`・SLH-DSA-SHAKE-128f）の単体 C11 スモークテストは [`crates/quantaegis-ffi/examples/smoke.c`](crates/quantaegis-ffi/examples/smoke.c) を、配布済み `quantaegis-ffi` アーカイブを使った Python ⇔ C11 クロス言語テンプレート（オフライン `MLDSA65-Ed25519-SHA512` manifest＋`SHA3-256` 実ファイル検証、および `X-Wing` ハイブリッド鍵交換）は [`examples/c11-ffi-quickstart/`](examples/c11-ffi-quickstart/README.ja.md) を参照してください。

### Python ライブラリ（`quantaegis` / `PyO3` + `maturin`）
```bash
uv venv .venv
uv pip install --python .venv maturin pytest cffi
maturin develop --release
pytest -v
```
```python
from quantaegis import MlKem768, MlDsa65

ek, dk = MlKem768.keygen()
ct, ss_sender = MlKem768.encaps(ek)
assert MlKem768.decaps(dk, ct) == ss_sender

pk, sk = MlDsa65.keygen()
sig = MlDsa65.sign(sk, b"release-artifact", ctx=b"v1")
MlDsa65.verify(pk, b"release-artifact", sig, ctx=b"v1")
```

Python に返される秘密値（鍵、シード、共有鍵、復号した平文、PEM 文字列）は不変の `bytes` / `str` オブジェクトであり、ライブラリからはゼロ化できません。ネイティブ側は自身のコピーを消去するので、Python 側の秘密オブジェクトはできるだけ短い期間だけ保持してください。

### WebAssembly（`crates/quantaegis-wasm` + `wasm/`）
外部 JS ツールチェーン不要で単体 `quantaegis_wasm.wasm`（ネイティブ `QAEN` v1/v2 単発・ストリーミング `Envelope`（`AES-256-GCM`・`ChaCha20-Poly1305`）・索引付き `createKeyring()` ハンドル・Web Streams 変換・実験的 `HpkeBase`・標準 `Cms`・`AgileKem`・`SecurityPolicy` 搭載）をビルドし、ブラウザ・Node.js 20+・Deno・Bun・Cloudflare Workers からゼロ依存で利用できます。
```bash
rustup target add wasm32-unknown-unknown
cargo build -p quantaegis-wasm --target wasm32-unknown-unknown --release
node --test wasm/test/quantaegis.test.mjs
```
```js
import { readFile } from "node:fs/promises";
import { initQuantAegisWasm, SecurityPolicy } from "./wasm/quantaegis.mjs";

const qa = await initQuantAegisWasm(
  await readFile("./target/wasm32-unknown-unknown/release/quantaegis_wasm.wasm"),
);
const { publicKey, secretKey } = qa.Envelope.generateKeypair({
  algorithm: "x-wing",
  policy: SecurityPolicy.HYBRID_REQUIRED,
});
const packet = qa.Envelope.seal(publicKey, "confidential payload", {
  aad: "order=42",
  aead: "aes-256-gcm",
  policy: SecurityPolicy.HYBRID_REQUIRED,
});
const plaintext = qa.Envelope.open(secretKey, packet, {
  aad: "order=42",
  policy: SecurityPolicy.HYBRID_REQUIRED,
});
```

### 実行可能なサンプル
ユースケース別の一覧は [ユースケース別サンプル一覧ガイド](https://pyrin-c.github.io/quantaegis/ja/examples.html) を参照してください。各サンプルの詳細は以下から直接確認できます。
- **Pure-Rust 暗号移行ツールキット（`tools/migrate/`）**: [`tools/migrate/README.ja.md`](tools/migrate/README.ja.md) — ルートワークスペースから分離した OpenSSL ゼロの独立 CLI（`quantaegis-migrate`）。`cert-check`（Chrome 2027-03-15 P-256 CA・CNSA/NIST/CRYPTREC 診断）、`tls-probe`（`quantaegis-ml-kem` による TLS 1.3 `X25519MLKEM768` 実プローブ＋証明書チェーン診断）、`scan`（静的リポジトリスキャン → SARIF 2.1.0 / CycloneDX 1.7 CBOM）、`rehearse`（`quantaegis-usage-v1` → [`tools/cbom`](tools/cbom/README.ja.md)）、`migrate`（`KemKeyring` 上書き禁止 `QAEN` v1 再封印）を収録。
- [Rust ファイル保管 CLI](examples/rust-vault-cli/README.ja.md) で、小さなファイルに署名してから X-Wing で暗号化します。一時データで復号と署名検証を試し、ML-KEM-768 からの移行で元の署名が保たれることも確認できます。
- **OpenSSL 3.5+ ML-DSA-65 X.509 PKI 連携**: [`examples/openssl-x509-interop/`](examples/openssl-x509-interop/README.ja.md) — Python と OpenSSL 3.5 LTS（`default` provider）によるローカル CA 構築、CSR 署名検証、CSR 拡張コピー禁止での leaf 証明書発行、厳格チェーン検証、RFC 9881 SPKI 抽出、および用途別 `ctx` 付き QuantAegis アプリ署名検証（負例自動テスト付き）。
- **RFC 9964 純 ML-DSA-65 バックチャネル JWT・無停止鍵ローテ**: [`examples/pqc-jwt-backchannel/`](examples/pqc-jwt-backchannel/README.ja.md) — 追加依存ゼロの Python サンプル。RFC 9964 Appendix A.1 Figure 4 の JWS 検証、厳格 RFC 8725 バックチャネル JWT 検証器（`typ: "quantaegis-backchannel+jwt"`・重複キー / `b64` / `crit` / `jwk` 拒否・固定ローカル信頼表）、3 段階無停止鍵ローテーション、BFF 4 KB 不透明 `__Host-session` Cookie 境界のサイズ比較、および条件付き Node.js `>= 24.6` 相互運用を収録。
- **C11 ⇔ Python FFI クイックスタート**: [`examples/c11-ffi-quickstart/`](examples/c11-ffi-quickstart/README.ja.md) — 外部 C 依存ゼロで配布済み `quantaegis-ffi` アーカイブにリンクし、オフライン 5 段階 `MLDSA65-Ed25519-SHA512` 固定バイナリ manifest（`QAMG` v1）＋`SHA3-256` 実ファイル検証と `X-Wing` ハイブリッド鍵交換を Linux / macOS / Windows で確認するテンプレート。
- **ブラウザ Wasm ⇔ Python FastAPI ミニ構成デモ**: [`examples/web-wasm-fastapi/`](examples/web-wasm-fastapi/README.ja.md) — バンドラ不要のブラウザ `@quantaegis/wasm` ⇔ Python FastAPI（`quantaegis`）連携デモ（`X-Wing` / `ML-KEM-768` の `QAEN` v1 エンベロープ、長さプレフィックス付き `MLDSA65-Ed25519-SHA512` 署名、`SecurityPolicy` の無停止切替、独立 WASM インスタンスの指定 32 B パターン検査）。

## 開発環境

* **言語**: Rust（MSRV: Rust 1.88+ / Edition 2024。`Cargo.toml` の `rust-version` で宣言。ローカル確認環境: Rust 1.93.1 / Go 1.27.4 / Node.js 24.14.0 / Python 3.15.2）

## ライセンス

**Apache License, Version 2.0**（[LICENSE](LICENSE)）のもとで公開します。
