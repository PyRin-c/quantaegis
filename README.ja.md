<div align="center">
  <img src="assets/banner.svg" alt="QuantAegis — Post-Quantum Cryptography Toolkit" width="100%" />
</div>

<p align="center">
  <strong>QuantAegis</strong> — Rust製ポスト量子暗号ツールキット（Rust · C ABI · Python · WebAssembly）<br />
  <a href="README.md">English</a> · <a href="README.ja.md">日本語</a> · <a href="SECURITY.md">Security Policy</a> · <a href="CONTRIBUTING.md">Contributing</a> · <a href="LICENSE">Apache-2.0</a>
</p>

> [!CAUTION]
> **現在のステータス: `Stage 3: pre-audit` — 外部監査未実施 / 本番環境での利用不可**
>
> Layer 1 コアプリミティブ（`quantaegis-core`・`quantaegis-sha3`・`quantaegis-ml-kem`・`quantaegis-ml-dsa`・`quantaegis-slh-dsa`）、Layer 2 商用移行レイヤー（`quantaegis-hybrid`・`quantaegis-sdk`）、Layer 3 多言語ランタイム（`quantaegis-ffi`・`quantaegis-python`・`quantaegis-wasm`）は、NIST FIPS 202/203/204/205 KAT 照合、Go `crypto/mlkem`・`crypto/mldsa` ライブ双方向相互運用、Layer 1 リリースアセンブリ除算命令ゼロ監査（**全 51,670 命令 / 除算 0 件**、5/5 `zeroize_*` DSE 耐性）、`dudect` 定数時間統計検定、Node.js WebAssembly / Python / C11 クロス検証、`deny.toml`、および再現性 CycloneDX 1.5 SBOM 生成（`xtask sbom`）をすべて通過しています。ただし**第三者による独立セキュリティ監査は未完了**のため、Stage 4（`audited`）到達までは本番機密データの保護に使用しないでください。詳細は [SECURITY.md](SECURITY.md) を参照してください。

## ビジョン

各国政府機関（米国 NSA / CISA / ONCD、NIST IR 8547、日本 CRYPTREC）および世界の大手テック企業が RSA・楕円曲線暗号（ECC）からの移行加速を打ち出す中、**QuantAegis** は **Rust によるゼロからの仕様準拠実装と商用暗号ツールキットの使い勝手を両立したポスト量子暗号（PQC）OSS** を目指しています。

1. **0からの仕様準拠コア実装（Layer 1）**
   NIST 標準（FIPS 202 / 203 / 204 / 205）を外部暗号ライブラリに頼らずゼロから実装し、`#![no_std]`・`#![forbid(unsafe_code)]`・**外部ランタイム依存ゼロ**を貫徹します。
2. **商用グレードの暗号学的厳格性**
   リリースアセンブリ除算命令ゼロ検証、DSE 耐性ゼロ化、`dudect` 定数時間統計検定、ファジング基盤、Go 標準ライブラリとの双方向ライブ相互運用を自動化しています。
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
        SDK["quantaegis-sdk (暗号アジリティ, Envelope暗号化, ポリシー, RFC 9935/9881/9909)"]
        HYB["quantaegis-hybrid (CFRG X-Wing, LAMPS MLDSA65-Ed25519-SHA512)"]
    end

    subgraph L1["Layer 1: コア暗号プリミティブ (no_std, forbid(unsafe_code), 外部依存ゼロ)"]
        MLKEM["quantaegis-ml-kem (FIPS 203)"]
        MLDSA["quantaegis-ml-dsa (FIPS 204)"]
        SLHDSA["quantaegis-slh-dsa (FIPS 205)"]
        SHA3["quantaegis-sha3 (FIPS 202: Keccak / SHA-3 / SHAKE)"]
        CORE["quantaegis-core (共通トレイト, 型安全秘密鍵, 定数時間補助)"]
    end

    FFI --> HYB
    FFI --> SLHDSA
    WASM --> HYB
    WASM --> SLHDSA
    PY --> SDK
    SDK --> HYB
    SDK --> MLKEM
    SDK --> MLDSA
    SDK --> SLHDSA
    HYB --> MLKEM
    HYB --> MLDSA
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
| **FIPS 202** | SHA3-256 / 512, SHAKE128 / 256 | Keccak スポンジ構造 | ハッシュ / XOF 基盤 | `Stage 3: pre-audit` |
| **FIPS 203** | **ML-KEM** (512 / 768 / 1024) | モジュール格子（MLWE） | 鍵カプセル化（KEM） | `Stage 3: pre-audit` |
| **CFRG Draft** | **X-Wing** (`ML-KEM-768` + `X25519`) | 古典 ECDH + 格子暗号 | ハイブリッド KEM | `Stage 3: pre-audit` |
| **FIPS 204** | **ML-DSA** (44 / 65 / 87) | モジュール格子 | デジタル署名 | `Stage 3: pre-audit` |
| **FIPS 205** | **SLH-DSA** (`SHAKE-128/192/256 s/f`) | ステートレス・ハッシュ | 非格子バックアップ署名 | `Stage 3: pre-audit` |
| **IETF LAMPS** | **`MLDSA65-Ed25519-SHA512`** | 格子 + Ed25519 | 複合ハイブリッド署名 | `Stage 3: pre-audit` |
| **RFC 9935 / 9881 / 9909** | SPKI / PKCS#8 DER & PEM | ASN.1 / OID | 標準鍵フォーマット交換 | `Stage 3: pre-audit` |
| **FIPS 206 / HQC** | **FN-DSA**, **HQC** | NTRU格子 / 符号ベース | 軽量署名 / 非格子 KEM | 将来拡張 |

## ドキュメント・ポリシー

| ドキュメント | 内容 |
| :--- | :--- |
| [SECURITY.md](SECURITY.md) | 成熟度ステージ定義、セキュリティ方針、脆弱性報告プロセス |
| [CONTRIBUTING.md](CONTRIBUTING.md) | コントリビューション指針、暗号実装規約、PRチェックリスト |
| [deny.toml](deny.toml) | サプライチェーンのライセンス・アドバイザリ・ソース固定ポリシー |

## クイックスタート（Rust / C ABI / Python / WebAssembly）

### Rust ワークスペース & 監査前検証ゲート
```bash
cargo test --all-targets
cargo test --release -- --ignored         # 30,000サイクル FIPS 203 累積テスト
cargo run --release -p xtask -- asm-audit # Layer 1 リリースアセンブリ監査（除算 0 件）
cargo run --release -p xtask -- interop   # Go 標準ライブラリ ML-KEM / ML-DSA 双方向検証
cargo run --release -p xtask -- sbom      # サプライチェーン検証 + CycloneDX 1.5 SBOM 生成
```

### C ABI ランタイム（`crates/quantaegis-ffi`）
動的ライブラリ（`quantaegis_ffi.dll` / `libquantaegis_ffi.so` / `libquantaegis_ffi.dylib`）および静的ライブラリをビルドし、C99/C11 ヘッダ [`crates/quantaegis-ffi/include/quantaegis.h`](crates/quantaegis-ffi/include/quantaegis.h) を提供します。
```bash
cargo build -p quantaegis-ffi --release
```
全アルゴリズム（SHA3-256・ML-KEM-768・X-Wing・ML-DSA-65・複合 `MLDSA65-Ed25519-SHA512`・SLH-DSA-SHAKE-128f）の C11 利用例は [`crates/quantaegis-ffi/examples/smoke.c`](crates/quantaegis-ffi/examples/smoke.c) を参照してください。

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

### WebAssembly（`crates/quantaegis-wasm` + `wasm/`）
外部 JS ツールチェーン不要で単体 `quantaegis_wasm.wasm`（約 397 KiB）をビルドし、ブラウザ・Node.js 20+・Deno・Bun・Cloudflare Workers からゼロ依存で利用できます。
```bash
rustup target add wasm32-unknown-unknown
cargo build -p quantaegis-wasm --target wasm32-unknown-unknown --release
node --test wasm/test/quantaegis.test.mjs
```
```js
import { readFile } from "node:fs/promises";
import { initQuantAegisWasm } from "./wasm/quantaegis.mjs";

const qa = await initQuantAegisWasm(
  await readFile("./target/wasm32-unknown-unknown/release/quantaegis_wasm.wasm"),
);
const { ek, dk } = qa.XWing.keygen();
const { ct, sharedSecret } = qa.XWing.encaps(ek);
const recovered = qa.XWing.decaps(dk, ct);
```

## 開発環境

* **言語**: Rust（目標 MSRV: Rust 1.85+ / Edition 2024。ローカル確認環境: Rust 1.93.1 / Go 1.27.4 / Node.js 24.14.0 / Python 3.15.2）

## ライセンス

**Apache License, Version 2.0**（[LICENSE](LICENSE)）のもとで公開します。
