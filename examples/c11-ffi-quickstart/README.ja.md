# QuantAegis C11 ⇔ Python クロス言語クイックスタート

[English](README.md) · [日本語](README.ja.md)

配布済みの **`quantaegis-ffi` C ABI リリースアーカイブ**（`quantaegis.h` + 共有ライブラリ + Windows 用インポートライブラリ）と Python の `quantaegis` wheel を組み合わせた、外部依存ゼロ（C11 側）・`quantaegis` のみ（Python 側）の実用テンプレートです。単体スモークテストである [`crates/quantaegis-ffi/examples/smoke.c`](../../crates/quantaegis-ffi/examples/smoke.c) とは異なり、Python ⇔ C11 間の双方向 ABI 境界を実演します。

> [!NOTE]
> **プレ `1.0.0` 版（`0.2.0`）— 外部監査未完了。** 第三者による独立した暗号監査はまだ完了していません。また、配布アーカイブに含まれる汎用 `quantaegis-ffi` は Rust `std` と OS CSPRNG に依存しており、bare-metal `no_std` 向けや CMVP 認証済みの FIPS 140-3 モジュールではありません。最新の成熟度ステージと検証範囲は [`SECURITY.md`](../../SECURITY.md#maturity--production-readiness-status) を参照してください。

---

## このサンプルで実演する 2 つのフロー

### フロー 1 — オフライン配布 manifest ＋実ファイル検証（Python 署名 → C11 検証）

- **正準バイナリ manifest 仕様（`QAMG` v1）**:
  ```text
  magic            (4 B)  = "QAMG"
  format_version   (1 B)  = 0x01
  product_len      (4 B)  = uint32 ビッグエンディアン (1..=128)
  product          (N B)  = UTF-8 バイト列（制御文字・NUL 禁止）
  version_len      (4 B)  = uint32 ビッグエンディアン (1..=64)
  version          (M B)  = UTF-8 バイト列（制御文字・NUL 禁止）
  payload_sha3_256 (32 B) = 候補ペイロードファイルの SHA3-256 ダイジェスト
  ```
  `payload_sha3_256` の直後に余剰バイトがある場合は厳格に拒否します。
- **Python 側（`python/release_signer.py`）**: 候補ペイロードファイルの `quantaegis.sha3_256` を計算して正準 manifest を組み、RFC 10073 `MlDsa65Ed25519`（目的別 `ctx = b"quantaegis-example-manifest-v1"`、raw 公開鍵 `1,984 B`、raw 署名 `3,373 B`）で署名します。
- **C11 側（`c/quantaegis_quickstart.c` / `verify-manifest`）**: 以下の 5 段階すべてを通過した場合のみ成功します。
  1. **読込上限の事前強制**: 署名検証や一括ハッシュ `quantaegis_sha3_256` を呼ぶ前に、ストリーミング `fread` 中で manifest 全長上限（`<= 512 B`）および候補ファイル読込上限（`<= 1 MiB`）を強制。
  2. **信頼済み固定公開鍵での署名検証**: 事前固定（pinning）した公開鍵と `ctx` で `quantaegis_mldsa65_ed25519_verify` を検証。
  3. **上限付き厳格パース＆末尾余剰バイト拒否**: マジック・バージョン `0x01`・各フィールド上限・制御文字/NUL 不在・末尾余剰バイトゼロを検証。
  4. **期待メタデータの完全一致**: 呼び出し側が指定した `product` と `version` の完全一致を確認。
  5. **ペイロード SHA3-256 照合**: 候補ファイルに対して `quantaegis_sha3_256` を再計算し、`payload_sha3_256` と定数時間比較で一致することを確認。

### フロー 2 — クロス言語ハイブリッド鍵交換（C11 `X-Wing` ⇔ Python `XWing.encaps`）

- **通常の受け渡し境界（`xwing-responder`）**: C11 がエフェメラル `X-Wing` 鍵対を生成し（`quantaegis_xwing_keygen`）、公開 `ek`（`1,216 B`）のみを Python へ渡します。Python は `XWing.encaps(ek)` で生成した公開 `ct`（`1,120 B`）のみを C11 へ返し、C11 が `quantaegis_xwing_decaps` で 32 B 共有秘密を導出します。秘密鍵 `dk`（`32 B`）および共有秘密（`32 B`）は C11 プロセス外へ一切出さず、単一 `cleanup:` ラベルで `quantaegis_zeroize` により消去します。
- **自動検証ハーネス（`xwing-harness`・テスト専用）**: 共有秘密の一致比較（`memcmp`）は自動テストハーネス（`tests/test_quickstart.py`）内に限定し、正常暗号文での一致、ML-KEM 部分 1-bit 改変時の**暗黙拒否**（`QUANTAEGIS_OK` かつ共有秘密不一致）、および誤長 `ct` / `ek` に対する `QUANTAEGIS_ERR_INVALID_LENGTH`（`-2`）返却を検証します。

---

## クイックスタート（配布 C ABI アーカイブ ＋ 公開 PyPI wheel）

公開アーカイブと PyPI wheel を使う場合、Rust ツールチェーンは不要です。

### 1. `quantaegis-ffi` リリースアーカイブの取得・展開

[GitHub Releases](https://github.com/PyRin-c/quantaegis/releases) から対象 OS 向けのアーカイブ（`quantaegis-ffi-0.2.0-<target>.tar.gz` または `.zip`）をダウンロードし、任意のディレクトリ `<FFI_DIR>` に展開します。

### 2. ハッシュ固定済み Python 依存（`quantaegis==0.2.0`）の導入

`examples/c11-ffi-quickstart/` で次を実行します。

- **Linux / macOS**:
  ```sh
  python3 -m venv .venv
  .venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements.txt
  ```
- **Windows（PowerShell）**:
  ```powershell
  python -m venv .venv
  .venv\Scripts\python.exe -m pip install --require-hashes --only-binary=:all: -r requirements.txt
  ```

### 3. `<FFI_DIR>` に対して C11 バイナリをビルド

コンパイラ・rpath・DLL・MSVC スタック設定は [`crates/quantaegis-ffi/README.md`](../../crates/quantaegis-ffi/README.md) に準拠します。

- **Linux（glibc x86-64）**:
  ```sh
  cc -std=c11 -Wall -Wextra -Werror -Wpedantic \
    -I "<FFI_DIR>/include" c/quantaegis_quickstart.c \
    -L "<FFI_DIR>/lib" -lquantaegis_ffi \
    -Wl,-rpath,"<FFI_DIR>/lib" \
    -o quantaegis_quickstart
  ```
  *（バイナリを `<FFI_DIR>` 直下に配置する場合は `-Wl,-rpath,'$ORIGIN/lib'` を使用できます。）*

- **macOS（Apple Silicon）**:
  ```sh
  cc -std=c11 -Wall -Wextra -Werror -Wpedantic \
    -I "<FFI_DIR>/include" c/quantaegis_quickstart.c \
    -L "<FFI_DIR>/lib" -lquantaegis_ffi \
    -Wl,-rpath,"<FFI_DIR>/lib" \
    -o quantaegis_quickstart
  ```
  *（バイナリを `<FFI_DIR>` 直下に配置する場合は `-Wl,-rpath,@loader_path/lib` を使用できます。）*

  > [!IMPORTANT]
  > **公開済み `v0.2.0` macOS アーカイブに関する注意（`LC_ID_DYLIB`）**: 初期公開の `quantaegis-ffi-0.2.0-aarch64-apple-darwin.tar.gz` では、`libquantaegis_ffi.dylib` の `LC_ID_DYLIB` にビルドランナーの絶対パスが残っていました（`main` 上では `@rpath/libquantaegis_ffi.dylib` へ修正済み）。公開済み `v0.2.0` macOS アーカイブに対してビルドする場合は、事前に一度だけ以下を実行して移設可能にしてください。
  > ```sh
  > install_name_tool -id @rpath/libquantaegis_ffi.dylib "<FFI_DIR>/lib/libquantaegis_ffi.dylib"
  > codesign --force --sign - "<FFI_DIR>/lib/libquantaegis_ffi.dylib"
  > ```
  > `DYLD_LIBRARY_PATH` は macOS SIP 配下で破棄されたり他ライブラリの解決にも影響したりするため、`install_name_tool` で `LC_ID_DYLIB` を修正する方法を推奨します。

- **Windows（x64 Native Tools Command Prompt / MSVC）**:
  ```bat
  cl /nologo /std:c11 /utf-8 /W4 /WX /I"<FFI_DIR>\include" c\quantaegis_quickstart.c ^
     "<FFI_DIR>\lib\quantaegis_ffi.dll.lib" /Fe:quantaegis_quickstart.exe /link /STACK:8388608
  copy "<FFI_DIR>\lib\quantaegis_ffi.dll" .
  ```

### 4. 両フローの手動実行

```sh
# フロー 1: Python でペイロードの manifest に署名する。
# 信頼アンカーとなる公開鍵（trust/pinned_pk.bin）は未信頼の配布物（bundle/）と分離して管理する。
mkdir -p trust bundle
printf 'release payload bytes\n' > bundle/payload.bin
.venv/bin/python python/release_signer.py sign-manifest \
  --payload bundle/payload.bin --product quantaegis-agent --version 0.2.0 \
  --out-dir bundle --pk-out trust/pinned_pk.bin

# C11 側は別経路で事前固定したピン鍵（trust/pinned_pk.bin）を用いて 5 段階検証を実行する:
./quantaegis_quickstart verify-manifest \
  --pk trust/pinned_pk.bin --manifest bundle/manifest.bin --sig bundle/manifest.sig \
  --payload bundle/payload.bin --expected-product quantaegis-agent --expected-version 0.2.0

# フロー 2: 通常モードでの X-Wing 鍵交換（公開 ek / ct のみ受け渡し）
.venv/bin/python python/release_signer.py xwing-exchange --c-binary ./quantaegis_quickstart
```

> [!IMPORTANT]
> **信頼アンカーの分離**: 配布アーカイブに同梱された公開鍵をそのまま信頼アンカーとして使用してはいけません。本番運用では `pinned_pk.bin` を別経路（バイナリ組込み・ファームウェア領域・OS トラストストア等）で検証側へ事前固定し、配布物には `manifest.bin`・`manifest.sig`・ペイロード本体のみを含めます。

### 5. 自動テストスイート（正例・段階別負例）の実行

`tests/test_quickstart.py` は Python 標準ライブラリ（`unittest`）と `quantaegis` のみで動作します。実アーカイブを展開（または `--ffi-dir` を使用）し、警告をエラー扱いとして C11 バイナリをビルドしたうえで全正例・段階別負例テストを実行します。

```sh
# 移設可能な .tar.gz / .zip アーカイブを直接指定（Linux・Windows・v0.2.0 以降の macOS）
.venv/bin/python tests/test_quickstart.py --archive /path/to/quantaegis-ffi-0.2.0-<target>.tar.gz

# 展開済みディレクトリを指定
.venv/bin/python tests/test_quickstart.py --ffi-dir /path/to/quantaegis-ffi-0.2.0-<target>
```

*（初期公開の `v0.2.0` macOS arm64 アーカイブに `--archive` を直接渡すと未修正の dylib が再展開されて移設検証で拒否されるため、アーカイブを展開 → `install_name_tool -id @rpath/libquantaegis_ffi.dylib "<FFI_DIR>/lib/libquantaegis_ffi.dylib"` → `codesign --force --sign - "<FFI_DIR>/lib/libquantaegis_ffi.dylib"` を実行したうえで `--ffi-dir "<FFI_DIR>"` を指定してください。Windows では `cl.exe` が `PATH` にある x64 Native Tools Command Prompt または `vcvars64.bat` 適用後のシェルで `.venv\Scripts\python.exe` を使用してください。）*

---

## C11 実装規約とセキュリティ境界

- **`quantaegis.h` のバッファ契約**:
  - 起動時に `quantaegis_abi_version() == QUANTAEGIS_ABI_VERSION` を検証し、すべての API 戻り値（`quantaegis_status_t`）を `QUANTAEGIS_OK` と照合してから出力を使用します。
  - 固定長バッファは文書化された `QUANTAEGIS_*_LEN` を厳守し（不一致は `QUANTAEGIS_ERR_INVALID_LENGTH`）、出力バッファが入力や他出力と重複しないようにします（`QUANTAEGIS_ERR_BUFFER_OVERLAP`。例外は SHA-3 / SHAKE のみ）。`NULL` は `quantaegis.h` が `len == 0` 時に許可すると明記した引数（`msg` / `ctx` / `input`）でのみ渡し、呼び出し中は他スレッドからの入力変更・出力アクセスを行いません。
  - 呼び出し側が所有する秘密バッファ（`dk`・`ss`・テストハーネス一時領域）は、単一 `cleanup:` ラベルで必ず `quantaegis_zeroize` により消去します。
- **X-Wing の暗黙拒否と送信者認証の区別（2 つの異なる性質）**:
  - **共有鍵の整合確認（鍵一致の検知）**: `quantaegis_xwing_decaps` は 1,120 B 暗号文が改ざんされていてもエラーを返さず `QUANTAEGIS_OK` と予測不能な別共有秘密を返します。`decaps` の成功コードを鍵一致の証拠とみなさず、KDF で対称鍵を導出したうえで AEAD タグや MAC を検証し、双方の共有秘密が一致しているかを確認してください。
  - **送信者・相手の本人認証**: 導出鍵による AEAD タグ検証が通っても、確認できるのは「`ek` に対してカプセル化した相手との鍵整合」のみであり、**送信者が誰であるかの本人認証ではありません**。`X-Wing` 単体や `QAEN` v1 エンベロープ単体では受信者公開鍵を知る誰でも封入できるため、送信者認証が必要な場合は事前信頼済み公開鍵による署名（`MLDSA65-Ed25519-SHA512` 等）または認証済みチャネルを別途組み合わせてください。
- **`QAEN` v1 の対象範囲**: 高レベルな `QAEN` v1 `Envelope` API は Rust（`quantaegis-sdk`）・Python（`quantaegis`）・WebAssembly（`@quantaegis/wasm`）側の機能であり、C ヘッダ `quantaegis.h` には含まれません。
- **鮮度・ロールバック耐性**: フロー 1 は改ざん検知と期待 `product`/`version` の一致を保証しますが、過去に正当署名された旧版リリース自体の再提示は署名だけでは防げません。鮮度・ロールバック耐性には検証側で安全に保持する信頼済みローカル状態（最小許可バージョンや単調カウンタ等）が別途必要です。
- **Python 不変 `bytes` のゼロ化限界**: Rust ネイティブ層は自身の秘密コピーをゼロ化しますが、Python 側に返る `bytes` オブジェクト（`sk`・`ss`）は不変であり Python アロケータ管理下にあるため、ライブラリやアプリコードから明示的にゼロ化できません。Python 側での秘密オブジェクトの生存期間は可能な限り短く保ってください。
- **実行環境と認証境界**: 汎用 `quantaegis-ffi` アーカイブは Rust `std` + OS CSPRNG を用いる構成であり、bare-metal `no_std` 環境や CMVP 認証済み FIPS 140-3 モジュールではありません。詳細は [`SECURITY.md`](../../SECURITY.md) を参照してください。
