# C ABI のヘッダとバッファ

[GitHub Releases](https://github.com/PyRin-c/quantaegis/releases) に対象環境の `quantaegis-ffi` アーカイブがある場合は、同梱のヘッダと共有ライブラリを利用できます。添付の README に C11 サンプルのリンク方法と実行手順があります。

公開ヘッダは関数宣言、鍵・署名・暗号文の長さ、戻り値、バッファの重なりに関する契約をまとめています。対応するライブラリを `cargo build --locked -p quantaegis-ffi --release` で生成し、アプリケーションにリンクします。[関数・定数の一覧](c-declarations.md) · [実行できる C11 サンプル](../reference/smoke.c)

呼び出し側が出力バッファを確保し、ポインタとバイト長を渡します。出力専用の領域は未初期化のまま渡せます。以下はメッセージの SHA3-256 を計算する関数です。

```c
#include "quantaegis.h"

quantaegis_status_t digest_message(const uint8_t *message, size_t length,
                                   uint8_t *digest, size_t digest_len) {
    return quantaegis_sha3_256(message, length, digest, digest_len);
}
```

呼び出し元は `QUANTAEGIS_OK` を確認してから出力を使います。エラーの説明は `quantaegis_status_message(rc)` で取得できます。秘密鍵や共有秘密のバッファは使用後に `quantaegis_zeroize(ptr, len)` で消去します。

Linux で鍵生成から署名検証までのサンプルを動かすには、リポジトリのルートで実行します。

```sh
cargo build --locked -p quantaegis-ffi --release
cc -std=c11 -I crates/quantaegis-ffi/include crates/quantaegis-ffi/examples/smoke.c \
  -L target/release -lquantaegis_ffi -Wl,-rpath,target/release -o target/quantaegis-smoke
./target/quantaegis-smoke
```

## クロス言語クイックスタート（C11 ⇔ Python）

配布済みの `quantaegis-ffi` リリースアーカイブを使った実用テンプレートは GitHub の [`examples/c11-ffi-quickstart/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/c11-ffi-quickstart)（[日本語 README](https://github.com/PyRin-c/quantaegis/blob/main/examples/c11-ffi-quickstart/README.ja.md)）にあります。C11 側の外部依存ゼロで次の 2 つのフローを実演します。

1. **オフライン配布 manifest ＋実ファイル検証**: Python 側で正準バイナリ manifest を組み `MlDsa65Ed25519`（`ctx = b"quantaegis-example-manifest-v1"`）で署名し、C11 側で読込上限の事前強制・事前固定公開鍵での署名検証・末尾余剰バイト拒否付き厳格パース・`product`/`version` 完全一致・`quantaegis_sha3_256` 再計算照合を順に実行します。
2. **ハイブリッド鍵交換（`X-Wing`）**: C11 側で鍵対を生成して公開 `ek` のみを Python（`XWing.encaps`）へ渡し、返却された公開 `ct` を C11 側で `decaps` した後に `quantaegis_zeroize` で秘密バッファを消去します。

高レベルな `QAEN` v1/v2 単発・ストリーミングエンベロープ、`HpkeBase`、および CMS `AuthEnvelopedData` アダプタは Rust SDK・Python・WebAssembly 側の API であり、`quantaegis.h` には含まれません。また、配布 `quantaegis-ffi` アーカイブは Rust `std` と OS CSPRNG を用いる汎用構成であり、bare-metal `no_std` や CMVP 認証済みの FIPS 140-3 モジュールではありません。
