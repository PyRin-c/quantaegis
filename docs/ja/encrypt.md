# 受信者にメッセージを送る

注文にひも付く配送指示を受信者だけが読める形で送ります。この例では両者を一つのプロセスで動かします。実際に別の端末で使うときは、送信者が受信者のものだと確認できる経路で公開鍵を渡し、秘密鍵は受信者の手元に置きます。

## 準備

Rust 1.88 以降と Python 3.10 以降を用意し、リポジトリのルートで仮想環境を作ります。

```sh
python -m venv .venv
```

PowerShell では `.\.venv\Scripts\Activate.ps1`、bash では `source .venv/bin/activate` で有効にしてから、チェックアウトした版をビルドします。

```sh
python -m pip install .
python docs/examples/encrypt.py
```

## 送信と受信

```python
{{#include ../examples/encrypt.py}}
```

実行すると `ship on Friday` が表示され、続いて別の注文番号で復号を拒否したことが表示されます。`packet` は送信できます。注文番号は追加認証データ（AAD）で、受信側でも同じバイト列を用意します。SDK は AAD を認証します。AAD はパケットの外で管理され、暗号化の対象は本文です。例の `except DecryptionError` は注文番号の不一致を確認するためのものです。受信時には、ヘッダの方式と鍵やポリシーの組み合わせによっても例外が発生します。[受信時のエラー](python.md#受信時のエラーと鍵のローテーション)

この例では ML-KEM-768 が共有秘密を作り、既定の AES-256-GCM が配送指示を保護します。公開鍵を知る人は誰でもこの受信者向けに暗号化できます。作成者も確認したい場合は署名を使います。[暗号の基礎](basics.md) · [Python API](python.md) · [署名の例](sign.md)
