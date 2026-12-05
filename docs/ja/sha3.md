# SHA-3 と SHAKE でバイト列を要約する

ハッシュ関数は任意長の入力を要約します。たとえば配布元が署名付きで公開したダイジェストを手元のファイルから再計算すれば、同じ内容を入手したか確認できます。ダイジェストを発行元と結び付けるには、署名の検証や信頼できる配布経路が必要です。

しくみを読む　[SHA-3 のスポンジ構造](sha3-mechanism.md) · [SHAKE が出力の続きを作るしくみ](shake-mechanism.md)

SHA-3 と SHAKE は Keccak のスポンジ構造を使います。入力を内部状態に取り込み、そこから出力を読み出します。SHA3-256 と SHA3-512 の出力はそれぞれ 32 バイトと 64 バイトです。SHAKE128 と SHAKE256 は呼び出し側が出力長を決める拡張出力関数（XOF）です。方式名の 128 と 256 は固定の出力長を示す値ではありません。

```python
from quantaegis import sha3_256, shake256

digest = sha3_256(b"release manifest")
assert len(digest) == 32
assert len(shake256(b"release manifest", 48)) == 48
```

SDK はエンベロープの共有秘密から鍵を導出するときにも SHAKE256 を使います。Rust では長い入力を `update` で順次処理できます。[エンベロープ形式](architecture.md) · [Rust API](../rustdoc/quantaegis_sha3/index.html) · [FIPS 202](https://doi.org/10.6028/NIST.FIPS.202)
