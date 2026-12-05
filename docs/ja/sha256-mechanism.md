# SHA-256 はファイルの最後で何を計算するのか

大きなファイルをダウンロードしながら要約したいとき、受信した部分を毎回先頭から読み直すのは大変です。SHA-2 系の SHA-256 は、直前までの計算結果を 8 個の 32 ビット語に保ち、次の 64 バイトと一緒に更新します。最後にこの 8 語を並べた 32 バイトがダイジェストです。[FIPS 180-4 §§5–6](https://doi.org/10.6028/NIST.FIPS.180-4)

<figure class="crypto-flow" id="sha256-diagram">
<figcaption>SHA-256：abc のパディングと状態の引き継ぎ</figcaption>
<ol class="flow-steps" role="list">
<li class="flow-stage"><strong>メッセージを埋める</strong><code>abc</code>（3 バイト、24 ビット）+ <code>0x80</code>（先頭の 1 ビットと 7 個のゼロ）+ 52 個のゼロバイト + <code>00 00 00 00 00 00 00 18</code>（ビット長）で 64 バイトのブロックを作る。
<svg class="byte-map" viewBox="0 0 64 1" preserveAspectRatio="none" aria-hidden="true"><rect x="0" width="3" height="1"/><rect x="3" width="1" height="1"/><rect x="4" width="52" height="1"/><rect x="56" width="8" height="1"/></svg></li>
<li class="flow-stage"><strong>ブロックを準備</strong>ビッグエンディアンの 32 ビット語 16 個として読み、64 語に展開する。</li>
<li class="flow-stage"><strong>圧縮</strong>初期状態の 8 語から始め、8 個の作業語を 64 ラウンド混ぜる。</li>
<li class="flow-stage"><strong>次へ引き継ぐ</strong>作業語を開始状態に語ごとに加算する。この 8 語が次の 64 バイトブロックの開始状態になる。</li>
<li class="flow-stage flow-result"><strong>出力</strong>最後のブロックの後、8 語を並べた 32 バイトが <code>abc</code> の SHA-256 ダイジェスト。</li>
</ol>
</figure>

## たった 3 バイトでも 1 ブロックになる理由

入力が ASCII の `abc` なら、元の長さは 24 ビットです。3 バイトに続けて終端の 1 ビットを置き、ゼロで埋め、最後の 8 バイトに元の長さ 24 を格納すると、ちょうど 64 バイトになります。`abcd` なら内容と長さの両方が変わります。長さ欄を入れる余地がなければ、さらに 1 ブロックを使います。Rust の `Sha256` では `try_update` で入力を足し、最後の `try_finalize_into` でこの処理を行います。[QuantAegis のハッシュ API](drbg.md)

## 1 ブロックが 8 語の状態をどう変えるか

各ブロックを 16 個の語に分け、ビット回転・シフト・加算で 64 個の語に展開します。固定の初期値（2 ブロック目以降は前回の状態）を作業用の 8 語にコピーし、展開した語を一つずつ使って 64 ラウンド混ぜます。「ある語のビットで他の二つから選ぶ」関数や「三つのうち多数のビットを取る」関数、回転、定数、32 ビットの加算を組み合わせます。ラウンド後の 8 語を開始時の状態に語ごとに足すと、次のブロックへ渡す状態ができます。

このつなぎ方のおかげでファイル全体の保存が不要です。一方、ダイジェストの計算には秘密が要らないので、ファイルを差し替えられる人は新しいダイジェストも計算できます。送信者と秘密を共有して発行元も確かめたい場合には、この SHA-256 を部品にして認証タグを作れます。[HMAC-SHA-256 のしくみ](hmac-mechanism.md)
