# X-Wing は二つの鍵共有をどう組み合わせるのか

受信者が一つの公開鍵を渡し、送信者が一つのカプセルを返す。この使い方のまま、長く使われてきた楕円曲線の鍵共有と、量子計算機を想定した格子ベースの鍵共有を併用するのが X-Wing です。二つの異なる計算に秘密を支えさせ、片方の安全性の見積もりが崩れた場合にも備えるのが狙いです。[X-Wing draft-11](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11)

<figure id="x-wing-diagram" class="kem-sequence" aria-label="ML-KEM-768 と X25519 を組み合わせる X-Wing の鍵共有">
<div class="kem-actors">
<span><strong>アリス</strong><small>送信者</small></span>
<span><strong>ボブ</strong><small>受信者</small></span>
</div>
<ol class="kem-events" role="list">
<li class="kem-note kem-bob"><span class="kem-reader">ボブ — </span>秘密シードを生成し、手元に保管する。</li>
<li class="kem-note kem-bob"><span class="kem-reader">ボブ — </span>シードを SHAKE256 で展開して両方の鍵ペアを導く。X25519 の秘密値は <var>b</var>、公開鍵は <var>bG</var>。</li>
<li class="kem-message kem-left"><span class="kem-reader">ボブからアリスへ — </span>公開鍵を渡す（1216 バイト）<br>ML-KEM-768 の鍵 || X25519 の公開鍵 <var>bG</var><svg aria-hidden="true" width="100%" height="12"><line x1="0" x2="100%" y1="6" y2="6"/><svg x="100%" overflow="visible" width="1" height="12"><path d="M0 6 L-9 1 V11 Z"/></svg></svg></li>
<li class="kem-note kem-alice"><span class="kem-reader">アリス — </span>届いた公開鍵を二つの成分に分ける。</li>
<li class="kem-note kem-alice"><span class="kem-reader">アリス — </span>ボブの ML-KEM-768 の鍵でカプセルと共有値 <var>M</var> を作る。</li>
<li class="kem-note kem-alice"><span class="kem-reader">アリス — </span>X25519 の一時鍵ペアを作る。秘密値は <var>a</var>、公開鍵は <var>aG</var>。</li>
<li class="kem-note kem-alice"><span class="kem-reader">アリス — </span>X25519(<var>a</var>, <var>bG</var>) で共有値 <var>X</var> を求める。</li>
<li class="kem-note kem-alice"><span class="kem-reader">アリス — </span>SHA3-256(<var>M</var> || <var>X</var> || <var>aG</var> || <var>bG</var> || XWingLabel) で共有秘密を求める。XWingLabel は公開された固定のバイト列。</li>
<li class="kem-message"><span class="kem-reader">アリスからボブへ — </span>X-Wing のカプセルを送る（1120 バイト）<br>ML-KEM のカプセル || 一時公開鍵 <var>aG</var><svg aria-hidden="true" width="100%" height="12"><line x1="0" x2="100%" y1="6" y2="6"/><svg x="100%" overflow="visible" width="1" height="12"><path d="M0 6 L-9 1 V11 Z"/></svg></svg></li>
<li class="kem-note kem-bob"><span class="kem-reader">ボブ — </span>秘密シードを展開し直して、両方の鍵ペアを復元する。</li>
<li class="kem-note kem-bob"><span class="kem-reader">ボブ — </span>届いたカプセルを ML-KEM のカプセルと <var>aG</var> に分ける。</li>
<li class="kem-note kem-bob"><span class="kem-reader">ボブ — </span>ML-KEM-768 の秘密鍵でカプセルを解除する。暗黙の拒否では出力 <var>M′</var> が代替値になる。</li>
<li class="kem-note kem-bob"><span class="kem-reader">ボブ — </span>X25519(<var>b</var>, <var>aG</var>) で共有値 <var>X</var> を求める。</li>
<li class="kem-note kem-bob"><span class="kem-reader">ボブ — </span>カプセル解除が返すのは SHA3-256(<var>M′</var> || <var>X</var> || <var>aG</var> || <var>bG</var> || XWingLabel) だけ。ML-KEM の照合結果は内部にとどめる。</li>
<li class="kem-outcome">カプセルがそのまま届き、対応する鍵で処理すれば、二人は同じ 32 バイトの共有秘密を得る。</li>
</ol>
<div class="kem-actors" aria-hidden="true">
<span><strong>アリス</strong><small>送信者</small></span>
<span><strong>ボブ</strong><small>受信者</small></span>
</div>
</figure>

## カプセルの中で誰が何を渡すか

| | ML-KEM-768 側 | X25519 側 |
| --- | --- | --- |
| 受信者が公開するもの | カプセル化鍵 | 受信者の楕円曲線公開鍵 |
| 送信者が送り返すもの | ML-KEM のカプセル | 今回だけの楕円曲線公開鍵 |
| 受信者が計算するもの | 秘密鍵でカプセルを解除した出力 M′ | 自分の秘密値と届いた公開鍵から得る共有値 X |

たとえば届いた 1120 バイトは、先頭の 1088 バイトと最後の 32 バイトで役割が違います。受信者は先頭部分を ML-KEM でカプセル解除し、暗黙の拒否で代替値が選ばれた場合も出力 M′ を結合関数に渡します。末尾は次の掛け算に使う公開鍵です。[ML-KEM のしくみ](ml-kem-mechanism.md)

## X25519 で両者の計算が合う理由

曲線上で決められた点 G を出発点に、同じ点を繰り返し足す操作を「数を掛ける」と書きます。受信者の秘密が b なら公開鍵は bG、送信者の一時的な秘密が a なら一時公開鍵は aG です。送信者は a(bG)、受信者は b(aG) を計算します。順序を変えても同じ点に着くため、その座標から同じ X が得られます。公開された点から掛けた数を割り出す難しさが、この側の秘密を支えます。X25519 はこの計算に Curve25519 の u 座標を使います。[RFC 7748 §6.1](https://www.rfc-editor.org/rfc/rfc7748.html#section-6.1)

## 最後の 32 バイトを決めるもの

両者は `SHA3-256(ML-KEM の出力 || X || 一時公開鍵 || 受信者の曲線公開鍵 || XWingLabel)` を計算します。`||` は左から順にバイト列を連結する操作です。二つの成分の出力に加え、どの曲線公開鍵を使ったかと、X-Wing 専用の計算であることが出力に結び付きます。QuantAegis の `XWing.encaps` と `XWing.decaps` が返す共有秘密はこのハッシュの出力です。入力の順序とラベルは実装対象の draft-11 に従います。[X-Wing の API 例](x-wing.md)・[結合関数の仕様](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11#name-combiner)
