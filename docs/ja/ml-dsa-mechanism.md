# ML-DSA では秘密鍵を見せずに何を確かめられるのか

更新ファイルの配布元は一度署名を作れば、ダウンロードした人がそれぞれ検証できます。検証者の手元にあるのは配布元の公開鍵、ファイル、署名の三つです。ML-DSA は「その本文について、秘密を知る人なら作れる応答」を署名に残します。元になった Dilithium は、格子を用いてこの応答を作り、問い合わせと返答を一つの署名に収める設計を採りました。[Dilithium の設計背景](https://pq-crystals.org/dilithium/)

## 検証者がその場にいなくても「問い」を作れる

1. 署名者は今回の署名で使うマスク y を選び、その値で計算した約束の値 w を用意します。マスクは応答の中で秘密を隠すために使います。
2. 署名者は、本文や用途を反映した値と w の上位部分をハッシュして「問い」c の種を作ります。これなら後で検証者も同じ問いを作れます。
3. 署名者は c、秘密、y を組み合わせて応答 z を作ります。検証者は z と公開鍵と署名中のヒントから w の上位部分を復元し、問いの種が一致するかを確かめます。

たとえば署名付きの「版 7」を「版 8」に書き換えると、検証者のハッシュには「版 8」が入ります。署名者が「版 7」から作った問いとの対応がここで失われます。用途名（コンテキスト）を変更した場合にも、検証者が計算する入力が変わります。

## 公開鍵だけで応答を照合できる理由

丸めを省いた形で見ると、公開鍵の元は `t = A·s₁ + s₂`、約束の値は `w = A·y`、応答は `z = y + c·s₁` です。A は公開の行列、s₁ と s₂ は秘密の短いベクトルです。「短い」とは多項式の係数が小さいことです。検証者側で `A·z − c·t` を展開すると、s₁ の項が消えて `w − c·s₂` が残ります。

実際の公開鍵には t の上位部分を格納します。署名中のヒントは、丸めで境界をまたいだ係数の上位部分を検証者が補正するために使います。また、応答の大きさなどが規定の範囲を外れたら、署名者はマスクを選び直します。この棄却は、公開した応答の偏りから秘密の情報が漏れるのを防ぐ設計の一部です。検証側も z の範囲やヒントの形式を調べたうえでハッシュを照合します。

<figure class="crypto-flow" id="ml-dsa-diagram">
<figcaption>ML-DSA によるデジタル署名の生成と検証</figcaption>
<ol class="flow-steps" role="list">
<li class="flow-stage"><strong>署名者：本文とコンテキストをハッシュする</strong>署名鍵に格納した公開鍵のハッシュと、整形した本文から <var>μ</var> を求める。</li>
<li class="flow-stage"><strong>マスク <var>y</var> を選ぶ</strong>署名鍵、署名用の乱数、<var>μ</var> から導いたシードを使う。</li>
<li class="flow-stage"><strong>約束の値を計算する</strong><var>w = A·y</var></li>
<li class="flow-stage"><strong>問いの種 <var>c̃</var> を作る</strong><var>w</var> の上位部分を符号化し、<var>μ</var> と合わせてハッシュする。</li>
<li class="flow-stage"><strong>問い <var>c</var> を作る</strong><var>c̃</var> から <var>c</var> を生成する。</li>
<li class="flow-stage"><strong>応答を計算する</strong><var>z = y + c·s₁</var></li>
<li class="flow-stage"><strong>応答と下位部分の範囲を調べる</strong><var>z</var> が範囲外か、<var>w − c·s₂</var> の下位部分が範囲外なら、マスク <var>y</var> を選び直す。</li>
<li class="flow-stage"><strong>丸めを補正するヒント <var>h</var> を作る</strong><var>w − c·s₂ + c·t₀</var> から <var>c·t₀</var> を引くと上位部分が変わる係数に印を付ける。<var>t₀</var> は <var>t</var> の下位部分。</li>
<li class="flow-pair">
<div><strong>補正値かヒントが条件を外れる</strong><var>c·t₀</var> が範囲外か、<var>h</var> で 1 になっているビット数が上限を超えたら、マスク <var>y</var> を選び直す。</div>
<div><strong>条件を満たす</strong>符号化した署名（<var>c̃</var>、<var>z</var>、<var>h</var>）を検証用に公開する。</div>
</li>
<li class="flow-pair">
<div><strong>検証者：本文と公開鍵</strong>コンテキストを含めて整形した本文と、信頼した公開鍵のハッシュから <var>μ</var> を再計算する。</div>
<div><strong>検証者：受け取った署名</strong><var>c̃</var>、<var>z</var>、<var>h</var> を読み出す。ヒントの形式が不正か応答が範囲外なら拒否する。</div>
</li>
<li class="flow-stage"><strong>問い <var>c</var> を再生成する</strong>受け取った <var>c̃</var> から作り直す。</li>
<li class="flow-stage"><strong>上位部分 <var>w₁′</var> を復元する</strong><var>A·z − c·(t₁·2<sup>13</sup>)</var> にヒント <var>h</var> を適用する。<var>A</var> のシードと <var>t</var> の上位部分 <var>t₁</var> は公開鍵に含まれる。</li>
<li class="flow-stage"><strong>問いの種 <var>c̃′</var> を再計算する</strong><var>μ</var> と符号化した <var>w₁′</var> をハッシュする。</li>
<li class="flow-stage flow-result"><strong>問いの種を照合する</strong><var>c̃′</var> が受け取った <var>c̃</var> と一致すれば受理し、一致しなければ拒否する。</li>
</ol>
</figure>

ML-DSA-44・65・87 で共通するのはこの照合の流れです。行列の大きさなどが変わると、扱う係数の個数、署名の長さ、安全性の見積もりも変わります。[パラメータと使い方](ml-dsa.md)・[FIPS 204 の鍵生成・署名・検証](https://doi.org/10.6028/NIST.FIPS.204)
