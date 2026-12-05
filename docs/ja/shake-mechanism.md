# SHAKE はどうやって必要な長さだけ出力するのか

公開行列を送る代わりに、短いシードを渡して両者で同じ行列を作りたい。途中で必要な係数が増えても続きを読めると便利です。SHAKE は入力ごとに再現可能なバイト列を定め、呼び出し側が必要な長さを読めるようにした拡張出力関数（XOF）です。ML-KEM では SHAKE128 の出力から候補を読み、範囲に入った値を行列の係数に採用します。[ML-KEM のしくみ](ml-kem-mechanism.md)・[FIPS 203](https://doi.org/10.6028/NIST.FIPS.203)

<figure class="crypto-flow" id="shake-diagram">
<figcaption>SHAKE256：出力 140 バイトを絞り出す</figcaption>
<ol class="flow-steps" role="list">
<li class="flow-stage"><strong>ゼロ状態から開始</strong>200 バイトの状態をすべてゼロにする。SHAKE256 の rate は 136 バイト、残る 64 バイトは capacity。</li>
<li class="flow-stage"><strong>入力をパディング</strong>SHAKE のドメイン分離サフィックスを付け、その後 pad10*1 を適用して入力を 136 バイト境界にそろえる。</li>
<li class="flow-stage"><strong>各ブロックを吸収</strong>パディング済みの 136 バイトブロックを rate に XOR し、そのたびに最後のブロックも含めて状態全体 200 バイトを置換する。置換後に出力を絞り出す。</li>
<li class="flow-stage"><strong>最初の rate ブロックを出力</strong>rate から 0〜135 バイト目を読む：136 バイト。</li>
<li class="flow-stage flow-result"><strong>次のブロックを出力</strong>状態全体を置換してから、新しい rate から 4 バイトを読む。合計出力は 136 + 4 = 140 バイト。
<svg class="byte-map" viewBox="0 0 140 1" preserveAspectRatio="none" aria-hidden="true"><rect x="0" width="136" height="1"/><rect x="136" width="4" height="1"/></svg></li>
</ol>
</figure>

## 32 バイトの次には何があるか

同じ入力で SHAKE256 に 32 バイトと 48 バイトを別々に要求すると、後者の先頭 32 バイトは前者と一致します。入力をすべて吸収してから読み出す位置を進めるためです。ストリーミング API で同じ reader から 32 バイト、その次に 16 バイトと読むことでも、同じ 48 バイトが得られます。

SHAKE256 は SHA-3 と同じ 200 バイトの状態を持ち、1 回に読み出せる部分は 136 バイトです。たとえば 140 バイトを要求すると、吸収を終えた状態から 136 バイトを読み、状態全体にもう一度置換をかけ、次の状態から 4 バイトを読みます。**入力を付け足さなくても、置換を進めることで続きが得られる**のがスポンジの絞り出しです。[SHA-3 の吸収と置換](sha3-mechanism.md)

## 128 と 256 が表すもの

SHAKE128 の rate は 168 バイト、capacity は 32 バイトです。SHAKE256 ではそれぞれ 136 バイトと 64 バイトです。名前の数は十分な長さの出力を取ったときに目標とする安全性のビット数を表し、出力長は用途に合わせて別に決めます。たとえば出力を 1 バイトに切れば、候補は 256 通りしかありません。また、同じ rate を持つ SHA3-256 と SHAKE256 でも、吸収時に付ける方式識別用のビットが異なります。[FIPS 202 §6・付録 A の表 4](https://doi.org/10.6028/NIST.FIPS.202)

QuantAegis のエンベロープでは、用途専用のラベル、ヘッダ、KEM の共有秘密を用いた SHAKE256 の出力から、鍵と nonce を取り出します。この用途で秘密性を支える入力は KEM の共有秘密です。公開シードから行列を作る用途では、同じ計算を全員が再現できます。[SHAKE の API 例](sha3.md)・[エンベロープの鍵導出](architecture.md)
