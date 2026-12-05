# 決まった計算から予測しにくい乱数が出るのはなぜか

鍵生成には、外から予測しにくいバイト列が必要です。HMAC_DRBG は、初期化時に集めた予測困難な情報（エントロピー）を秘密の状態に取り込み、そこから必要な量の疑似乱数を生成します。同じ状態と入力なら同じ出力になるため、既知のテスト用入力から実装の正しさも確かめられます。予測の難しさを最初に与えるのはエントロピー源です。[NIST SP 800-90A Rev. 1 §10.1.2](https://doi.org/10.6028/NIST.SP.800-90Ar1)

## 48 バイト欲しいとき、内部では何回計算するか

HMAC_DRBG(SHA-256) は、32 バイトずつの秘密の鍵 K と値 V を保持します。初期化ではゼロの並びの K と、各バイトが `0x01` の V から始め、エントロピーなどの初期材料を使って両方を更新します。

<figure class="crypto-flow" id="hmac-drbg-diagram">
<figcaption>HMAC_DRBG で 48 バイトを一度に生成する手順</figcaption>
<ol class="flow-steps" role="list">
<li class="flow-pair">
<div><strong>秘密の状態</strong> 初期化で得た 32 バイトずつの <code>K</code> と <code>V</code>。</div>
<div><strong>生成要求</strong> 追加入力も再シードもなしに 48 バイトを求める。</div>
</li>
<li class="flow-stage"><strong>最初のブロックを生成する</strong> <code>V₁ = HMAC(K, V)</code></li>
<li class="flow-stage"><strong>次のブロックを生成する</strong> <code>V₂ = HMAC(K, V₁)</code></li>
<li class="flow-pair">
<div><strong>出力する 48 バイトを取り出す</strong> <code>V₁</code> の全 32 バイトと <code>V₂</code> の先頭 16 バイトを連結する。</div>
<div><strong>秘密の状態を進める</strong> <code>V₂</code> の全 32 バイトを使う。
<ol>
<li>鍵を更新する。<code>K′ = HMAC(K, V₂ || 0x00)</code></li>
<li>新しい鍵で値を更新する。<code>V′ = HMAC(K′, V₂)</code></li>
</ol>
</div>
</li>
<li class="flow-stage"><strong>カウンタを進める</strong> 要求回数に 1 を加える。QuantAegis では、初期化または直近の再シードからの累積出力にも 48 バイトを加える。</li>
<li class="flow-stage flow-result"><strong>48 バイトを返す</strong> 取り出したバイト列を呼び出し側に渡し、<code>K′</code> と <code>V′</code> は次の要求に備えて内部に保持する。</li>
</ol>
</figure>

HMAC の計算は合計 4 回です。出力の生成に 2 回、生成後の K と V の更新に 1 回ずつ使います。

2 回目の HMAC に必要なのは、先ほどの出力だけでなく秘密の K です。受け取ったバイト列を見ても、それだけで生成器の続きを計算することは困難です。[HMAC のしくみ](hmac-mechanism.md)

## 状態の更新と再シードは何が違うか

更新処理は `V || 0x00 || 入力材料` を現在の K で HMAC にかけて新しい K とし、その K で V を更新します。材料があれば、区切りを `0x01` にしてもう一組の更新をします。生成後にも状態を進めるので、48 バイトの一回の要求と、32 バイト・16 バイトの二回の要求では、途中の状態更新の有無が後半の出力に効きます。

再シードでは、外から得た**新しいエントロピー**を状態に取り込みます。現在の状態を知る人には、通常の決定論的な更新だけでは将来の列も計算できるためです。QuantAegis の `HmacDrbgSha256` は初期化または直近の再シードからの累積出力が 16 KiB 以上になると次の生成要求で再シードを求めます。通常の SDK の鍵生成は OS の乱数源を使い、この生成器を明示的に扱う Rust API には初期化・生成・再シードの操作があります。[乱数生成器の使い方と制限](drbg.md)・[Rust API](../rustdoc/quantaegis_drbg/index.html)
