# SHA-3 は大きなファイルをどう一定長に要約するのか

配布元の署名で確認したダイジェストと、手元のファイルを読みながら計算した値を比べたい。SHA3-256 ならファイルが 1 バイトでも 1 GB でも、最後に比較するのは 32 バイトです。公開の計算法なので誰でも再計算でき、同じ要約を持つ別のファイルを狙って作るのは困難だと考えられています。[ハッシュの使い方](sha3.md)

<figure class="crypto-flow" id="sha3-diagram">
<figcaption>SHA3-256：140 バイトの入力を吸収する</figcaption>
<ol class="flow-steps" role="list">
<li class="flow-stage"><strong>ゼロ状態から開始</strong>Keccak-f[1600] の状態は 200 バイト。rate（入出力領域）は 136 バイト、capacity（内部混合領域）は 64 バイト。
<svg class="byte-map" viewBox="0 0 200 1" preserveAspectRatio="none" aria-hidden="true"><rect x="0" width="136" height="1"/><rect x="136" width="64" height="1"/></svg></li>
<li class="flow-stage"><strong>第 1 ブロックを吸収</strong>入力の 0〜135 バイト目を rate に XOR し、状態全体を置換する。</li>
<li class="flow-stage"><strong>第 2 ブロックを吸収</strong>残り 4 バイトに SHA-3 の方式識別ビットと末尾パディングを付ける。rate ブロックを状態に XOR し、もう一度置換する。</li>
<li class="flow-stage"><strong>ダイジェストを読む</strong>rate から 32 バイトを読み出す。これが SHA3-256 の出力。capacity を直接読むことはない。</li>
</ol>
</figure>

## スポンジが「吸う」とはどんな計算か

Keccak の設計では、固定長の内部状態を用意し、その一部から入力を受け取り、全体を繰り返し混ぜます。入力を吸収し、最後に出力を絞り出す様子から「スポンジ構造」と呼びます。SHA3-256 の状態は 200 バイトで、136 バイトが入出力に使う部分（rate）、残る 64 バイトが直接読み書きしない部分（capacity）です。[FIPS 202 §§3–6](https://doi.org/10.6028/NIST.FIPS.202)

たとえば 140 バイトのファイルなら、最初の 136 バイトをゼロ状態の rate 部分に XOR し、状態全体を混ぜます。残り 4 バイトには SHA-3 を識別するビットと終端の詰め物を加え、もう一度 XOR して混ぜます。最後の状態から先頭 32 バイトを読み出したものがダイジェストです。読み込みを 70 バイトずつ二回に分けても、同じ順に吸収し、終端を一度だけ付ければ同じ値になります。

## 何を「混ぜる」のか

置換 Keccak-f[1600] は 64 ビットの語 25 個を 5 行 5 列に並べ、24 ラウンド更新します。各ラウンドで列ごとに XOR を取り、その結果を隣接する列に反映し、各語を回転して位置を入れ替え、行内で隣の語を使った非線形演算を行い、ラウンド定数を XOR します。rate の一部に入った変化が、直接は見えない capacity にも広がります。

SHA3-512 も同じ置換を使います。rate は 72 バイト、capacity は 128 バイトで、出力は 64 バイトです。つまり SHA3-512 と SHA3-256 では、最初のブロックから吸収の区切りが違います。QuantAegis では ML-KEM が両方を使用します。[Rust の SHA-3 API](../rustdoc/quantaegis_sha3/index.html)・[出力の長さを選べる SHAKE](shake-mechanism.md)
