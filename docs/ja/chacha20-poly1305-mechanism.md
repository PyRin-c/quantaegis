# ChaCha20-Poly1305 は足し算と回転でどう通信を守るのか

短いメッセージでも長い添付ファイルでも、送信者と受信者が同じ秘密のバイト列を作れれば、本文に重ねて暗号化し、もう一度重ねて復号できます。ChaCha20 はこの列を汎用 CPU が得意な整数演算で作ります。Poly1305 は、届いた暗号文と公開の追加データが送信時の組のままかを確認するタグを作ります。[RFC 8439](https://www.rfc-editor.org/rfc/rfc8439.html)

<figure class="crypto-flow" id="chacha20-poly1305-diagram">
<figcaption>ChaCha20-Poly1305 で 65 バイトの本文を守る</figcaption>
<ol class="flow-steps" role="list">
<li class="flow-stage"><strong>双方が使う入力</strong> 送信者と受信者は秘密の鍵を共有する。鍵ごとに一意の 96 ビットの nonce と AAD は公開情報で、双方がプロトコルに従って得る。</li>
<li class="flow-pair">
<div><strong>送信者が本文を暗号化</strong> 先頭 64 バイトに ChaCha20 のブロック番号 1 の出力を、最後の 1 バイトに番号 2 の出力の先頭を XOR し、暗号文 <code>C</code> を作る。</div>
<div><strong>送信者が一回限りの鍵を導出</strong> ChaCha20 のブロック番号 0 の先頭 32 バイトを、16 バイトずつリトルエンディアンの整数 <code>r</code> と <code>s</code> として読む。<code>r</code> の所定のビットを 0 にしてクランプする。</div>
</li>
<li class="flow-stage"><strong>送信者がタグを作成</strong> 所定の形式に整えた AAD と <code>C</code> に、一回限りの鍵で Poly1305 を計算する。</li>
<li class="flow-stage"><strong>受信者へ</strong> 送信者が <code>C</code> とタグを送る。</li>
<li class="flow-stage"><strong>受信者がタグを照合</strong> 番号 0 のブロックから一回限りの鍵を再現する。AAD と <code>C</code> からタグを計算し直し、届いたタグと定数時間で照合する。</li>
<li class="flow-pair">
<div><strong>タグが一致</strong> 番号 1 から鍵ストリームを再現する。<code>C</code> と XOR して本文を返す。</div>
<div><strong>タグが不一致</strong> 認証エラーを返す。</div>
</li>
</ol>
</figure>

## 同じ本文の二つのブロックが違う暗号文になる理由

ChaCha20 は 16 個の 32 ビット語を 4 行 4 列に並べます。中身は定数、256 ビットの鍵、ブロック番号、96 ビットの nonce です。四つの語ずつ、足し算（桁あふれは捨てる）、XOR、ビット回転を繰り返して混ぜます。回転では一方の端から出たビットが反対側に戻ります。列方向と対角方向を交互に計 20 ラウンド処理し、初期値を語ごとに足して 64 バイトを取り出します。

たとえば 65 バイトの本文なら、先頭 64 バイトにブロック番号 1 の出力、最後の 1 バイトに番号 2 の出力の先頭を XOR します。受信者も同じ鍵・nonce・番号で同じ列を作れます。番号 0 の出力の先頭 32 バイトは、そのパケット専用の Poly1305 鍵として使います。[RFC 8439 §§2.3–2.6](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.3)

## Poly1305 が数えているもの

認証対象は、AAD、16 バイト境界までの詰め物、暗号文、その詰め物、そして AAD と暗号文の元のバイト長です。この AEAD では、認証対象をすべて 16 バイトのブロックとして処理します。各ブロックをリトルエンディアンの整数として読み、その値に 2¹²⁸ を足したものを n とします。累積値を 0 から始め、秘密の係数 r を使って `累積値 ← (累積値 + n) × r mod (2¹³⁰ − 5)` と更新します。たとえば 2 ブロックなら、最初の値には r が 2 回、次の値には 1 回掛かり、順序も結果に効きます。

実際には r の所定のビットをマスクし、最後に鍵のもう半分 s を足して下位 128 ビットをタグにします。受信側は同じ計算でタグを照合します。同じ鍵で nonce を再使用すると本文用の列に加え、一回限りのはずの r と s まで再使用します。SDK では `aead="chacha20-poly1305"` を指定して、鍵と nonce の導出を含むエンベロープを作れます。[認証暗号の API 例](aead.md)・[RFC 8439 §2.8](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8)
