# 構成とエンベロープ形式

プリミティブ層は鍵や署名を型で区別し、ML-KEM、ML-DSA、SLH-DSA、SHA-3 などを `no_std` で提供します。`quantaegis-drbg` は SHA-256、HMAC、HMAC_DRBG と生のノイズ源のヘルステストを提供します。ハイブリッド層はプリミティブを古典暗号と組み合わせ、SDK は方式識別子、鍵の保存形式、ポリシー、`QAEN` v1/v2 単発およびストリーミングエンベロープ、実験的な単発 IETF `HpkeBase` API（Rust では既定 OFF の `hpke` feature）、および標準 RFC 準拠の CMS `AuthEnvelopedData` ML-KEM アダプタ（Rust では既定 OFF の `cms` feature）を扱います。Python はこの SDK 全体を公開し、JS/WASM は個別の方式に加えてネイティブの `QAEN` v1/v2 単発・ストリーミングエンベロープ（索引付き `createKeyring` ハンドルおよび Web Streams 含む）・`HpkeBase`・`Cms`・`AgileKem`・`SecurityPolicy` を公開します。C ABI は個別の方式を生バッファで呼び出せるようにします。[言語別の対応表](api.md)

## エンベロープ v1（凍結）を開くまで

`QAEN` は Rust SDK、Python、JS/WASM が共有する QuantAegis 固有の形式です。C ABI の公開 API は個別のプリミティブを扱います。

| 順序 | 格納するもの |
| --- | --- |
| 固定ヘッダ（10 バイト） | マジック `QAEN`、バージョン（`0x01`）、KEM ID、AEAD ID、KEM カプセル長 |
| 可変長ヘッダ | KEM のカプセル |
| 本文 | AEAD 暗号文と 16 バイトの認証タグ |

1. 送信者の `seal` は毎回カプセル化を実行し、ヘッダと共有秘密を用途専用ラベル付きの SHAKE256 に入力して 32 バイトの AEAD 鍵と 12 バイトの nonce を得ます。
2. AES-256-GCM または ChaCha20-Poly1305 で本文を暗号化します。ヘッダ全体と長さ付きの呼び出し元 AAD を認証対象に含めます。
3. 受信側の `inspect` は復号前の振り分けに使えます。ヘッダの真正性が確定するのは、対応する秘密鍵と同じ AAD で `open` が成功したときです。

## QAEN v2（鍵コミットメント・オプション制限・O(1) `kid` 索引）

`QAEN` v2（Rust・Python の `seal_v2` / `open_auto`、JS/WASM の `sealV2` / `openAuto`）は v1 の復号互換を保ちつつ、明示的な受信者公開鍵結合、32 バイトのコミットメントタグ `C`、サイズ・方式・版の上限設定（`EnvelopeOptions`、既定は平文 16 MiB・AAD 1 MiB）、および任意の 16 バイト鍵識別子（`kid`）を追加しています。

| 順序 | 格納するもの |
| --- | --- |
| 固定ヘッダ（11 バイト） | マジック `QAEN`、バージョン（`0x02`）、`flags`（`bit0 = kid`、`bit1 = stream`）、KEM ID（`u16` BE）、AEAD ID（`u8`）、正規 `encLen`（`u16` BE） |
| 任意の鍵識別子（0 または 16 バイト） | `flags & 0x01 != 0` のときの `kid`（既定 `KidMode::Omit`、`KidMode::Derived`、または `KidMode::Explicit`） |
| KEM カプセル | `enc[encLen]`（`kem.ciphertext_len()` と一致必須） |
| コミットメントタグ（32 バイト） | `C = SHAKE256("QAEN2/commit" || ss || T, 32)`（AEAD 復号前に定時間照合） |
| 本文 | AEAD 暗号文と 16 バイトの認証タグ（AAD = `H || C || T`） |

- `P = SHA3-256("QAEN2/pk" || kem_be || raw_ek)` で受信者公開鍵を結合し、`T = SHA3-256("QAEN2/ctx" || H || P || u64_be(len(aad)) || aad)` でヘッダ・公開鍵・呼び出し元 AAD をトランスクリプト結合します。
- `KemKeyring`（および JS/WASM の `Envelope.createKeyring()`）では、`kid` 付きエンベロープに対して `(kem, kid)` で平均 O(1) 索引を行い、**最大 1 鍵のみ**試行します（未知・不一致時に線形総当たりへフォールバックしません）。`kid` 省略時および v1 では既定で方式あたり最大 64 鍵を試行します。
- 固定の `kid` 値は同一鍵宛ての暗号文の相関に利用され得るため既定は省略です（省略しても受信者匿名性の保証ではありません）。複数鍵へのコミットメント耐性保証は独立レビュー完了まで対象外とします。

## QAEN v2 ストリーミング（`FLAG_STREAM = 0x02`）

全量をメモリに展開できない大容量ファイルやストリームでは、`flags |= 0x02` を立てた QAEN v2 ストリーミング形式を使います。単発 v2 と同じプレフィックス `H | C[32]`（`P`・`T`・32 バイト鍵・12 バイト基準 nonce・32 バイトコミットメントタグ `C`）に続けて、連番の認証済みレコードを並べます。

| 順序 | 格納するもの |
| --- | --- |
| プレフィックス | `H | C[32]`（`bit1 = 1` の点を除き単発 QAEN v2 と同一のヘッダおよびコミットメント導出） |
| レコード `i`（`i = 0, 1, ...`） | レコードヘッダ `R_i = i:u32 BE | final:u8 (0 または 1) | n:u32 BE`、暗号文 `ct[n]`、16 バイト認証タグ |

- 各レコードは一意な nonce `base_nonce XOR (0^8 || i_BE)` を導出し、`AAD_i = H || C || T || R_i` を認証することで、並べ替え・欠落・打ち切り・別ストリームからの差し替えを防ぎます。
- 非終端レコード（`final = 0`）は必ず `1 MiB`（`1,048,576` バイト）固定とし、必須の単一終端レコード（`final = 1`）は `0 <= n < 1 MiB` とします。総平文量は既定 `4 GiB`（`StreamOptions` でハード上限 `64 GiB` まで変更可）です。
- `finish()` が `final = 1` レコードと末尾余剰 0 バイトを確認するまでに返されるチャンクは仮出力として扱い、一時ファイルへ書き出して `finish()` 成功後に原子的に公開してください。エラー発生時はストリーム状態を即時 poison 化し、秘密鍵材料をゼロ化します。

## 実験的 IETF HPKE Base 単発

相手先と ciphersuite・`info`・フレーム形式を事前合意できる標準相互運用通信には、`QAEN` で包まず独立した `HpkeBase`（`RFC 9180` Base モード `0x00`・`seq = 0`・`draft-ietf-hpke-pq-05`・`draft-connolly-cfrg-xwing-kem-11`）を利用してください。

- `ML-KEM-768 / HKDF-SHA256 / AES-256-GCM`（`0x0041 / 0x0001 / 0x0002`、`Nenc = 1088`）
- `MLKEM768-X25519 / HKDF-SHA256 / AES-256-GCM`（`0x647A / 0x0001 / 0x0002`、`Nenc = 1120`）

`HpkeBase` は RFC 9180 標準の labeled key schedule を厳守して `QAEN` の ID や KDF を流用せず、Go 標準ライブラリ `crypto/hpke` との双方向相互運用テストで検証されています。秘密鍵表現の違いに注意してください：`MLKEM768-X25519` は 32 バイトのシードをそのまま扱う一方、QuantAegis の `ML-KEM-768` 秘密鍵は FIPS 203 の展開済み 2,400 バイト復号鍵であり（HPKE の `open` にはそのまま利用可能）、標準 HPKE の 64 バイト秘密シードとしては出力できません。

## 標準 CMS `AuthEnvelopedData`（`RFC 9629` / `RFC 9936`）

発行済み RFC のみで複数受信者向けの PKI/CMS ファイルを交換する場合は、`CmsAuthEnvelopedData`（Rust のオプトイン `cms` feature および Python、JS/WASM では `qa.Cms`）を利用してください。

- `ContentInfo(AuthEnvelopedData)`（`RFC 5083` / `RFC 5084`、DER 正規ソート済み `SET OF RecipientInfo`、任意 `authAttrs` AAD）と `OtherRecipientInfo [4]`（`id-ori-kem`）・`KEMRecipientInfo`（`RFC 9629` / `RFC 9936`）を実装しています。
- `ML-KEM-512` / `ML-KEM-768` / `ML-KEM-1024`、`HKDF-SHA256`、Pure-Rust 定数時間 RFC 3394 `AES-128-KW` / `AES-256-KW`、`AES-128-GCM` / `AES-256-GCM`、`SubjectKeyIdentifier`・`IssuerAndSerialNumber`、任意 `ukm`、正規 DER および `-----BEGIN CMS-----` PEM（`RFC 7468`）に対応します。
- KEM と共通鍵強度の両方に `SecurityPolicy` を強制（`CryptrecCategory3Plus` では 128 ビット共通鍵を拒否）し、`CmsOptions` で確保前サイズ上限を検証します。公式 RFC 9936 Appendix C テストベクタおよび OpenSSL 3.6+/4.x `openssl cms` との双方向ライブ相互運用で検証済みです。

`QAEN` のサイズ上限について、既存の `Envelope::open` / `open_with_keyring` / `KemKeyring::open` は `v0.3.1` 互換のため v1/v2 ともに既定の 16 MiB / 1 MiB 上限を課しません。上限やバージョン・`kid` 必須条件を強制する場合は `open_auto` / `open_with_options`（JS/WASM では `openAuto` / `createKeyring().open(...)`）を使ってください。鍵更新時は先に読み込み側を配備してから書き込み側を `QAEN` v2 へ移行・ポリシー厳格化してください。[Rust のエンベロープ仕様](../rustdoc/quantaegis_sdk/envelope/index.html) · [Python の呼び出し方](python.md) · [JS/WASM の使い方](wasm.md)
