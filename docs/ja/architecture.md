# 構成とエンベロープ形式

プリミティブ層は鍵や署名を型で区別し、ML-KEM、ML-DSA、SLH-DSA、SHA-3 などを `no_std` で提供します。`quantaegis-drbg` は SHA-256、HMAC、HMAC_DRBG と生のノイズ源のヘルステストを提供します。ハイブリッド層はプリミティブを古典暗号と組み合わせ、SDK は方式識別子、鍵の保存形式、ポリシー、`QAEN` v1/v2 エンベロープ、および実験的な単発 IETF `HpkeBase` API（Rust では既定 OFF の `hpke` feature）を扱います。Python はこの SDK 全体を公開し、JS/WASM は個別の方式に加えてネイティブの `QAEN` v1/v2 エンベロープ（索引付き `createKeyring` ハンドル含む）・`HpkeBase`・`AgileKem`・`SecurityPolicy` を公開します。C ABI は個別の方式を生バッファで呼び出せるようにします。[言語別の対応表](api.md)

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
| 固定ヘッダ（11 バイト） | マジック `QAEN`、バージョン（`0x02`）、`flags`（`bit0 = kid`、`bit1 = stream` 予約済み）、KEM ID（`u16` BE）、AEAD ID（`u8`）、正規 `encLen`（`u16` BE） |
| 任意の鍵識別子（0 または 16 バイト） | `flags & 0x01 != 0` のときの `kid`（既定 `KidMode::Omit`、`KidMode::Derived`、または `KidMode::Explicit`） |
| KEM カプセル | `enc[encLen]`（`kem.ciphertext_len()` と一致必須） |
| コミットメントタグ（32 バイト） | `C = SHAKE256("QAEN2/commit" || ss || T, 32)`（AEAD 復号前に定時間照合） |
| 本文 | AEAD 暗号文と 16 バイトの認証タグ（AAD = `H || C || T`） |

- `P = SHA3-256("QAEN2/pk" || kem_be || raw_ek)` で受信者公開鍵を結合し、`T = SHA3-256("QAEN2/ctx" || H || P || u64_be(len(aad)) || aad)` でヘッダ・公開鍵・呼び出し元 AAD をトランスクリプト結合します。
- `KemKeyring`（および JS/WASM の `Envelope.createKeyring()`）では、`kid` 付きエンベロープに対して `(kem, kid)` で平均 O(1) 索引を行い、**最大 1 鍵のみ**試行します（未知・不一致時に線形総当たりへフォールバックしません）。`kid` 省略時および v1 では既定で方式あたり最大 64 鍵を試行します。
- 固定の `kid` 値は同一鍵宛ての暗号文の相関に利用され得るため既定は省略です（省略しても受信者匿名性の保証ではありません）。複数鍵へのコミットメント耐性保証は独立レビュー完了まで対象外とします。

## 実験的 IETF HPKE Base 単発

相手先と ciphersuite・`info`・フレーム形式を事前合意できる標準相互運用通信には、`QAEN` で包まず独立した `HpkeBase`（`RFC 9180` Base モード `0x00`・`seq = 0`・`draft-ietf-hpke-pq-05`・`draft-connolly-cfrg-xwing-kem-11`）を利用してください。

- `ML-KEM-768 / HKDF-SHA256 / AES-256-GCM`（`0x0041 / 0x0001 / 0x0002`、`Nenc = 1088`）
- `MLKEM768-X25519 / HKDF-SHA256 / AES-256-GCM`（`0x647A / 0x0001 / 0x0002`、`Nenc = 1120`）

`HpkeBase` は RFC 9180 標準の labeled key schedule を厳守して `QAEN` の ID や KDF を流用せず、Go 標準ライブラリ `crypto/hpke` との双方向相互運用テストで検証されています。秘密鍵表現の違いに注意してください：`MLKEM768-X25519` は 32 バイトのシードをそのまま扱う一方、QuantAegis の `ML-KEM-768` 秘密鍵は FIPS 203 の展開済み 2,400 バイト復号鍵であり（HPKE の `open` にはそのまま利用可能）、標準 HPKE の 64 バイト秘密シードとしては出力できません。

`QAEN` のサイズ上限について、既存の `Envelope::open` / `open_with_keyring` / `KemKeyring::open` は `v0.3.1` 互換のため v1/v2 ともに既定の 16 MiB / 1 MiB 上限を課しません。上限やバージョン・`kid` 必須条件を強制する場合は `open_auto` / `open_with_options`（JS/WASM では `openAuto` / `createKeyring().open(...)`）を使ってください。鍵更新時は先に読み込み側を配備してから書き込み側を `QAEN` v2 へ移行・ポリシー厳格化してください。[Rust のエンベロープ仕様](../rustdoc/quantaegis_sdk/envelope/index.html) · [Python の呼び出し方](python.md) · [JS/WASM の使い方](wasm.md)
