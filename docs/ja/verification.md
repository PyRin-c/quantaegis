# テストと監査状況

方式を採用する際は、仕様との一致、他実装との互換性、秘密値の扱いをそれぞれ確認します。現在の成熟度、第三者監査の状況、CI・週次・手動検証の適用範囲はセキュリティ方針で管理しています。[SECURITY.md](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#maturity--production-readiness-status)

| 確認したいこと | リポジトリ内の証拠 |
| --- | --- |
| 既知の入力で規格どおりの出力を返すか | NIST ACVP とハイブリッド方式の既知解テスト。由来と固定したリビジョンは[ベクタの来歴](https://github.com/PyRin-c/quantaegis/blob/main/tests/vectors/PROVENANCE.md) |
| 不正な鍵・署名や境界値をどう扱うか | Wycheproof のケース、各バインディングの例外・エラー検証、パーサーのファジング。[テストの構成](https://github.com/PyRin-c/quantaegis/blob/main/.github/workflows/ci.yml) |
| 他の実装と鍵や署名を交換できるか | Go では ML-KEM-768 / 1024、ML-DSA-44 / 65 / 87、および双方向 `HpkeBase`（`crypto/hpke`）を検証します。OpenSSL・RustCrypto では ML-KEM と ML-DSA の全パラメータセットで SPKI／PKCS#8 の DER・PEM を交換します。OpenSSL では SLH-DSA-SHAKE に加え、OpenSSL 3.6+/4.x で双方向 RFC 9629 / RFC 9936 CMS `AuthEnvelopedData`（CI では公式 RFC 9936 Appendix C ベクタも常時実行）を、RustCrypto では X-Wing の生鍵とカプセルも検証します。[相互運用テストの範囲と実行方法](https://github.com/PyRin-c/quantaegis/tree/main/tests/interop) |
| 秘密値による処理時間の差が見つかるか | [CI での対象経路のアセンブリ検査](https://github.com/PyRin-c/quantaegis/blob/main/.github/workflows/ci.yml)と[週次の dudect・ctgrind](https://github.com/PyRin-c/quantaegis/blob/main/.github/workflows/nightly-security.yml) |
| リリース LTO 後も呼出側のゼロ化が残っているか | `xtask asm-audit` が 4 ターゲットで `quantaegis-core` の `zeroize_*` ストアに加えてリンク前クロス・クレート Fat-LTO の呼出側残存（2 つの `#![no_std]` プローブの全出口経路検査、`quantaegis-ffi` / `quantaegis-wasm` の到達性と復号時の呼び出し長引数検査）を CI で検証し、Wasm では線形メモリ 0 バイト残留テストも実施します。[検証範囲と限界](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#evidence-for-the-current-stage) |

ローカルでは `cargo test --locked` で通常の Rust テストを、`cargo test --locked --release -- --ignored` で時間のかかるベクタ検証を実行できます。テストの合格は対象ケースで観測した結果です。認証と独立監査の進捗はセキュリティ方針で確認できます。[FIPS 140-3 の認証状況](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#fips-140-3-validation-status-three-tier-distinction)・[独立監査の状況](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#maturity--production-readiness-status)
