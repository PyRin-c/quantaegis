# QuantAegis usage JSON v1

This is the normative contract between `migration-check --usage` and a CBOM importer. [Compatible fixture](tests/usage-v1.json) · [English guide](README.md) · [日本語ガイド](README.ja.md)

```json
{"schema":"quantaegis-usage-v1","observations":[{"profile":"candidate","role":"kem","algorithm":"ML-KEM-768","evidence":"verified","decision":"allow","count":1}]}
```

## Encoding and validation

One UTF-8 JSON object without a BOM, at most 1,048,576 bytes including whitespace. Preserve the original bytes when saving [from PowerShell 5.1](README.md#save-utf-8-in-windows-powershell-51). Its only members are `schema` (the exact string `quantaegis-usage-v1`) and `observations` (an array of at most 4,096 groups). Reject duplicate object members, unexpected or missing members, invalid types, out-of-range counts and duplicate groups. Member and group order have no meaning. Each group has exactly these six members.

| Member | Values |
| --- | --- |
| `profile` | `current`, `candidate` |
| `role` | `kem`, `aead`, `signature` |
| `algorithm` | Exact case-sensitive name for the role below, or `unknown` |
| `evidence` | `verified`, `declared`, `failed`, `unverified`, `absent` |
| `decision` | `allow`, `reject`, `unknown` |
| `count` | JSON integer from 1 through 4,294,967,295. Strings, booleans and fractional or exponent notation are invalid. |

The first five values form the group key. Combine identical keys before export. Encode missing or unrecognized algorithms as `unknown` at the producer. Never pass through a sender's label. Consumers reject names outside the role's allowlist.

| Role | Recognized names from the [SDK](../../crates/quantaegis-sdk/src/algorithm.rs) |
| --- | --- |
| `kem` | `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`, `X-Wing` |
| `aead` | `AES-256-GCM`, `ChaCha20-Poly1305` |
| `signature` | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `MLDSA65-Ed25519-SHA512`, `SLH-DSA-SHAKE-128s`, `SLH-DSA-SHAKE-128f`, `SLH-DSA-SHAKE-192s`, `SLH-DSA-SHAKE-192f`, `SLH-DSA-SHAKE-256s`, `SLH-DSA-SHAKE-256f` |

## Interpretation

- `verified` requires a recognized algorithm and a successful SDK cryptographic operation for this profile. A successful authenticated open confirms KEM and AEAD jointly. Only successful signature verification confirms a signature.
- `declared` is a claim from a parsed header alone. `failed` indicates failed processing or verification. An authentication failure cannot identify which component caused it. `unverified` indicates insufficient evidence, including skipped verification. `absent` indicates a missing value, encoded with `unknown` as the algorithm. Vault has no outer signature header. Its inner signature algorithm is reported only after successful verification.
- `allow` requires `verified` **and** policy permission. `reject` indicates an explicit refusal or failure, including a missing required signature. Otherwise use `unknown`. A KEM policy refusal leaves the AEAD undecided. A successful open can coexist with an invalid mandatory inner signature.
- Evaluate each role and profile separately. The sample describes just one group. The CLI emits one observation per role per profile per record before grouping. Never sum across roles or profiles to infer record counts, complete successes or lost reads. The human report compares the paired outcomes before aggregation.
- No paths, IDs, user names, keys, plaintext, ciphertext, free text, diagnostics or prospective policy checks belong here. The JSON is an unauthenticated observation summary. Validate it before import and protect it as inventory metadata.

## Failure examples

For `signed` with parseable headers, names come from the envelope and QADS. No local key identifier or key algorithm is exported. Each cell below is `evidence/decision`. Each record contributes once per role for each profile.

| First problem | KEM | AEAD | Signature | Human read |
| --- | --- | --- | --- | --- |
| Unsupported QAVK algorithm or version | declared/unknown | declared/unknown | declared/unknown | Unknown |
| Known QAVK fails key import | declared/unknown | declared/unknown | declared/reject | Reject |
| Missing mandatory QADS (signature algorithm unknown) | declared/unknown | declared/unknown | absent/reject | Reject |
| Unsupported QASK algorithm or version after signature success | declared/unknown | declared/unknown | verified/allow | Unknown |
| Known QASK fails key import or KEM policy refuses after signature success | declared/reject | declared/unknown | verified/allow | Reject |
| Invalid KEM length reached after signature, policy and key checks | failed/reject | declared/unknown | verified/allow | Reject |

For bare QAEN, the signature is always `unknown` with `absent/unknown`. If a KEM policy refuses the packet before the length check, the KEM remains `declared/reject`. The CLI counts pass → reject as `lost_reads` and pass → unknown as `read_became_unknown` before grouping.

## 日本語での読み方

上記の表が v1 の正本です。UTF-8 で 1 MiB、最大 4,096 グループです。同じ 5 項目を重複させず、件数を整数でまとめます。未認識や値なしの方式名は出力側で `unknown` にします。`verified` はそのプロファイルで SDK の暗号処理が成功した場合だけ、`allow` はそれに加えてポリシーが許可した場合だけです。ヘッダーの自己申告や未検証・欠落を成功に含めません。復号できても内側の署名検証が失敗する場合があります。役割やプロファイルをまたいで足し合わせず、元の件数や移行時の失敗件数は人向けの表示を確認してください。

JSON は BOM なしで保存します。上の異常例では、方式名は QAEN と外側の署名から取得します。鍵方式や版が未対応なら該当処理は不明、既知の鍵の破損なら拒否です。外側署名に成功していれば後続の復号が拒否されても署名は `verified/allow` のままです。KEM のポリシー拒否は `declared/reject`、長さ検査まで進んで失敗した場合は `failed/reject` です。いずれも AEAD は `declared/unknown` です。
