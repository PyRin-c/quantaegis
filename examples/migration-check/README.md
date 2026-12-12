# Rehearse a policy change offline

[日本語](README.ja.md) · [Usage JSON v1](USAGE.md) · [Vault format](../rust-vault-cli/README.md) · [SDK policies](../../crates/quantaegis-sdk/src/policy.rs) · [Security status](../../SECURITY.md)

Use disposable synthetic data only. This standalone Rust 1.88+ example compares two `SecurityPolicy` settings on the **same original bytes**. It uses this checkout's SDK. It never reseals, signs user input, modifies records, writes plaintext or discovers keys. No network access or service is needed at runtime.

## Try it

From this directory, build once with the locked dependencies. The following runs work offline after those dependencies are available.

```sh
cargo build --locked -j 1 --target-dir ../../target
../../target/debug/migration-check cryptrec_category3_plus hybrid_required demo
../../target/debug/migration-check cryptrec_category3_plus hybrid_required demo --usage
```

Both demo runs intentionally exit **1**. Fresh SDK keys and ciphertexts stay in memory. The counts are reproducible.

| Demo record | Current read | Candidate read |
| --- | --- | --- |
| ML-KEM-768 vault, AES-256-GCM | Pass | KEM refused, inner verification blocked |
| X-Wing vault, AES-256-GCM | Pass | Pass |
| X-Wing, ChaCha20-Poly1305, detached ML-DSA-65 | Pass | Signature algorithm refused, open blocked |

Expect `records=3 lost_reads=2 read_became_unknown=0 incomplete_pairs=2`. Switching both arguments to `cryptrec_category3_plus` gives exit 0. Use `--usage` for **only** the [aggregate UTF-8 JSON](USAGE.md) on stdout. Record the exit code even when a JSON document is produced. Use a fresh destination for any shell redirection.

### Save UTF-8 in Windows PowerShell 5.1

PowerShell 5.1 can turn native output redirected with `>` into UTF-16LE. Run this example in the same directory to save the original UTF-8 bytes exclusively. `$cliExit` keeps the CLI result (1 for this demo). An existing file or a write error gives 3. Discard any partial output on error.

```powershell
python -c "import subprocess, sys
p = subprocess.run(['../../target/debug/migration-check', 'cryptrec_category3_plus', 'hybrid_required', 'demo', '--usage'], stdout=subprocess.PIPE)
if p.returncode in (0, 1, 2):
    try:
        with open('demo-usage.json', 'xb') as f:
            f.write(p.stdout)
    except OSError:
        sys.exit(3)
sys.exit(p.returncode)"
$cliExit = $LASTEXITCODE
```

## Check a batch

```text
migration-check CURRENT CANDIDATE MODE [--recipient FILE] [--trusted FILE] [--usage]
```

Each policy is one of `permissive`, `nist_post_2030`, `cryptrec_category3_plus` or `hybrid_required`. Explicitly select the format and expected AAD from trusted application state. Each batch uses one format, recipient and verifier. Keep batches with different trust requirements separate. Never let a sender choose the mode, trusted key or expected ID.

| Mode | One stdin line | Required steps for a successful read |
| --- | --- | --- |
| `vault` | `ID_HEX QAEN_HEX` | Open with the expected 1–255 byte UTF-8 ID as AAD. Verify the original canonical inner frame and matching ID with the pinned composite key. |
| `signed` | `AAD_HEX QAEN_HEX QADS_HEX` | Verify the SDK wire signature over the **exact envelope bytes** with context `quantaegis-migration-envelope-v1`. Only then open with the supplied AAD. Missing or invalid signatures block opening. |
| `qaen` | `AAD_HEX QAEN_HEX` | Authenticate and decrypt bare QAEN v1. There is no signature check. Never use as a fallback for either signed mode. |

The vault reader accepts the old ML-KEM-768 migration source and X-Wing with either SDK AEAD. It compares SDK policy eligibility for those sources. The [original vault CLI](../rust-vault-cli/src/main.rs) still restricts normal `open` to X-Wing. Its [unchanged inner verifier](../rust-vault-cli/src/frame.rs) enforces `HybridRequired` in addition to the selected policy. The inner signature covers version, ID and plaintext. It does not bind an intended recipient. The detached example covers the envelope, with external AAD checked at open. Neither signature establishes freshness, legal identity or replay protection. Anyone with a recipient public key can seal an envelope.

Use ASCII hex pairs with a single space between fields, LF or CRLF, and `-` for zero bytes. The last newline is optional. A lone CR, even at EOF, aborts the batch with exit 3 and empty stdout. Omitting the last field in `signed` is a missing signature. Invalid syntax aborts the batch. A valid hex field containing a damaged envelope is counted and the next record is evaluated.

| Resource | Limit |
| --- | ---: |
| Records | 256 |
| Entire encoded stdin including line endings | 16 MiB |
| Encoded line including line ending | 2,220,000 bytes |
| Decoded AAD or ID | 255 bytes |
| Decoded envelope | 1,053,815 bytes, with the original tighter vault limits in vault mode |
| Decoded detached signature | 50,000 bytes |
| Each local test key | 4,096 bytes |

For a header-only inventory, pipe the archived SDK test vector without a recipient. This intentionally exits 2 and reports `declared` with no verified algorithm.

```sh
python -c "from pathlib import Path; print(b'quantaegis-fuzz-aad'.hex(), Path('../../crates/quantaegis-sdk/tests/fixtures/envelope_v1/corpus/aes-256-gcm.bin').read_bytes().hex())" | ../../target/debug/migration-check cryptrec_category3_plus hybrid_required qaen --usage
```

For actual SDK checks supply only explicitly pinned **local test files** under a trusted private directory, with no untrusted writers. `--recipient` reads one QASK wire key and `--trusted` reads one QAVK wire verifier (signed modes only). An omitted key gives an unknown result when required. An unreadable, empty or oversized file is a setup error. No key bytes belong in command arguments or stdin. The CLI has no key search, signing-key input, key export or data output. The Rust reader processes one record at a time and wraps secret file buffers and opened payloads in `Zeroizing`. This does not guarantee erasure of every temporary copy or secure file deletion. [Test fixtures and exact CLI invocations](tests/interop.py) use short-lived synthetic files.

### When checks overlap

For `qaen`, and for `signed` after successful verification, the reader parses the header and checks the envelope KEM policy before importing the recipient key under that policy. SDK `Envelope::open` checks algorithm agreement before the KEM ciphertext length. For example, an ML-KEM-768 packet declaring 1,087 bytes with the rest of the packet intact gives `Malformed` with a matching key under `cryptrec_category3_plus`, but `Policy` under `hybrid_required`. If the key is omitted, the CLI checks the declared length after the envelope policy and returns `MissingRecipient` only for structurally plausible input. Vault first checks its supported KEM, expected ID and size cap.

An unsupported QASK or QAVK algorithm or wire version gives `Unsupported` (unknown). If import detects damage to a known key, including an invalid length, the result is `InvalidKey` (reject). These outcomes apply at the step requiring that key. A successful outer signature remains verified even when the recipient key cannot be imported. See [usage evidence for failures](USAGE.md#failure-examples).

## Interpret the result

Each operation has pass, reject and unknown counts with fixed reason classes. `create_kem` and `create_signature` ask the SDK's `validate_kem` and `validate_signature` about the observed or required algorithms for **new** operations. Unauthenticated headers can inform those checks. They do not prove readability. The SDK has no separate AEAD policy validator.

`open` and `verify` concern the existing record. `read` combines required steps in format order. `Blocked` means a prerequisite failed or could not be checked. `Authentication` can mean a wrong key, wrong AAD or damaged data. `Unsupported` is unknown. `NoSignature` is unknown for the verification step and is expected for bare QAEN. The report counts a lost read only for pass → reject, and counts pass → unknown separately. An already broken record cannot inflate the lost-read count.

| Exit | Meaning |
| --- | --- |
| 0 | All required reads succeeded under both profiles |
| 1 | At least one pass → reject, including mixed batches |
| 2 | Other incomplete pairs, including existing failures and unknown results |
| 3 | Arguments, empty input, syntax, size, setup or I/O error. Discard output. |

## Reproduce CI

From the repository root, use Rust with rustfmt, Clippy and the `wasm32-unknown-unknown` target, CPython 3.13 and Node 24. Use `CARGO_NET_OFFLINE=true` with a populated cache.

```sh
python -B examples/migration-check/verify.py
```

The [dedicated workflow](../../.github/workflows/migration-check.yml) runs the same command. It checks formatting, Clippy, Rust tests, and the CLI against the local Python extension and Wasm module with one build job and serialized tests. Only the checkout SDK and existing locked dependencies are used. The [test driver](tests/interop.py) creates fresh synthetic records and also exercises both archived QAEN v1 AEAD fixtures. It checks both output modes, input immutability, negative cases and the [CBOM sample](tests/usage-v1.json).

The test peers use known synthetic messages. Rust and Python verify policy-aware agile signatures. Wasm checks raw signatures and policy-aware envelopes. Its QAVK wire parsing and signature policy results are **unverified** because those APIs are unavailable. The tests explicitly skip the three malformed or unsupported QAVK inputs under both policies and the ML-DSA-65 refusal under `hybrid_required`.

| Input | Rust SDK | Python | Wasm recipient or envelope |
| --- | --- | --- | --- |
| Unknown key algorithm | `UnsupportedAlgorithm` | `UnsupportedAlgorithmError` | `-12` |
| Unknown key version | `UnsupportedVersion` | `InvalidKeyError` | `-13` |
| Truncated known key | `InvalidLength` | `InvalidKeyError` | `-2` |
| Wrong KEM ciphertext length | `InvalidLength` | `DecryptionError` | `-2` |
| Authentication failure | `AuthenticationFailed` | `DecryptionError` | `-14` |
| Forbidden KEM | `PolicyViolation` | `PolicyViolationError` | `-11` |

Python's `DecryptionError` alone cannot identify a failed tag. The workflow also checks this standalone lockfile with the repository's `deny.toml`. Dependabot tracks it weekly.
