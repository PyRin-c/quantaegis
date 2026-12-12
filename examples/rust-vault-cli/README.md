# Rust vault CLI for signed small files

[日本語](README.ja.md) · [Examples guide](https://pyrin-c.github.io/quantaegis/en/examples.html)

Try sign-then-encrypt, verify-before-write and an explicit migration with **disposable test data only**. This standalone Rust 1.88+ package uses the published `quantaegis-sdk = "=0.2.0"`. Run from this directory with a private temporary directory on a local filesystem.

```sh
cargo run --locked -- demo
cargo test --locked --all-targets
cargo test --locked --test cli migrate_preserves_every_signed_byte_and_legacy_is_input_only
```

`demo` generates fresh keys with the SDK's OS RNG, seals a synthetic record, prints its unauthenticated header, verifies the recovered bytes and removes the temporary directory. The migration test creates a signed legacy fixture, runs the executable, checks that normal opening rejects the old envelope and compares the decrypted frames byte for byte. No key files or ciphertext fixtures ship with this example.

## Command contract

```text
rust-vault-cli seal ID INPUT XWING_PUBLIC SIGNING_SECRET OUTPUT
rust-vault-cli open ID INPUT XWING_SECRET TRUSTED_VERIFYING_KEY OUTPUT
rust-vault-cli migrate ID INPUT MLKEM768_SECRET TRUSTED_VERIFYING_KEY XWING_PUBLIC OUTPUT
rust-vault-cli inspect INPUT
```

All arguments after the ID are file paths. Use the SDK's binary key formats (`to_wire_bytes()` for public keys, `expose_wire_bytes()` for secrets). See [demo](src/main.rs) and [the tests](tests/cli.rs) for disposable key generation and calls. Keep the recipient public key and the sender's pinned verifying key in trusted storage separate from the envelope. Never supply a verifying key selected by the sender or read from the input. The key files contain unencrypted material. Real deployments need separate key management, access control, recovery and rotation.

Supply the **expected immutable logical record ID** from trusted external state, e.g. `record-7`. The exact 1–255 UTF-8 bytes serve as both signed data and external AEAD associated data (AAD). QAEN does not store the external AAD. The ID inside the encrypted frame cannot supply it for decryption. Avoid paths, timestamps and normalization. Choose a non-sensitive ID because command lines may be visible. A valid older record for the same ID still verifies. Detecting rollback requires separate trusted freshness state, such as an authenticated current revision per record.

- `seal` signs the version, ID and plaintext with `MlDsa65Ed25519` under context `quantaegis-vault-cli-v1`, then seals the frame as QAEN v1 with X-Wing, AES-256-GCM and `HybridRequired`.
- `open` requires X-Wing and `HybridRequired`. Anyone with the recipient public key can seal a new envelope. After `Envelope::open` authenticates the envelope and AAD, the CLI checks the canonical frame, expected ID and inner signature with the trusted key. Only then can it create output.
- `migrate` alone accepts QAEN v1 with ML-KEM-768 and the same signed frame as input. It restricts `CryptrecCategory3Plus` to this source, verifies under `HybridRequired` and seals the **original verified bytes** for the new X-Wing recipient. No re-signing or unsigned fallback is available. The source remains intact.
- `inspect` prints **unauthenticated** version, KEM, AEAD and `kem_ct_len` for inventory. Even a corrupted ciphertext can yield a plausible report. Never select trust, policy or migration from this output.

With their respective required KEMs, `open` and `migrate` accept both AEADs supported by SDK 0.2.0 (AES-256-GCM and ChaCha20-Poly1305). `seal` and `migrate` always produce AES-256-GCM envelopes.

The inner signature authenticates the version, ID and plaintext. It does **not** establish the signer's intended recipient. A recipient can decrypt the record and re-encrypt the same signed frame for someone else under the same ID. The original signature will still verify.

## Encoding and limits

Each `field(x)` is a four-byte unsigned big-endian byte length followed by exactly `x`. The signature uses the SDK's RFC 10073 composite algorithm with the context above.

```text
message = field([0x01]) || field(ID) || field(plaintext)
frame   = message || field(raw_signature(message))
```

| Input | Maximum bytes |
| --- | ---: |
| Plaintext (empty allowed) | 1,048,576 |
| Signed frame, including 17 fixed bytes, ID and 3,373 signature bytes | 1,052,221 |
| X-Wing envelope or inspect input (10 + 1,120 + frame + 16) | 1,053,367 |
| ML-KEM-768 migration input (10 + 1,088 + frame + 16) | 1,053,335 |
| Each key file | 4,096 |

Reads probe one byte past the relevant cap. The parser checks the decrypted frame and plaintext limits independently and rejects trailing data. The SDK processes one whole file in memory. Large or streamed backups are outside this example.

## File publication and failure

Use a private directory under trusted parents, free of untrusted writers and temporary-file cleaners. On success the CLI publishes a fully written file without replacing an existing path. It creates an exclusive temporary file beside the destination, writes it and calls `sync_all`.

- Unix uses mode `0600` subject to umask, then a hard link and removal of the temporary name. The filesystem must support hard links.
- Windows denies sharing from creation. Before writing, the CLI installs and verifies a protected DACL whose sole allow entry grants access to the process user. An elevated session can create the file with the built-in Administrators group as its owner. Windows implicitly lets the owner read the security descriptor (`READ_CONTROL`) and modify the DACL (`WRITE_DAC`). Use a filesystem with persistent ACLs such as NTFS. The locked `tempfile` implementation of `persist_noclobber` uses [MoveFileExW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw) without replacement.

Failures exit nonzero. A wrong key, invalid signature or wrong ID produces no output file. Write and conflict errors trigger temporary-file cleanup. If unlinking the temporary name fails after a successful hard link, the complete output can already exist. A crash may leave temporary files. This example provides neither crash-durable directory updates nor secure deletion.

## Repository checks

Run from the repository root with Python 3.11+, Rust, rustfmt, Clippy and cargo-deny.

```sh
python .github/scripts/verify-rust-vault.py
python -B .github/scripts/test-verify-rust-vault.py
cargo deny --manifest-path examples/rust-vault-cli/Cargo.toml --all-features --locked --config ./deny.toml check
```

The script checks the registry SDK and `Cargo.lock`, then copies the sources and tests into a temporary workspace with an absolute checkout SDK path and the separate [CI lock](ci/Cargo.lock). It verifies `cargo metadata --locked` before formatting checks, Clippy, tests and the demo in both workspaces. The example has its own dependency monitoring and stays outside the root workspace, SBOM, third-party notices and Python sdist.

Normal verification compares the public lock's SHA-256 fingerprint with the one recorded in `ci/Cargo.lock` at refresh time, ignoring line-ending differences. It fails if the fingerprint is missing or stale. Both lockfiles are read-only during this check, and Cargo validates each dependency graph independently. This permits the checkout SDK to use local crates and different dependency versions.

After reviewing a dependency update, including a lockfile-only Dependabot PR, regenerate the CI lock from the public lock, review the diff and rerun normal verification. Commit the refreshed CI lock in the same PR.

```sh
python .github/scripts/verify-rust-vault.py --refresh-lock
git diff -- examples/rust-vault-cli/ci/Cargo.lock
python .github/scripts/verify-rust-vault.py
```
