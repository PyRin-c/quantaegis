# Migrate from classical to post-quantum cryptography

We built QuantAegis to help existing systems move away from quantum-vulnerable public-key cryptography in stages while keeping data available. This guide takes stored records whose data keys are protected by RSA and moves them to X-Wing.

During the transition, **use your existing cryptography library to read the old format and QuantAegis to read the new one**. The SDK creates and opens QuantAegis `QAEN` v1/v2 envelopes (including streaming v2 for large payloads). Your application handles the original reader, format selection, and replacement of stored records. [Envelope format](architecture.md)

## Decide what to migrate

Inventory the algorithms and keys used for stored data, network traffic, and signatures. Record how long the data must remain protected, who manages the keys, and how backups are restored. You can run the standalone [`tools/migrate/`](https://github.com/PyRin-c/quantaegis/blob/main/tools/migrate/README.md) CLI (`cert-check`, `tls-probe`, `scan`) to audit X.509/TLS chains and repositories and export CycloneDX 1.7 CBOM or SARIF 2.1.0 reports before planning the cutover. [NIST NCCoE migration guidance](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc) · [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)

| Current setup | What to change |
| --- | --- |
| RSA-OAEP wraps data keys and AES-GCM encrypts the payload | This example decrypts the payload with the existing reader, then stores it in an X-Wing envelope with a fresh key. AES-256-GCM can still protect the payload |
| AES-256-GCM encrypts the payload and keys are managed symmetrically | Review key generation, delivery, storage, and backup. The migration priority depends on whether any of those steps relies on quantum-vulnerable public-key cryptography |
| TLS, SSH, or a VPN protects network traffic | Upgrade the protocol implementation and check what both peers support. Plan this separately from moving stored records to `QAEN` |
| RSA or ECDSA signs releases | Distribute a new verification key first and allow an overlap for old and new signatures. Agree on the new algorithm and format with verifiers. [Signing-key rotation](sdk.md#rotate-a-release-signing-key) |

Quantum computers affect symmetric algorithms such as AES differently from public-key algorithms such as RSA. If someone has already copied the old ciphertext and the corresponding RSA-wrapped data key, updating the stored record cannot protect that copy. [RFC 9958 on symmetric cryptography](https://www.rfc-editor.org/rfc/rfc9958.html#section-3.1) · [transition timelines and long-term confidentiality](https://www.rfc-editor.org/rfc/rfc9958.html#section-7)

## Migrate stored data in stages

1. **Deploy the new reader.** Provision the new recipient key and make both readers available during the transition. Select the reader using your storage format identifier or schema. Reject unknown formats and authentication failures without retrying the message with another algorithm.
2. **Switch new writes.** Once the readers are deployed, encrypt new data with the X-Wing public key and `HYBRID_REQUIRED`. Existing records remain readable through the old reader during the migration.
3. **Replace existing records.** Open each record with its original key, parameters, and AAD. Check the integrity mechanism provided by the old format before re-encrypting. Set aside records whose integrity cannot be established. Verify that the replacement decrypts before writing it, and replace the record only if it has not changed since you read it.
4. **Make the job resumable.** Track each record's format and migration result. On retry, verify a record already in the new format and skip re-encrypting it. Preserve the original on failure and record the reason without logging keys or plaintext.
5. **Retire the old reader and key.** Account for remaining records, rollback, and backup restores before disabling the old reader and retiring its key. `HYBRID_REQUIRED` governs SDK operations. Your application controls when the old reader is available.

If your system keeps data keys separate from payloads, check whether the format and key management service support rewrapping. In this example, each payload is decrypted and encrypted again in a fresh envelope. If an old key wrap may already have been copied, rewrapping the same data key leaves the old payload ciphertext vulnerable if that old wrap is later broken. [RFC 9958 on long-term confidentiality](https://www.rfc-editor.org/rfc/rfc9958.html#section-7)

### Fit the migration to your application

- **Managed keys.** Keep the legacy unwrap operation behind the existing KMS or HSM interface. Route by the stored key ID and preserve the original OAEP parameters, nonce, tag layout, and AAD bytes. For new writes, provision the X-Wing recipient key through your key-management process and retain the secret keys needed to restore backups.
- **Batch or on read.** A batch worker can migrate cold data in bounded batches and report remaining records, failures, and revision conflicts. Use the same conditional write to migrate records as the application reads them. Run a batch pass for the remainder before retiring the old key.
- **Rollback.** Keep both readers available across a write cutover or rollback while both formats may be present. Validate a backup restore with its matching readers and keys before retiring either reader.

## Run the Python example

The legacy reader uses PyCA `cryptography` to unwrap the data key with RSA-OAEP and authenticate and decrypt the payload with AES-GCM. The sample creates an old-format record in memory, using SHA-256 for OAEP and MGF1, an empty OAEP label, and the GCM tag appended to the ciphertext. For a real migration, use your existing reader, key management, and storage replacement logic. [PyCA's RSA API](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/) · [PyCA's AEAD API](https://cryptography.io/en/latest/hazmat/primitives/aead/)

[Set up Python](encrypt.md#setup) and run this from the repository root. The example uses `cryptography` for the legacy side.

```sh
python -m pip install --require-hashes --only-binary=:all: -r docs/examples/legacy-migration-requirements.txt
python docs/examples/migrate_legacy_records.py
```

```python
{{#include ../examples/migrate_legacy_records.py}}
```

The example reads records in both formats and verifies that both readers reject the wrong order ID. It migrates the same payload to X-Wing with AES-256-GCM and checks that a retry authenticates and returns the same envelope.

### Apply a verified replacement in SQLite

The companion example uses an in-memory SQLite database with separate format and revision columns. After reading the row and verifying its replacement, the worker updates the ciphertext and format in one statement. Each writer increments the revision, so a worker holding an older revision cannot overwrite newer data.

```python
{{#include ../examples/migrate_legacy_sqlite.py:replace_order}}
```

Run it in the same environment. [Full SQLite example](https://github.com/PyRin-c/quantaegis/blob/main/docs/examples/migrate_legacy_sqlite.py)

```sh
python docs/examples/migrate_legacy_sqlite.py
```

The first update matches zero rows because another write incremented the revision. The worker reads the current row and computes a fresh replacement. On a subsequent retry it authenticates the committed envelope and can skip the write. Use your database's conditional update or your object store's version precondition to apply the same pattern.

If your data is already stored in QuantAegis envelopes, follow the SDK's algorithm migration procedure. [Migration within the SDK](sdk.md#migrate-stored-envelopes-to-x-wing)

The security policy describes the current maturity stage and verification coverage. [Security policy](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#maturity--production-readiness-status)
