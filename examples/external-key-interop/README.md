# Verify an external ML-DSA-65 signature offline

[日本語](README.ja.md)

[verify.py](verify.py) takes an SPKI public key, a trusted SHA-256 fingerprint of its DER encoding, the original file and a detached signature. The verifier uses the QuantAegis Python binding and the standard library. It never needs access to a signing key, OpenSSL, a cloud account or the network.

## Try the public sample

Run from the repository root with the checkout wheel installed (see [setup](#setup-and-ci)). The [fixture](fixtures/) is synthetic. OpenSSL 3.6.1 generated a disposable key and signed the 64-byte μ computed by QuantAegis over 4,097 bytes (`00…ff` repeated 16 times, then `00`). Only public data is included.

```sh
python examples/external-key-interop/verify.py --format der --key examples/external-key-interop/fixtures/public.der --pin de36db17c442b76b6356099eb474fe853383f0e5a2387615981c731ea0fc766d --message examples/external-key-interop/fixtures/message.bin --signature examples/external-key-interop/fixtures/signature.bin
```

For PEM, replace `--format der` with `--format pem` and `public.der` with `public.pem`. The pin stays the same. Supply each of the five options exactly once. Repeating an option, even with the same value or a mix of `--name value` and `--name=value`, is a syntax error (exit 2). Invalid inputs, unreadable files and signature failures exit 1.

In automation, build a fixed argument list. Pass paths as individual values and never append untrusted options. Accept verification only on exit 0 with the single output line `Verified Pure ML-DSA-65`. The standard `-h` and `--help` options also exit 0 but only display help.

**Provision the pin independently.** Bind a trusted key to the intended signer, environment and purpose through an authenticated channel. The pin is 64 hexadecimal characters over the complete SPKI DER. Hashing a key supplied alongside an untrusted file would also accept an attacker's replacement key and signature. Manage rotation, revocation and freshness separately. This command checks neither a certificate chain nor live key status. Give it stable local files and avoid reopening a replaceable path after verification.

## Profile

- **Key** — RFC 9881 `id-ml-dsa-65` (`2.16.840.1.101.3.4.3.18`), absent parameters (even NULL is rejected), zero unused bits and 1,952 raw key bytes in the BIT STRING. Supply one DER object or one SDK-style `PUBLIC KEY` PEM block (64-column Base64, LF or CRLF, optional final newline). The example caps key input at 8 KiB. It uses the SDK codecs and their default policy, then checks the exact algorithm and canonical encoding.
- **Message** — Preserve every byte, including line endings. The verifier streams 64 KiB chunks through `MlDsa65.mu_hasher(pk, ctx=b"")` and calls `verify_mu` on its own result. Pure ML-DSA binds the raw public key, context and message in μ. The empty context is fixed for this example. Other protocols can use up to 255 context bytes and both parties must agree.
- **Signature** — Exactly 3,309 raw bytes. No ASN.1 wrapper, JWS, Base64 text or SDK envelope. External μ is a way of splitting Pure signing across components. Standard verification over the original file works for both signing paths. HashML-DSA (PreHash, FIPS 204 Algorithms 4–5) uses a different domain and a prehash identifier and is out of scope. Passing a digest or μ as the raw message hashes it again and signs different bytes. Never accept a caller-provided μ in place of the original file.

[RFC 9881 §§2–4](https://www.rfc-editor.org/rfc/rfc9881.html#section-2) · [Appendix D](https://www.rfc-editor.org/rfc/rfc9881.html#appendix-D) · [FIPS 204 §§5–6, Table 2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) · [OpenSSL ML-DSA](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/) · [pkeyutl](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/) · [dgst](https://docs.openssl.org/3.5/man1/openssl-dgst/)

## AWS KMS mapping (documentation only)

No AWS requests, credentials, service emulation or hardware claims. The local OpenSSL signer exercises the cryptographic boundary only.

1. Check the authenticated `GetPublicKey` result against the expected key ARN, `KeySpec=ML_DSA_65`, `KeyUsage=SIGN_VERIFY` and an allowed `SigningAlgorithms` entry of `ML_DSA_SHAKE_256`. Match the signer’s returned key ARN and algorithm as well. The algorithm name alone covers several key sizes. `PublicKey` contains SPKI DER.
2. The documented signing modes here are `RAW` (use 1–4,096 bytes per the API length constraint) and `EXTERNAL_MU` (exactly 64 bytes, including for larger originals). Use the same public key and empty context when preparing μ. The Sign request has no separate context field. Avoid generic `DIGEST` and manual prehashing. The verifier cannot infer the signing path from a valid signature. Hedged signatures may differ across runs.
3. For HTTP JSON or CLI output, decode the Base64 `PublicKey` and `Signature` values once before saving. SDKs that return binary blobs already provide the bytes. Use the authenticated DER pin, those files and the original message with the command above. The CLI reads no AWS metadata.

[GetPublicKey](https://docs.aws.amazon.com/kms/latest/APIReference/API_GetPublicKey.html) · [Sign](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html) · [Offline verification](https://docs.aws.amazon.com/kms/latest/developerguide/offline-operations.html) · [AWS ML-DSA example](https://aws.amazon.com/blogs/security/how-to-create-post-quantum-signatures-using-aws-kms-and-ml-dsa/)

## Coverage

Measured on Windows x64 with CPython 3.13.5, QuantAegis 0.2.0 (local PyO3 wheel) and OpenSSL CLI/library 3.6.1 and 4.1.0 (`default` provider). Both OpenSSL versions ran all local paths. The 3.5 LTS line is the [Ubuntu CI target](https://github.com/actions/runner-images/blob/main/images/ubuntu/Ubuntu2604-Readme.md). Cloud rows reflect the AWS KMS API documentation reviewed on 2026-12-12.

| Direction | Format and operation | Evidence |
| --- | --- | --- |
| OpenSSL → Python | ML-DSA-65 SPKI DER/PEM, raw signature on 4,096 bytes or `pkeyutl -pkeyopt mu:1` on the representative of 131,073 bytes. Streaming and one-shot verification | Measured |
| Python → OpenSSL | ML-DSA-65 SPKI DER/PEM. For each of `sign` and `sign_mu`, `pkeyutl` verifies the original and μ and rejects changes to either. `dgst` verifies the original | Measured |
| Python ↔ OpenSSL | ML-KEM-768 SPKI DER/PEM, encapsulation, decapsulation and implicit rejection of same-length ciphertext changes in both directions | Measured |
| AWS KMS → offline verifier | `GetPublicKey` DER, `Sign` raw signature after transport decoding | Documentation only |
| External encapsulator → AWS KMS | `ML_KEM_768`, `ENCAPSULATE_DECAPSULATE`, `ML_KEM`, `Decapsulate` | Documentation only |

The [existing Rust suite](../../tests/interop/README.md) exchanges PKCS#8 as well as public keys. Here each peer retains its own private keys. The Python external μ handoff and detached-file verification complement the [X.509](../openssl-x509-interop/README.md), [JWT](../pqc-jwt-backchannel/README.md) and [C11 composite](../c11-ffi-quickstart/README.md) examples.

One negative test uses OpenSSL's test-only `message-encoding:0` with a SHA-512 HashML-DSA input (FIPS 204 Algorithm 4). It checks that the Pure verifier rejects that signature. HashML-DSA interoperability remains untested.

ML-KEM is a separate test, outside the signature CLI. Its RFC 9935 OID is `2.16.840.1.101.3.4.4.2`, with absent parameters, a 1,184-byte raw key, 1,088-byte ciphertext and 32-byte secret. Authenticate the recipient key separately. A changed ciphertext of the correct size can still yield 32 bytes through implicit rejection. Confirm the derived key before relying on it.

[RFC 9935](https://www.rfc-editor.org/rfc/rfc9935.html) · [FIPS 203 §7, Table 3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) · [AWS KMS ML-KEM](https://docs.aws.amazon.com/kms/latest/developerguide/pqkeys.html) · [Decapsulate](https://docs.aws.amazon.com/kms/latest/APIReference/API_Decapsulate.html)

## Setup and CI

Use Python 3.13 and Rust 1.88+ from the repository root in a fresh virtual environment. On POSIX run `python -m venv .venv` and `. .venv/bin/activate`. In PowerShell run `python -m venv .venv` and `.\.venv\Scripts\Activate.ps1`. Bootstrap may need downloads. Use `--offline` with maturin when the locked Cargo dependencies are cached.

```sh
python -m pip install --require-hashes -r .github/requirements/requirements-maturin.txt -r .github/requirements/requirements-ci-test.txt
maturin build --locked --jobs 1 --out dist
```

Install the single checkout wheel. On POSIX run `python -m pip install --no-index --no-deps dist/quantaegis-*-cp310-abi3-*.whl`. In PowerShell run `python -m pip install --no-index --no-deps (Get-Item dist/quantaegis-*-cp310-abi3-*.whl).FullName`.

These checks run offline. The first uses just the public fixture and the installed Python binding. The full suite requires OpenSSL 3.5+ on PATH or a trusted executable path in `QUANTAEGIS_OPENSSL`. A missing or incompatible peer fails the run. Windows live tests require CPython 3.13+ for [private temporary directories](https://docs.python.org/3.13/library/os.html#os.mkdir).

```sh
python -I -m unittest discover -s examples/external-key-interop -p test_verify.py -v
python -I -m unittest discover -s examples/external-key-interop -v
python -m mypy --strict examples/external-key-interop
```

The [dedicated workflow](../../.github/workflows/external-key-interop.yml) builds the checkout wheel and runs the full suite and type checks on relevant PRs to main or via `workflow_dispatch`. Tests include key substitution, malformed OIDs, NULL parameters, extra data, invalid lengths, context mismatch, repeated hashing and tampering. Live tests keep disposable OpenSSL keys in a private temporary directory, capture KEM secrets through pipes and compare them without printing. Cleanup does not guarantee secure erasure of files or Python objects.

## Cross-check the signature with OpenSSL

This command checks the cryptographic operation on the trusted sample. Use `verify.py` to enforce the trusted pin, a single canonical SPKI and the exact 3,309-byte signature length. Some [`dgst` implementations](https://github.com/openssl/openssl/blob/openssl-3.5.5/apps/dgst.c#L404-L408) read only up to the key's maximum signature size. They can report `Verified OK` for a valid signature followed by extra bytes. This behavior can vary across builds. Run the sample with OpenSSL on PATH and no digest option.

```sh
openssl dgst -provider default -verify examples/external-key-interop/fixtures/public.der -signature examples/external-key-interop/fixtures/signature.bin examples/external-key-interop/fixtures/message.bin
```
