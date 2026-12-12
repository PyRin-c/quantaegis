# Compare migration observations and export CBOMs

[日本語](README.ja.md)

Run from the repository root with Python 3.10+ and the standard library.
The tool reads one local migration report. It works offline, uses no keys
and runs independently of the SDK and the repository's dependency SBOM.

```console
python -I -S tools/cbom/cbom.py compare tools/cbom/fixtures/comparison.json
python -I -S tools/cbom/cbom.py current tools/cbom/fixtures/comparison.json current.cdx.json
python -I -S tools/cbom/cbom.py candidate tools/cbom/fixtures/comparison.json candidate.cdx.json
```

Use `-` for stdin. Use a blocking pipe and close the writer after one
document. The tool requires EOF before processing. If non-blocking input
would block first, it exits with code 1 without producing a report.
Omit the output filename for a single JSON
document on stdout. Explicit output files use UTF-8 and must be new, which
also avoids shell redirection changing the encoding. The examples above
are synthetic. Save sensitive reports in a private local directory outside
the worktree. Set `umask 077` before creating files on POSIX, or check the
parent directory's inherited access permissions (ACL) on Windows.

Exit codes are 0 for success, 1 for I/O errors or memory exhaustion during
processing, and 2 for invalid input or arguments. Missing required streams
and broken output pipes (including help) are I/O errors. If stderr is
unavailable, the original status is preserved without redirecting diagnostics
to stdout. Discard any incomplete file after an error.

## Reading the comparison

In the [synthetic comparison](fixtures/comparison.json), verified and allowed
ML-KEM-768 observations fall from 7 to 2. X-Wing rises from 0 to 5.
The KEM subtotal for that status stays at 7. The separately rejected
ML-KEM-768 observation contributes to neither CBOM.

```text
[kem]
algorithm              evidence   decision     current   candidate        delta
ML-KEM-1024            unverified unknown            0           3           +3
ML-KEM-768             verified   allow              7           2           -5
ML-KEM-768             verified   reject             1           0           -1
X-Wing                 verified   allow              0           5           +5
```

- Delta is candidate minus current. A missing group contributes zero
  **reported observations**. It says nothing about unobserved usage.
- Each `all algorithms` subtotal stays within one role, profile, evidence
  and decision, including any `unknown` name in that group. Do not add
  subtotals to rows or combine roles to infer records or end-to-end success.
- Only `verified` with `allow` enters the selected profile's CBOM.
  A candidate result is evidence from that scenario only. A configured
  candidate, header claim, failed check, missing value, rejection or unknown
  decision never creates a component. With no eligible rows, `components`
  is empty. The exporter trusts the producer's evidence and cannot authenticate
  or repeat the SDK operation.

## Input boundary

The migration CLI owns `quantaegis-usage-v1`. The [shared synthetic
fixture](fixtures/usage-v1.json) yields an empty current CBOM and one
candidate ML-KEM-768 observation. The [synthetic CLI output](fixtures/migration-demo.json)
from `migration-check cryptrec_category3_plus hybrid_required demo --usage`
at `13dc98b74a6e4f1c58fbcd9104d70772194572af` yields six current and three
candidate components. These are the consumer checks.

- UTF-8 JSON without BOM, at most 1 MiB. Only the exact `schema` and
  `observations` fields are accepted. The array has at most 4,096 objects,
  with only the six fields shown in the fixture. Object member counts are
  capped before JSON decoding. No duplicate object keys,
  nested field values or repeated groups (all fields except `count`).
  Counts are integer tokens from 1 through 4,294,967,295.
- Profiles are `current` and `candidate`. The table below lists the accepted
  [SDK names](../../crates/quantaegis-sdk/src/algorithm.rs). Producers use
  the literal `unknown` for absent or unrecognized names. Arbitrary names,
  aliases, extra fields, paths and external references are rejected.
- Evidence is `verified` for a successful SDK operation with a known algorithm,
  `declared` for a header claim, `failed`, `unverified` or `absent`
  (requires `unknown`). The policy decision is `allow` (requires `verified`),
  `reject` or `unknown`. Rejection remains visible even after verification.
  The complete input is checked before writing. Errors omit input and paths.

## CycloneDX 1.7 mapping

The [CBOM guide](https://cyclonedx.org/guides/OWASP_CycloneDX-Authoritative-Guide-to-CBOM-en.pdf)
and [1.7 JSON reference](https://cyclonedx.org/docs/1.7/json/) describe
`cryptographic-asset` components with `cryptoProperties.assetType = algorithm`.
The [Cryptography Registry](https://cyclonedx.org/registry/cryptography/)
supplies family names and variant patterns. Each eligible group yields
one component with the exact SDK name and a profile-specific `bom-ref`.

| Role | SDK name or variants | Primitive | Family and other properties |
| --- | --- | --- | --- |
| kem | ML-KEM-512, ML-KEM-768, ML-KEM-1024 | kem | ML-KEM, parameter 512, 768 or 1024 |
| kem | X-Wing | kem | Family omitted |
| aead | AES-256-GCM | ae | AES, parameter 256, mode gcm |
| aead | ChaCha20-Poly1305 | ae | ChaCha20 |
| signature | ML-DSA-44, ML-DSA-65, ML-DSA-87 | signature | ML-DSA, parameter 44, 65 or 87 |
| signature | SLH-DSA-SHAKE-128s, -128f, -192s, -192f, -256s, -256f | signature | SLH-DSA, parameter SHAKE-128s etc. |
| signature | MLDSA65-Ed25519-SHA512 | signature | Family omitted |

The two hybrids lack a family in the pinned registry. Their optional
`algorithmFamily` is omitted. No constituent algorithms are inferred.
Profile and selection are local metadata properties
(`quantaegis:usage:profile`, `quantaegis:usage:selection`). Each component
has a decimal `quantaegis:usage:count` property. Consumers may ignore these
extensions, so keep the two files separate. The full comparison and policy
decisions have no standard CBOM meaning and stay in the terminal report.
Output is deterministic, with no timestamp, serial number or external links.
There are no claims about keys, certificates, usage locations, deployment,
certification, compliance, dependency relationships or inventory completeness.

## Reproduce the checks

The standard-library checks need no setup.

```console
python -m unittest discover -s tools/cbom -p test_cbom.py -v
```

For the [dedicated CI job](../../.github/workflows/cbom.yml), use a clean
CPython 3.13 x86-64 environment on Windows or Linux (glibc). Only the first
two commands need network access. They take no usage data.

```console
python -m pip install --require-hashes --only-binary=:all: -r .github/requirements/requirements-cbom.txt
python -I -S tools/cbom/prepare_schemas.py
python -m unittest discover -s tools/cbom -v
```

[Preparation](prepare_schemas.py) pins SHA-256 for the [CycloneDX 1.7.2
release files](https://github.com/CycloneDX/specification/tree/349314a9d7671d7d2ca5b711a725f49a73979da6/schema)
in `.cache/cbom/`. These include the Draft 7 BOM schema, cryptography
definitions and schema, JSF 0.82 and SPDX v1.1-3.29.0. To repeat the tests
offline, retain the installed test wheels and this cache. Tests recheck
every hash, resolve every schema reference in memory and read back the
exported JSON to check profile, version, fields, names, counts and exclusions.
Missing or altered files fail the tests. The exporter never reads the cache.
