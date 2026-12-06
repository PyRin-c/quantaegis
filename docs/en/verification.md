# Testing and Audit Status

When adopting a scheme, check its conformance to the specification, interoperability with other implementations, and handling of secret values. Current maturity, third-party audit status, and the scope of CI, weekly, and manual verification are governed by the security policy. See [SECURITY.md](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#maturity--production-readiness-status).

| What to check | Evidence in the repository |
| --- | --- |
| Does it return the specified output for known inputs? | NIST ACVP and hybrid-scheme known-answer tests. Sources and pinned revisions are documented in [vector provenance](https://github.com/PyRin-c/quantaegis/blob/main/tests/vectors/PROVENANCE.md). |
| How are invalid keys or signatures and boundary values handled? | Wycheproof cases, exception and error checks for each binding, and parser fuzzing. [Test setup](https://github.com/PyRin-c/quantaegis/blob/main/.github/workflows/ci.yml) |
| Can keys and signatures be exchanged with another implementation? | Go checks ML-KEM-768 / 1024 and ML-DSA-44 / 65 / 87. OpenSSL and RustCrypto exchange SPKI and PKCS#8 keys in DER and PEM for all ML-KEM and ML-DSA parameter sets. OpenSSL also covers SLH-DSA-SHAKE, and RustCrypto covers raw X-Wing. [Interoperability coverage and commands](https://github.com/PyRin-c/quantaegis/tree/main/tests/interop) |
| Can timing differences caused by secret values be detected? | [Assembly inspection of target code paths in CI](https://github.com/PyRin-c/quantaegis/blob/main/.github/workflows/ci.yml) and [weekly dudect and ctgrind runs](https://github.com/PyRin-c/quantaegis/blob/main/.github/workflows/nightly-security.yml). |

Locally, run `cargo test --locked` for the regular Rust tests and `cargo test --locked --release -- --ignored` for the longer-running vector checks. Passing tests describe results observed for the cases covered. The security policy tracks certification and independent audits. [FIPS 140-3 validation status](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#fips-140-3-validation-status-three-tier-distinction) · [Independent audit status](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#maturity--production-readiness-status)
