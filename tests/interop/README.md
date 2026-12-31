# Live interoperability

Run the suites from the repository root with Rust 1.88 or newer.

| Peer | Operations | Key exchange | Execution |
| --- | --- | --- | --- |
| Go stdlib 1.27.4 | ML-KEM-768/1024, ML-DSA-44/65/87, HPKE Base (`crypto/hpke`: `ML-KEM-768` `0x0041`, `MLKEM768-X25519` `0x647A`) | Raw public keys, Go decapsulation seed, and HPKE `enc`/`ct` (`tests/interop/go_hpke_interop.go`) | PR and main CI |
| OpenSSL 3.5 LTS default provider | ML-KEM-512/768/1024, ML-DSA-44/65/87, all six SLH-DSA-SHAKE sets | SPKI and PKCS#8 in DER and PEM | PR and main CI |
| OpenSSL 3.6+ / 4.x `openssl cms` | RFC 9629 / RFC 9936 CMS `AuthEnvelopedData` + `KEMRecipientInfo` (ML-KEM-768/1024, SKI + UKM + `IssuerAndSerialNumber`, DER & PEM) | X.509 certificates, PKCS#8 PEM, and CMS DER / PEM (`tests/cms_rfc9936.rs`) | Local strict (`QUANTAEGIS_CMS_OPENSSL_INTEROP_STRICT=1`); verbatim RFC 9936 Appendix C vector runs in PR and main CI |
| RustCrypto `ml-kem` 0.3.4, `ml-dsa` 0.1.2, `x-wing` 0.1.1 | ML-KEM-512/768/1024, ML-DSA-44/65/87, X-Wing | SPKI and seed-only PKCS#8 in DER and PEM for ML-KEM and ML-DSA. Raw keys and ciphertexts for X-Wing. | PR and main CI |
| Bouncy Castle Java `bcprov-jdk18on` 1.87 | RFC 10073 MLDSA65-Ed25519-SHA512 | Raw public keys and signatures | Local opt-in, candidate for weekly CI |

```sh
cargo run --locked --release -p xtask -- interop --strict
cargo run --locked --release -p xtask -- interop --backend openssl --strict
cargo test --locked --manifest-path tests/interop/rustcrypto/Cargo.toml --release
QUANTAEGIS_HPKE_GO_INTEROP_STRICT=1 cargo test --locked -p quantaegis-sdk --features hpke --test hpke_base
QUANTAEGIS_CMS_OPENSSL_INTEROP_STRICT=1 cargo test --locked -p quantaegis-sdk --features cms --test cms_rfc9936
```

Use Go 1.26 or newer for full stdlib coverage. With an earlier Go release that includes ML-KEM, the default Go command can skip ML-DSA locally when strict mode is off.

The OpenSSL command requires OpenSSL 3.5+ for both the CLI and its loaded library. Set `QUANTAEGIS_OPENSSL` to use a specific executable, or leave it empty to use `PATH`. For example, in PowerShell set `$env:QUANTAEGIS_OPENSSL = 'C:/Program Files/Git/usr/bin/openssl.exe'` if that executable reports a supported version. The suite uses a temporary directory and OpenSSL's default provider. A missing tool, unsupported version or failed operation fails the suite.

The OpenSSL suite checks imported keys by using them in KEM or signature operations in both directions. It tests seed and expanded ML-KEM and ML-DSA imports into OpenSSL, and the combined seed-plus-expanded ML-DSA form in DER. The reverse direction reads OpenSSL's generated PKCS#8 output. Signature coverage includes empty and binary contexts. The OpenSSL and RustCrypto suites compare ML-KEM implicit-rejection secrets. Each implementation also verifies that a signature from its peer fails on a changed message.

The X-Wing test exercises valid exchanges between QuantAegis draft-11 and RustCrypto draft-06 and compares their public keys derived from the same seed. The two revisions share the raw encodings and successful KEM path exercised here. Both implementations use `x25519-dalek` for their X25519 component. [IETF draft-11](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11) · [RustCrypto X-Wing 0.1.1](https://docs.rs/x-wing/0.1.1/x_wing/)

## RFC 10073 local run

Install a JDK (tested with 21) and point `QUANTAEGIS_BCPROV_JAR` at the [bcprov-jdk18on 1.87 jar](https://repo.maven.apache.org/maven2/org/bouncycastle/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar). Its SHA-256 is `12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa`. The Java helper requires version 1.87 and checks the RFC 10073 SPKI OID before returning the public-key bytes. QuantAegis uses its raw composite signature API. The test signs and verifies in both directions with empty and binary contexts.

```sh
cargo run --locked --release -p xtask -- interop --backend bouncycastle --strict
```

## CI and version maintenance

The existing `hardening` job runs all three required peers on the `ubuntu-26.04` image. The runner's OpenSSL 3.5 LTS package receives distribution updates. This avoids an OpenSSL source build or installer download on every PR, at the cost of patch-level drift. The test logs the exact OpenSSL version. RustCrypto uses an isolated lockfile and a dedicated cache directory. Its reference crates are pinned and eligible for Dependabot updates. [Runner image manifest](https://github.com/actions/runner-images/blob/main/images/ubuntu/Ubuntu2604-Readme.md)

PR CI also runs Clippy, checks Rust 1.88 compatibility, and applies the repository's dependency policy to the interop lockfile. To run the dependency check locally, use the same configuration.

```sh
cargo deny --manifest-path tests/interop/rustcrypto/Cargo.toml --locked --config deny.toml check
```

A weekly job could use the local Bouncy Castle entry point with a pinned JDK and a checksum-verified jar. This adds Java setup and download time in exchange for independent RFC 10073 coverage. Additional OpenSSL release lines or OS images would cost a runner matrix and are useful when maintaining a specific deployment compatibility target.
