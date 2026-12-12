# Using QuantAegis

QuantAegis is a Rust toolkit for post-quantum key establishment and digital signatures. To migrate an existing system in stages, protect new data with post-quantum cryptography while keeping your existing reader available for older records.

| What do you want to do? | Start here |
| --- | --- |
| Move stored data protected by RSA or another classical scheme to post-quantum cryptography | [Migrate from classical cryptography](legacy-migration.md) |
| Add encryption and signing to an application and plan a key or algorithm change | [Use the SDK](sdk.md) |
| Encrypt an order for a recipient and recover its contents | [Send an encrypted message](encrypt.md) |
| Check the publisher and contents of a release manifest | [Sign a release manifest](sign.md) |
| Run standalone integration examples (Rust vault CLI, OpenSSL 3.5 X.509 PKI, RFC 9964 ML-DSA-65 JWT, C11 FFI, WebAssembly + FastAPI) | [Examples by use case](examples.md) |
| Understand how key establishment, encryption, and signatures work | [Cryptographic foundations](basics.md) |
| Choose a binding and look up its public types | [Binding support](api.md) |
| Look up a term or API name | [Search the guide](search.md) |
| Inspect the envelope format and the scope of testing | [Architecture](architecture.md) · [Verification](verification.md) |

This version is a pre-1.0 evaluation release. Its public APIs may change, and an independent cryptographic audit is pending. See the security policy for the current maturity stage and verification coverage. [Security policy](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#maturity--production-readiness-status)
