# C functions and buffers

When a [GitHub Release](https://github.com/PyRin-c/quantaegis/releases) includes a `quantaegis-ffi` archive for your target, download it and use the bundled header and shared library. The archive README shows how to link and run the bundled C11 example.

Build the library with `cargo build --locked -p quantaegis-ffi --release` and include `quantaegis.h` in the calling program. The caller supplies buffers and byte lengths. Output-only storage may be uninitialized. The header specifies the required sizes and rules for overlapping buffers. [Functions and constants](c-declarations.md)

Check the returned `quantaegis_status_t` against `QUANTAEGIS_OK` before using the output. Pass an error code to `quantaegis_status_message` for a description. Wipe caller-owned secret buffers with `quantaegis_zeroize` when finished.

On Linux, after building the release library, compile and run the C11 example from the repository root.

```sh
cc -std=c11 -I crates/quantaegis-ffi/include crates/quantaegis-ffi/examples/smoke.c \
  -L target/release -lquantaegis_ffi -Wl,-rpath,target/release -o target/quantaegis-smoke
./target/quantaegis-smoke
```

[Download the example](../reference/smoke.c)

## Cross-language quickstart (C11 <-> Python)

For a full template built against the packaged `quantaegis-ffi` release archive, see [`examples/c11-ffi-quickstart/`](https://github.com/PyRin-c/quantaegis/tree/main/examples/c11-ffi-quickstart) on GitHub. It demonstrates two cross-language flows with zero external C dependencies:

1. **Offline distribution manifest and payload verification**: Python signs a canonical binary manifest with `MlDsa65Ed25519` (`ctx = b"quantaegis-example-manifest-v1"`), and C11 enforces manifest and payload read caps, verifies the signature under a pinned public key, parses with trailing-byte rejection, checks expected `product`/`version`, and recomputes `quantaegis_sha3_256`.
2. **Hybrid key exchange (`X-Wing`)**: C11 generates an ephemeral `X-Wing` keypair and sends only the public `ek` to Python (`XWing.encaps`), then decapsulates the returned `ct` inside C11 and wipes `dk` and the shared secret with `quantaegis_zeroize`.

High-level `QAEN` v1/v2 one-shot & streaming envelopes, `HpkeBase`, and CMS `AuthEnvelopedData` adapters are exposed in the Rust SDK, Python, and WebAssembly bindings rather than `quantaegis.h`. The packaged `quantaegis-ffi` archive uses Rust `std` and the OS CSPRNG and is neither a bare-metal `no_std` library nor a CMVP-validated FIPS 140-3 module.
