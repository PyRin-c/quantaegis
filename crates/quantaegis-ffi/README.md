# QuantAegis C ABI

The archive contains the C11 header, shared library, smoke test and license
notices. Use the archive for your target. The Linux archive is built on Ubuntu
24.04 for glibc x86-64. The macOS archive targets Apple Silicon and the Windows
archive targets x64 MSVC.

Build and run the smoke test from the extracted archive directory.

Linux

```sh
cc -std=c11 -Iinclude examples/smoke.c -Llib -lquantaegis_ffi -Wl,-rpath,'$ORIGIN/lib' -o smoke
./smoke
```

macOS

```sh
cc -std=c11 -Iinclude examples/smoke.c -Llib -lquantaegis_ffi -Wl,-rpath,@loader_path/lib -o smoke
./smoke
```

Windows x64 Native Tools Command Prompt

```bat
cl /std:c11 /utf-8 /Iinclude examples\smoke.c lib\quantaegis_ffi.dll.lib /Fe:smoke.exe /link /STACK:8388608
copy lib\quantaegis_ffi.dll .
smoke.exe
```

Compare `quantaegis_abi_version()` with `QUANTAEGIS_ABI_VERSION` when loading the
library. QuantAegis is pre-1.0 and awaits an independent cryptographic audit.
The archive contains the general-purpose `quantaegis-ffi` runtime.
[Security policy](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md)
