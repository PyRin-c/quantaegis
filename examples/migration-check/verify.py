"""Run from this checkout. Requires CPython, Rust, wasm32-unknown-unknown and Node."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TARGET = ROOT / "target"
WASM = "wasm32-unknown-unknown"


def run(*args: str | Path) -> None:
    subprocess.run(args, cwd=ROOT, check=True)


def main() -> None:
    os.environ.update(CARGO_BUILD_JOBS="1", CARGO_TARGET_DIR=str(TARGET),
                      PYO3_PYTHON=sys.executable, RUST_TEST_THREADS="1")
    manifest = ["--manifest-path", str(HERE / "Cargo.toml")]
    run("cargo", "fmt", *manifest, "--", "--check")
    run("cargo", "clippy", *manifest, "--locked", "--all-targets", "--", "-D", "warnings")
    run("cargo", "test", *manifest, "--locked", "--all-targets")
    run("cargo", "test", "--locked", "-p", "quantaegis-sdk", "--lib", "policy::tests")
    run("cargo", "test", "--locked", "-p", "quantaegis-sdk", "--test", "rotation_and_envelope_v1")
    run("cargo", "build", *manifest, "--locked")
    run("cargo", "build", "--locked", "-p", "quantaegis-python", "--features", "extension-module")
    run("cargo", "build", "--locked", "-p", "quantaegis-wasm", "--release", "--target", WASM)

    # Load exactly this checkout's PyO3 extension without installing any packages.
    windows = os.name == "nt"
    lib = "_native.dll" if windows else "lib_native.dylib" if sys.platform == "darwin" else "lib_native.so"
    with tempfile.TemporaryDirectory(dir=TARGET) as tmp:
        package = Path(tmp) / "quantaegis"
        package.mkdir()
        shutil.copy(ROOT / "python/quantaegis/__init__.py", package)
        shutil.copy(TARGET / "debug" / lib, package / ("_native.pyd" if windows else "_native.so"))
        run(sys.executable, "-I", "-B", HERE / "tests/interop.py", tmp,
            TARGET / "debug" / ("migration-check.exe" if windows else "migration-check"),
            TARGET / WASM / "release/quantaegis_wasm.wasm")


if __name__ == "__main__":
    main()
