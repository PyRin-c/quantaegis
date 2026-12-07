"""CI driver: verify `examples/c11-ffi-quickstart/` against a packaged C ABI archive.

Builds the current checkout's Python wheel (`maturin build --release --locked`),
installs it with `--no-deps` into an isolated venv, and runs
`examples/c11-ffi-quickstart/tests/test_quickstart.py` against the real archive
emitted by `.github/scripts/package-release.py ffi`.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[2]


def _venv_bin(venv_dir: Path, name: str) -> Path:
    if os.name == "nt":
        return venv_dir / "Scripts" / f"{name}.exe"
    return venv_dir / "bin" / name


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist_dir", type=Path, help="Directory containing packaged quantaegis-ffi archive")
    parser.add_argument("target", help="Rust target triple (e.g. x86_64-unknown-linux-gnu)")
    args = parser.parse_args()

    with (ROOT / "Cargo.toml").open("rb") as f:
        version = tomllib.load(f)["workspace"]["package"]["version"]

    ext = ".zip" if args.target.endswith("-msvc") else ".tar.gz"
    archive = args.dist_dir.resolve() / f"quantaegis-ffi-{version}-{args.target}{ext}"
    if not archive.is_file():
        raise FileNotFoundError(f"Expected packaged C ABI archive at {archive}")

    with tempfile.TemporaryDirectory(prefix="quantaegis-ci-c11-quickstart-") as tmp:
        work = Path(tmp)
        maturin_venv = work / "venv-maturin"
        test_venv = work / "venv-test"
        wheel_dir = work / "dist-py"

        subprocess.run([sys.executable, "-m", "venv", str(maturin_venv)], check=True)
        maturin_py = _venv_bin(maturin_venv, "python")
        subprocess.run(
            [
                str(maturin_py),
                "-m",
                "pip",
                "install",
                "--require-hashes",
                "-r",
                str(ROOT / ".github/requirements/requirements-maturin.txt"),
            ],
            check=True,
        )
        maturin_exe = _venv_bin(maturin_venv, "maturin")
        subprocess.run(
            [
                str(maturin_exe),
                "build",
                "--release",
                "--locked",
                "--out",
                str(wheel_dir),
                "-i",
                sys.executable,
            ],
            cwd=ROOT,
            check=True,
        )

        wheels = sorted(wheel_dir.glob("quantaegis-*.whl"))
        if len(wheels) != 1:
            raise RuntimeError(f"Expected exactly 1 built wheel in {wheel_dir}, found {wheels}")
        wheel = wheels[0]
        print(f"Built checkout wheel for C11 quickstart verification: {wheel.name}")

        subprocess.run([sys.executable, "-m", "venv", str(test_venv)], check=True)
        test_py = _venv_bin(test_venv, "python")
        subprocess.run(
            [str(test_py), "-m", "pip", "install", "--no-deps", "--force-reinstall", str(wheel)],
            check=True,
        )
        # Verify the isolated venv loads `_native` from inside itself, not a system install.
        subprocess.run(
            [
                str(test_py),
                "-c",
                (
                    "import sys; from pathlib import Path; "
                    "import quantaegis, quantaegis._native as native; "
                    "p = Path(native.__file__).resolve(); "
                    "assert p.is_relative_to(Path(sys.prefix).resolve()), p; "
                    "print('Verified isolated wheel:', quantaegis.__version__, p)"
                ),
            ],
            check=True,
        )

        subprocess.run(
            [
                str(test_py),
                str(ROOT / "examples/c11-ffi-quickstart/tests/test_quickstart.py"),
                "--archive",
                str(archive),
                "--expected-version",
                version,
            ],
            cwd=ROOT,
            check=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
