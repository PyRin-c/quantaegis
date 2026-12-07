"""Safe archive extraction and cross-platform C11 build helper for `c11-ffi-quickstart`.

Builds `c/quantaegis_quickstart.c` against a packaged `quantaegis-ffi` release archive
(`.tar.gz` on Linux/macOS, `.zip` on Windows) or an already-extracted archive directory,
matching the compiler, rpath, DLL, and MSVC `/STACK:8388608` settings documented in
`crates/quantaegis-ffi/README.md`.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import zipfile

EXAMPLE_ROOT = Path(__file__).resolve().parents[1]
C_SOURCE = EXAMPLE_ROOT / "c" / "quantaegis_quickstart.c"


def _validate_archive_member(dest: Path, member_name: str) -> None:
    target = (dest / member_name).resolve()
    dest_resolved = dest.resolve()
    if target != dest_resolved and dest_resolved not in target.parents:
        raise ValueError(f"Archive member escapes destination directory: {member_name!r}")


def extract_ffi_archive(archive_path: Path, dest_dir: Path) -> Path:
    """Safely extracts a packaged `quantaegis-ffi` release archive and returns its root."""
    archive_path = archive_path.resolve()
    dest_dir.mkdir(parents=True, exist_ok=True)

    lower = archive_path.name.lower()
    if lower.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                # Reject Unix symlinks inside zip archives (mode S_IFLNK = 0o120000).
                if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                    raise ValueError(f"Refusing symlink inside zip archive: {info.filename!r}")
                _validate_archive_member(dest_dir, info.filename)
            zf.extractall(dest_dir)
    elif lower.endswith(".tar.gz") or lower.endswith(".tgz"):
        with tarfile.open(archive_path, "r:gz") as tf:
            if sys.version_info >= (3, 12):
                tf.extractall(dest_dir, filter="data")
            else:
                for member in tf.getmembers():
                    if member.issym() or member.islnk() or member.isdev():
                        raise ValueError(f"Refusing special tar entry: {member.name!r}")
                    _validate_archive_member(dest_dir, member.name)
                tf.extractall(dest_dir)
    else:
        raise ValueError(f"Unsupported archive extension: {archive_path.name}")

    candidates = [
        p.parent.parent
        for p in dest_dir.glob("*/include/quantaegis.h")
        if p.is_file()
    ]
    if (dest_dir / "include" / "quantaegis.h").is_file():
        candidates.append(dest_dir)
    if len(candidates) != 1:
        raise ValueError(
            f"Expected exactly one extracted quantaegis-ffi root in {dest_dir}, found {candidates}"
        )
    return candidates[0].resolve()


def build_quickstart_binary(ffi_dir: Path, out_dir: Path) -> Path:
    """Compiles `c/quantaegis_quickstart.c` against `ffi_dir` and returns the binary path."""
    ffi_dir = ffi_dir.resolve()
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    include_dir = ffi_dir / "include"
    lib_dir = ffi_dir / "lib"
    header = include_dir / "quantaegis.h"
    if not header.is_file():
        raise FileNotFoundError(f"Missing header in FFI directory: {header}")
    if not lib_dir.is_dir():
        raise FileNotFoundError(f"Missing lib directory in FFI directory: {lib_dir}")

    if os.name == "nt":
        import_lib = lib_dir / "quantaegis_ffi.dll.lib"
        dll_src = lib_dir / "quantaegis_ffi.dll"
        if not import_lib.is_file() or not dll_src.is_file():
            raise FileNotFoundError(
                f"Missing Windows import lib or DLL in {lib_dir} "
                f"(expected quantaegis_ffi.dll.lib and quantaegis_ffi.dll)"
            )
        exe_path = out_dir / "quantaegis_quickstart.exe"
        obj_path = out_dir / "quantaegis_quickstart.obj"
        cmd = [
            "cl",
            "/nologo",
            "/std:c11",
            "/utf-8",
            "/W4",
            "/WX",
            f"/I{include_dir}",
            str(C_SOURCE),
            str(import_lib),
            f"/Fo:{obj_path}",
            f"/Fe:{exe_path}",
            "/link",
            "/STACK:8388608",
        ]
        subprocess.run(cmd, cwd=out_dir, check=True)
        shutil.copyfile(dll_src, out_dir / "quantaegis_ffi.dll")
        return exe_path

    cc = os.environ.get("CC", "cc")
    exe_path = out_dir / "quantaegis_quickstart"
    if out_dir == ffi_dir:
        rpath = "@loader_path/lib" if sys.platform == "darwin" else "$ORIGIN/lib"
    else:
        rpath = str(lib_dir)

    cmd = [
        cc,
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wpedantic",
        f"-I{include_dir}",
        str(C_SOURCE),
        f"-L{lib_dir}",
        "-lquantaegis_ffi",
        f"-Wl,-rpath,{rpath}",
        "-o",
        str(exe_path),
    ]
    subprocess.run(cmd, cwd=out_dir, check=True)
    return exe_path
