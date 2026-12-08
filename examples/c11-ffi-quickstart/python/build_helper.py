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


def verify_macos_relocation(dylib_path: Path, exe_path: Path, expected_rpath: str) -> None:
    """Verifies macOS dylib LC_ID_DYLIB, executable LC_LOAD_DYLIB, and LC_RPATH relocation."""
    otool_id = subprocess.check_output(["otool", "-D", str(dylib_path)], text=True)
    id_lines = [line.strip() for line in otool_id.splitlines() if line.strip()]
    if len(id_lines) < 2 or id_lines[-1] != "@rpath/libquantaegis_ffi.dylib":
        raise RuntimeError(
            f"macOS dylib {dylib_path} has non-relocatable LC_ID_DYLIB ({id_lines[-1] if id_lines else otool_id!r}); "
            "if using the initially published v0.2.0 macOS archive, extract the archive to a persistent directory <FFI_DIR>, run:\n"
            '  install_name_tool -id @rpath/libquantaegis_ffi.dylib "<FFI_DIR>/lib/libquantaegis_ffi.dylib"\n'
            '  codesign --force --sign - "<FFI_DIR>/lib/libquantaegis_ffi.dylib"\n'
            'and re-run with --ffi-dir "<FFI_DIR>" (instead of --archive).'
        )

    otool_deps = subprocess.check_output(["otool", "-L", str(exe_path)], text=True)
    dep_paths = [
        line.strip().split(" ", 1)[0]
        for line in otool_deps.splitlines()[1:]
        if line.strip()
    ]
    if "@rpath/libquantaegis_ffi.dylib" not in dep_paths:
        raise RuntimeError(
            f"Executable {exe_path} does not reference @rpath/libquantaegis_ffi.dylib: {dep_paths}"
        )
    non_relocatable = [
        p for p in dep_paths if "libquantaegis_ffi" in p and p != "@rpath/libquantaegis_ffi.dylib"
    ]
    if non_relocatable:
        raise RuntimeError(
            f"Executable {exe_path} references non-relocatable dylib path(s): {non_relocatable}"
        )

    otool_load = subprocess.check_output(["otool", "-l", str(exe_path)], text=True)
    rpaths: list[str] = []
    lines = otool_load.splitlines()
    for idx, line in enumerate(lines):
        if line.strip() == "cmd LC_RPATH":
            for sub in lines[idx + 1 : idx + 6]:
                stripped = sub.strip()
                if stripped.startswith("path "):
                    rpaths.append(stripped.removeprefix("path ").split(" (offset ", 1)[0])
                    break
    if expected_rpath not in rpaths:
        raise RuntimeError(
            f"Executable {exe_path} missing expected LC_RPATH {expected_rpath!r}; found {rpaths}"
        )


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
    if sys.platform == "darwin":
        verify_macos_relocation(lib_dir / "libquantaegis_ffi.dylib", exe_path, rpath)
    elif sys.platform.startswith("linux") and shutil.which("ldd"):
        ldd_out = subprocess.check_output(["ldd", str(exe_path)], text=True)
        expected_so = str((lib_dir / "libquantaegis_ffi.so").resolve())
        resolved_lines = [line.strip() for line in ldd_out.splitlines() if "libquantaegis_ffi.so" in line]
        if not resolved_lines or expected_so not in resolved_lines[0]:
            raise RuntimeError(
                f"Linux executable {exe_path} did not resolve packaged library {expected_so!r}: {resolved_lines}"
            )
    return exe_path
