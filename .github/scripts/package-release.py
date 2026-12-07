"""Build the standalone Phase C artifacts and verify them as a consumer."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
import zipfile


ROOT = Path(__file__).resolve().parents[2]
WASM_TARGET = "wasm32-unknown-unknown"
FFI_LIBRARIES = {
    "x86_64-unknown-linux-gnu": ("libquantaegis_ffi.so",),
    "aarch64-apple-darwin": ("libquantaegis_ffi.dylib",),
    "x86_64-pc-windows-msvc": ("quantaegis_ffi.dll", "quantaegis_ffi.dll.lib"),
}


def build(crate, target):
    subprocess.run(
        ["cargo", "build", "--locked", "--release", "-p", crate, "--target", target,
         "--target-dir", ROOT / "target"],
        cwd=ROOT,
        check=True,
    )
    return ROOT / "target" / target / "release"


def copy_notices(destination):
    for name in ("LICENSE", "THIRD_PARTY_NOTICES.txt"):
        shutil.copyfile(ROOT / name, destination / name)


def package_wasm(output, work):
    build_dir = build("quantaegis-wasm", WASM_TARGET)
    npm = shutil.which("npm.cmd" if os.name == "nt" else "npm")
    package = work / "wasm"
    package.mkdir()
    manifest = json.loads((ROOT / "wasm/package.json").read_text(encoding="utf-8"))
    for name in ("package.json", "README.md", "quantaegis.mjs", "quantaegis.d.ts"):
        shutil.copyfile(ROOT / "wasm" / name, package / name)
    shutil.copyfile(build_dir / "quantaegis_wasm.wasm", package / "quantaegis_wasm.wasm")
    copy_notices(package)
    [packed] = json.loads(subprocess.check_output(
        [npm, "pack", "--ignore-scripts", "--json", "--pack-destination", work],
        cwd=package, text=True,
    ))
    expected = {"package.json", "README.md", "LICENSE", "THIRD_PARTY_NOTICES.txt",
                "quantaegis.mjs", "quantaegis.d.ts", "quantaegis_wasm.wasm"}
    actual = {entry["path"] for entry in packed["files"]}
    if actual != expected or packed["id"] != f"@quantaegis/wasm@{manifest['version']}":
        raise ValueError(f"Unexpected npm package identity or files: {packed['id']}, {actual}")

    archive = work / packed["filename"]
    consumer = work / "consumer"
    consumer.mkdir()
    (consumer / "package.json").write_text('{"private":true}\n', encoding="utf-8")
    subprocess.run(
        [npm, "install", "--offline", "--ignore-scripts", "--no-audit", "--no-fund", archive],
        cwd=consumer,
        check=True,
    )
    shutil.copyfile(ROOT / "wasm/test/quantaegis.test.mjs", consumer / "quantaegis.test.mjs")
    subprocess.run(
        ["node", "--test", "quantaegis.test.mjs"], cwd=consumer,
        env={**os.environ, "QUANTAEGIS_TEST_NPM": "1"}, check=True,
    )
    shutil.copyfile(archive, output / archive.name)


def package_ffi(output, work, target):
    build_dir = build("quantaegis-ffi", target)
    with (ROOT / "Cargo.toml").open("rb") as file:
        version = tomllib.load(file)["workspace"]["package"]["version"]
    name = f"quantaegis-ffi-{version}-{target}"
    package = work / name
    for directory in ("lib", "include", "examples"):
        (package / directory).mkdir(parents=True)
    source = ROOT / "crates/quantaegis-ffi"
    for relative in ("include/quantaegis.h", "examples/smoke.c", "README.md"):
        shutil.copyfile(source / relative, package / relative)
    for library in FFI_LIBRARIES[target]:
        shutil.copyfile(build_dir / library, package / "lib" / library)
    if target.endswith("-darwin"):
        dylib = package / "lib" / "libquantaegis_ffi.dylib"
        subprocess.run(
            ["install_name_tool", "-id", "@rpath/libquantaegis_ffi.dylib", str(dylib)],
            check=True,
        )
        subprocess.run(["codesign", "--force", "--sign", "-", str(dylib)], check=True)
        otool_id = subprocess.check_output(["otool", "-D", str(dylib)], text=True)
        id_lines = [line.strip() for line in otool_id.splitlines() if line.strip()]
        if len(id_lines) < 2 or id_lines[-1] != "@rpath/libquantaegis_ffi.dylib":
            raise ValueError(f"Expected relocatable LC_ID_DYLIB '@rpath/libquantaegis_ffi.dylib', got: {otool_id!r}")
    copy_notices(package)

    extracted = work / "extracted"
    if target.endswith("-msvc"):
        archive = Path(shutil.make_archive(work / name, "zip", work, name))
        with zipfile.ZipFile(archive) as bundle:
            bundle.extractall(extracted)
    else:
        archive = Path(shutil.make_archive(work / name, "gztar", work, name))
        with tarfile.open(archive) as bundle:
            bundle.extractall(extracted, filter="data")

    test_dir = extracted / name
    if target.endswith("-msvc"):
        command = ["cl", "/nologo", "/std:c11", "/utf-8", "/W4", "/WX", "/Iinclude", "examples/smoke.c",
                   "lib/quantaegis_ffi.dll.lib", "/Fe:smoke.exe", "/link", "/STACK:8388608"]
        shutil.copyfile(test_dir / "lib/quantaegis_ffi.dll", test_dir / "quantaegis_ffi.dll")
        executable = test_dir / "smoke.exe"
    else:
        rpath = "@loader_path/lib" if target.endswith("-darwin") else "$ORIGIN/lib"
        command = ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Iinclude",
                   "examples/smoke.c", "-Llib", "-lquantaegis_ffi", f"-Wl,-rpath,{rpath}", "-o", "smoke"]
        executable = test_dir / "smoke"
    subprocess.run(command, cwd=test_dir, check=True)
    if target.endswith("-darwin"):
        otool_deps = subprocess.check_output(["otool", "-L", str(executable)], text=True)
        dep_paths = [line.strip().split(" ", 1)[0] for line in otool_deps.splitlines()[1:] if line.strip()]
        if "@rpath/libquantaegis_ffi.dylib" not in dep_paths:
            raise ValueError(f"Packaged smoke binary did not link '@rpath/libquantaegis_ffi.dylib': {otool_deps!r}")
        bad_refs = [p for p in dep_paths if "libquantaegis_ffi" in p and p != "@rpath/libquantaegis_ffi.dylib"]
        if bad_refs:
            raise ValueError(f"Packaged smoke binary references non-relocatable dylib path(s): {bad_refs}")
    run = subprocess.run([executable], cwd=test_dir, check=True, text=True, stdout=subprocess.PIPE)
    print(run.stdout, end="")
    if f"(version {version})" not in run.stdout:
        raise ValueError(f"Expected the packaged library to report version {version}")
    shutil.copyfile(archive, output / archive.name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="kind", required=True)
    wasm = subcommands.add_parser("wasm")
    ffi = subcommands.add_parser("ffi")
    for command in (wasm, ffi):
        command.add_argument("output", type=Path)
    ffi.add_argument("target", choices=FFI_LIBRARIES)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        if args.kind == "wasm":
            package_wasm(output, work)
        else:
            package_ffi(output, work, args.target)


if __name__ == "__main__":
    main()
