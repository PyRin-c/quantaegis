"""Exercise the standalone vault against crates.io and this checkout (Python 3.11+)."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / "examples/rust-vault-cli"
SDK = ROOT / "crates/quantaegis-sdk"
PUBLIC_LOCK = EXAMPLE / "Cargo.lock"
CHECKOUT_LOCK = EXAMPLE / "ci/Cargo.lock"
PIN_VERSION = "0.3.0"
PIN = f'quantaegis-sdk = "={PIN_VERSION}"'
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def should_run() -> bool:
    event = os.getenv("GITHUB_EVENT_NAME")
    if (
        event not in {"push", "pull_request"}
        or os.getenv("FULL_NATIVE_KATS", "").lower() == "true"
        or os.getenv("GITHUB_REF", "").startswith("refs/tags/")
    ):
        return True
    pr = event == "pull_request"
    base = os.getenv("PR_BASE_SHA" if pr else "PUSH_BEFORE_SHA", "")
    if not re.fullmatch("[0-9a-f]{40}", base) or base == "0" * 40:
        return True
    # Only skip on an unambiguous, successful "no changes". Disabling rename
    # detection also catches files moved out of the watched paths.
    revision = base + ("...HEAD" if pr else "..HEAD")
    try:
        return subprocess.run(
            [
                "git", "diff", "--quiet", "--no-renames", revision, "--",
                "examples/rust-vault-cli/", "crates/", ".cargo/", "Cargo.toml",
                "Cargo.lock", "deny.toml", "build.rs", "*/build.rs", "*.h",
                ".github/workflows/", ".github/scripts/", ".github/dependabot.yml",
            ],
            cwd=ROOT,
        ).returncode != 0
    except OSError:
        return True


def verify(directory: Path, *, checkout: bool) -> None:
    manifest = directory / "Cargo.toml"
    args = ["--manifest-path", str(manifest), "--locked"]
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", *args], cwd=directory,
    ))
    (sdk,) = [p for p in metadata["packages"] if p["name"] == "quantaegis-sdk"]
    root = metadata["resolve"]["root"]
    node = next(n for n in metadata["resolve"]["nodes"] if n["id"] == root)
    if metadata["workspace_members"] != [root] or sdk["id"] not in node["dependencies"]:
        raise RuntimeError("expected an independent workspace with a direct SDK dependency")
    resolved = Path(sdk["manifest_path"]).resolve(strict=True)
    if checkout:
        if sdk["source"] is not None or resolved != (SDK / "Cargo.toml").resolve(strict=True):
            raise RuntimeError(f"expected checkout SDK, got {resolved}")
    elif sdk["source"] != REGISTRY or sdk["version"] != PIN_VERSION:
        raise RuntimeError(f"expected quantaegis-sdk {PIN_VERSION} from crates.io")
    print(f"Verified SDK {sdk['version']} at {resolved}", flush=True)
    del metadata, sdk, node
    subprocess.run(["cargo", "fmt", "--manifest-path", str(manifest), "--", "--check"],
                   cwd=directory, check=True)
    for command in [
        ["clippy", *args, "--all-targets", "--", "-D", "warnings"],
        ["test", *args, "--all-targets"],
        ["run", *args, "--", "demo"],
    ]:
        subprocess.run(["cargo", *command], cwd=directory, check=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--gate", action="store_true", help="set the Actions step output")
    mode.add_argument("--refresh-lock", action="store_true", help="regenerate the checkout lock")
    args = parser.parse_args()
    if args.gate:
        result = f"run={str(should_run()).lower()}"
        if output := os.getenv("GITHUB_OUTPUT"):
            with open(output, "a", encoding="utf-8") as stream:
                print(result, file=stream)
        print(f"rust-vault-cli {result}")
        return

    source = (EXAMPLE / "Cargo.toml").read_text(encoding="utf-8")
    if tomllib.loads(source)["dependencies"]["quantaegis-sdk"] != f"={PIN_VERSION}" or source.count(PIN) != 1:
        raise RuntimeError("keep the published SDK exactly pinned")
    public_lock = PUBLIC_LOCK.read_bytes()
    # Compare the input to the last successful refresh. Cargo can legitimately
    # resolve different packages for the checkout SDK, including shared crates.
    digest = hashlib.sha256(public_lock.replace(b"\r\n", b"\n")).hexdigest()
    stamp = f"# Source: examples/rust-vault-cli/Cargo.lock (SHA-256 {digest})".encode("ascii")
    if not args.refresh_lock:
        del public_lock
        try:
            checkout_lock = CHECKOUT_LOCK.read_bytes()
        except FileNotFoundError:
            checkout_lock = b""
        # Only the first line is a stamp. Include one byte to detect extra text.
        if checkout_lock[:len(stamp) + 1].splitlines()[:1] != [stamp]:
            raise SystemExit(
                "examples/rust-vault-cli/ci/Cargo.lock is missing or stale. "
                "From the repository root, run "
                "`python .github/scripts/verify-rust-vault.py --refresh-lock`, "
                "review the checkout lock diff, and commit it with the dependency update."
            )

    verify(EXAMPLE, checkout=False)
    with tempfile.TemporaryDirectory(prefix="vault-checkout-") as name:
        work = Path(name)
        for folder in ("src", "tests"):
            shutil.copytree(EXAMPLE / folder, work / folder)
        path = json.dumps(str(SDK.resolve(strict=True)), ensure_ascii=False)
        manifest = work / "Cargo.toml"
        manifest.write_text(source.replace(PIN, f"quantaegis-sdk = {{ path = {path} }}"),
                            encoding="utf-8")
        lock = work / "Cargo.lock"
        if args.refresh_lock:
            # Start with the public third-party versions, then resolve path crates.
            lock.write_bytes(public_lock)
            subprocess.run(["cargo", "metadata", "--manifest-path", str(manifest),
                            "--format-version", "1"], cwd=work, check=True,
                           stdout=subprocess.DEVNULL)
        else:
            lock.write_bytes(checkout_lock)
        verify(work, checkout=True)
        if args.refresh_lock:
            CHECKOUT_LOCK.parent.mkdir(exist_ok=True)
            CHECKOUT_LOCK.write_bytes(stamp + b"\n" + lock.read_bytes())


if __name__ == "__main__":
    main()
