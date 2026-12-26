"""Determine whether the PQC JWT backchannel example smoke step should run in CI.

Uses `git diff --name-only -z --no-renames` so non-ASCII filenames are never
octal-quoted and renames out of watched paths emit both endpoints. Any git or
subprocess error fails open (`run=true`). `GITHUB_OUTPUT` is always written
before printing an ASCII-safe count-only log line so console encodings (such as
cp1252) cannot abort output publication and raw paths are never emitted to
stdout.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
import os
from pathlib import Path
import subprocess
import sys
from typing import TextIO

ZERO_SHA = "0" * 40

WATCH_PREFIXES: tuple[str, ...] = (
    "examples/pqc-jwt-backchannel/",
    "crates/quantaegis-core/",
    "crates/quantaegis-sha3/",
    "crates/quantaegis-ml-dsa/",
    "crates/quantaegis-ml-kem/",
    "crates/quantaegis-slh-dsa/",
    "crates/quantaegis-hybrid/",
    "crates/quantaegis-sdk/",
    "crates/quantaegis-python/",
    "crates/quantaegis-ffi/include/",
    "python/",
    ".github/scripts/",
)

WATCH_EXACT: frozenset[str] = frozenset(
    {
        "pyproject.toml",
        "Cargo.toml",
        "Cargo.lock",
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
        ".github/requirements/requirements-maturin.txt",
        ".github/requirements/requirements-ci-test.txt",
    }
)


def sanitize_for_console(text: str) -> str:
    """Return printable ASCII only, escaping non-ASCII and ASCII control characters."""
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if 0x20 <= code <= 0x7E:
            out.append(ch)
        else:
            out.append(ch.encode("unicode_escape").decode("ascii"))
    return "".join(out)


def is_watched_path(path: str) -> bool:
    """Return True if a repository-relative POSIX path should trigger the example."""
    normalized = path.replace("\\", "/")
    if normalized in WATCH_EXACT or normalized.startswith(WATCH_PREFIXES):
        return True
    if normalized == "build.rs" or normalized.endswith("/build.rs"):
        return True
    if normalized.startswith("crates/") and normalized.endswith(".h"):
        return True
    return False


def parse_git_diff_z(raw_output: bytes) -> Iterator[str]:
    """Yield nonempty paths without materializing a second copy of the diff."""
    start = 0
    while start < len(raw_output):
        # Decode whole paths together, even for a path longer than a block.
        end = raw_output.find(b"\0", start + 4096)
        if end < 0:
            end = len(raw_output)
        block = raw_output[start:end].decode("utf-8", errors="surrogateescape")
        yield from filter(None, block.split("\0"))
        start = end + 1


def decide_trigger(
    env: Mapping[str, str],
    *,
    cwd: Path | None = None,
    git_executable: str = "git",
) -> tuple[bool, str]:
    """Return `(should_run, reason)` with strict fail-open semantics."""
    event = env.get("EVENT_NAME", "").strip()
    ref = env.get("GITHUB_REF", "").strip()
    full_kats = env.get("FULL_NATIVE_KATS", "").strip().lower() == "true"
    pr_base = env.get("PR_BASE_SHA", "").strip()
    push_before = env.get("PUSH_BEFORE_SHA", "").strip()

    if full_kats or event not in {"pull_request", "push"} or ref.startswith("refs/tags/"):
        return (
            True,
            f"always run for event={event!r}, ref_tag={ref.startswith('refs/tags/')}, "
            f"full_native_kats={full_kats}",
        )

    if event == "pull_request":
        base = pr_base
        diff_range = f"{base}...HEAD"
    else:
        base = push_before
        diff_range = f"{base}..HEAD"

    if not base or base == ZERO_SHA:
        return True, "base SHA unavailable; fail-open"

    try:
        has_base = subprocess.run(
            [git_executable, "cat-file", "-e", f"{base}^{{commit}}"],
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    except Exception as exc:
        return True, f"git cat-file failed to execute ({type(exc).__name__}); fail-open"

    if has_base.returncode != 0:
        return True, "base commit unreachable; fail-open"

    try:
        diff = subprocess.run(
            [git_executable, "diff", "--name-only", "-z", "--no-renames", diff_range],
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
        )
    except Exception as exc:
        return True, f"git diff failed to execute ({type(exc).__name__}); fail-open"

    if diff.returncode != 0:
        return True, f"git diff returned exit code {diff.returncode}; fail-open"

    changed = matched = 0
    for path in parse_git_diff_z(diff.stdout):
        changed += 1
        if is_watched_path(path):
            matched += 1
    if matched:
        return True, f"matched {matched} of {changed} changed path(s)"
    return False, f"no relevant changes across {changed} changed path(s)"


def write_github_output(output_path: str | None, should_run: bool) -> None:
    """Append `run=true|false` to `GITHUB_OUTPUT` if configured."""
    if not output_path:
        return
    val = "true" if should_run else "false"
    with open(output_path, "a", encoding="utf-8", newline="\n") as handle:
        handle.write(f"run={val}\n")


def run_cli(
    env: Mapping[str, str] | None = None,
    *,
    cwd: Path | None = None,
    git_executable: str = "git",
    stream: TextIO | None = None,
) -> bool:
    """Compute trigger, write GITHUB_OUTPUT first, then emit an ASCII-safe log line."""
    active_env = os.environ if env is None else env
    try:
        should_run, reason = decide_trigger(
            active_env, cwd=cwd, git_executable=git_executable
        )
    except Exception as exc:
        should_run = True
        reason = f"unexpected trigger error ({type(exc).__name__}); fail-open"

    # Commit GITHUB_OUTPUT before logging so console encoding issues can never
    # leave the GitHub Actions step output unwritten.
    write_github_output(active_env.get("GITHUB_OUTPUT"), should_run)

    val = "true" if should_run else "false"
    line = sanitize_for_console(
        f"examples/pqc-jwt-backchannel smoke: run={val} ({reason})"
    )
    out: TextIO = sys.stdout if stream is None else stream
    print(line, file=out)
    return should_run


def main() -> int:
    run_cli()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
