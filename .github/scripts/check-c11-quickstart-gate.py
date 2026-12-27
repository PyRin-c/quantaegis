"""CI step gate for `examples/c11-ffi-quickstart/` inside `c-abi-archives`.

Always enables execution on release (`full_native_kats`, `refs/tags/*`),
`workflow_call`, `workflow_dispatch`, `schedule`, or when git diff fails or
cannot be determined (fail-open). Uses `git diff --name-only -z --no-renames`
so non-ASCII filenames (no octal quoting) and renames out of watched paths are
matched accurately.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess

WATCH_PREFIXES = (
    "examples/c11-ffi-quickstart/",
    "crates/quantaegis-ffi/",
    "crates/quantaegis-python/",
    "python/",
    "crates/quantaegis-core/",
    "crates/quantaegis-sha3/",
    "crates/quantaegis-ml-kem/",
    "crates/quantaegis-ml-dsa/",
    "crates/quantaegis-slh-dsa/",
    "crates/quantaegis-hybrid/",
    "crates/quantaegis-sdk/",
)

WATCH_FILES = {
    "Cargo.toml",
    "Cargo.lock",
    "pyproject.toml",
    ".github/scripts/package-release.py",
    ".github/scripts/check-c11-quickstart-gate.py",
    ".github/scripts/verify-c11-quickstart.py",
    ".github/workflows/ci.yml",
    ".github/workflows/release.yml",
    ".github/requirements/requirements-maturin.txt",
}


def path_is_watched(path: str) -> bool:
    return path in WATCH_FILES or path.startswith(WATCH_PREFIXES)


def evaluate_gate(
    *,
    event: str,
    ref: str,
    full_kats: bool,
    pr_base_sha: str = "",
    push_before_sha: str = "",
    cwd: Path | None = None,
    git_executable: str = "git",
) -> tuple[bool, str]:
    """Returns `(should_run, reason)` and fails open on any error."""
    if (
        full_kats
        or event in {"workflow_call", "workflow_dispatch", "schedule"}
        or ref.startswith("refs/tags/")
    ):
        return (
            True,
            f"mandatory event/release gate (event={event}, ref={ref}, full_kats={full_kats})",
        )

    diff_range = None
    if event == "pull_request":
        base = pr_base_sha.strip()
        if base and set(base) != {"0"}:
            diff_range = f"{base}...HEAD"
    elif event == "push":
        before = push_before_sha.strip()
        if before and set(before) != {"0"}:
            diff_range = f"{before}..HEAD"

    if not diff_range:
        return True, f"diff base unavailable for event={event}; failing open"

    try:
        res = subprocess.run(
            [git_executable, "diff", "--name-only", "-z", "--no-renames", diff_range],
            cwd=cwd,
            capture_output=True,
            check=False,
        )
    except Exception as exc:
        return True, f"git diff invocation error ({exc}); failing open"

    if res.returncode != 0:
        return True, f"git diff {diff_range} failed ({res.returncode}); failing open"

    changed = matched = 0
    sample = []
    try:
        for entry in re.finditer(rb"[^\0]+", res.stdout):
            path = entry.group().decode("utf-8")
            changed += 1
            if path_is_watched(path):
                matched += 1
                if len(sample) < 5:
                    sample.append(path)
    except Exception as exc:
        return True, f"git diff output decode error ({exc}); failing open"

    if matched:
        return True, f"matched {matched} changed file(s): {', '.join(sample)}"
    return False, f"no relevant changes across {changed} changed file(s)"


def emit(should_run: bool, reason: str) -> None:
    val = "true" if should_run else "false"
    output_path = os.environ.get("GITHUB_OUTPUT")
    if output_path:
        with open(output_path, "a", encoding="utf-8") as out:
            out.write(f"run={val}\n")
    safe_reason = reason.encode("ascii", errors="backslashreplace").decode("ascii")
    print(f"c11_example_gate: run={val} ({safe_reason})")


def main() -> int:
    try:
        should_run, reason = evaluate_gate(
            event=os.environ.get("EVENT_NAME", ""),
            ref=os.environ.get("GITHUB_REF", ""),
            full_kats=os.environ.get("FULL_NATIVE_KATS", "").lower() == "true",
            pr_base_sha=os.environ.get("PR_BASE_SHA", ""),
            push_before_sha=os.environ.get("PUSH_BEFORE_SHA", ""),
        )
    except Exception as exc:
        should_run, reason = True, f"unexpected gate error ({exc}); failing open"

    emit(should_run, reason)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
