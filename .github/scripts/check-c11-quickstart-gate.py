"""CI step gate for `examples/c11-ffi-quickstart/` inside `c-abi-archives`.

Always enables execution on release (`full_native_kats`, `refs/tags/*`),
`workflow_call`, `workflow_dispatch`, `schedule`, or when the git diff base
cannot be determined (fail-open). On ordinary PRs/pushes, runs when the example,
FFI/Python/core/hybrid/SDK crates, build scripts, lockfiles, or workflows change.
"""

from __future__ import annotations

import os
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


def emit(should_run: bool, reason: str) -> None:
    val = "true" if should_run else "false"
    print(f"c11_example_gate: run={val} ({reason})")
    output_path = os.environ.get("GITHUB_OUTPUT")
    if output_path:
        with open(output_path, "a", encoding="utf-8") as out:
            out.write(f"run={val}\n")


def main() -> int:
    event = os.environ.get("EVENT_NAME", "")
    ref = os.environ.get("GITHUB_REF", "")
    full_kats = os.environ.get("FULL_NATIVE_KATS", "").lower() == "true"

    if (
        full_kats
        or event in {"workflow_call", "workflow_dispatch", "schedule"}
        or ref.startswith("refs/tags/")
    ):
        emit(True, f"mandatory event/release gate (event={event}, ref={ref}, full_kats={full_kats})")
        return 0

    diff_range = None
    if event == "pull_request":
        base = os.environ.get("PR_BASE_SHA", "").strip()
        if base and set(base) != {"0"}:
            diff_range = f"{base}...HEAD"
    elif event == "push":
        before = os.environ.get("PUSH_BEFORE_SHA", "").strip()
        if before and set(before) != {"0"}:
            diff_range = f"{before}..HEAD"

    if not diff_range:
        emit(True, f"diff base unavailable for event={event}; failing open")
        return 0

    res = subprocess.run(
        ["git", "diff", "--name-only", diff_range],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        emit(True, f"git diff {diff_range} failed ({res.returncode}); failing open")
        return 0

    changed = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    matched = [
        p
        for p in changed
        if p in WATCH_FILES or any(p.startswith(prefix) for prefix in WATCH_PREFIXES)
    ]
    if matched:
        emit(True, f"matched {len(matched)} changed file(s): {', '.join(matched[:5])}")
    else:
        emit(False, f"no relevant changes across {len(changed)} changed file(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
