"""Regression tests for .github/scripts/check_pqc_jwt_trigger.py."""

from __future__ import annotations

import importlib.util
import io
from pathlib import Path
import shutil
import subprocess
import tempfile
from types import ModuleType
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
TRIGGER_SCRIPT = REPO_ROOT / ".github" / "scripts" / "check_pqc_jwt_trigger.py"
HAS_GIT = shutil.which("git") is not None


def _load_trigger_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_pqc_jwt_trigger", TRIGGER_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load trigger script at {TRIGGER_SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=repo,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return proc.stdout.strip()


def _init_temp_repo(repo: Path) -> str:
    _git(repo, "init")
    _git(repo, "config", "user.name", "QuantAegis Test")
    _git(repo, "config", "user.email", "test@quantaegis.invalid")
    _git(repo, "config", "core.quotepath", "true")
    (repo / "README.md").write_text("base\n", encoding="utf-8")
    (repo / "examples" / "pqc-jwt-backchannel").mkdir(parents=True)
    (repo / "examples" / "pqc-jwt-backchannel" / "seed.txt").write_text(
        "seed\n", encoding="utf-8"
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    return _git(repo, "rev-parse", "HEAD")


@unittest.skipUnless(
    TRIGGER_SCRIPT.is_file(),
    "Repository .github/scripts/check_pqc_jwt_trigger.py not present",
)
class TestPqcJwtCiTrigger(unittest.TestCase):
    trigger: ModuleType

    @classmethod
    def setUpClass(cls) -> None:
        cls.trigger = _load_trigger_module()

    def test_watched_path_rules_cover_example_crates_locks_and_workflows(self) -> None:
        watched_samples = [
            "examples/pqc-jwt-backchannel/pqc_jwt_backchannel.py",
            "crates/quantaegis-ml-dsa/src/lib.rs",
            "crates/quantaegis-python/src/lib.rs",
            "python/quantaegis/__init__.py",
            ".github/workflows/ci.yml",
            ".github/workflows/release.yml",
            ".github/scripts/check_pqc_jwt_trigger.py",
            ".github/requirements/requirements-ci-test.txt",
            "pyproject.toml",
            "Cargo.toml",
            "Cargo.lock",
        ]
        for rel_path in watched_samples:
            with self.subTest(watched=rel_path):
                self.assertTrue(self.trigger.is_watched_path(rel_path))

        for unrelated in (
            "README.md",
            "docs/en/index.md",
            "CHANGELOG.md",
            "examples/openssl-x509-interop/README.md",
        ):
            with self.subTest(unrelated=unrelated):
                self.assertFalse(self.trigger.is_watched_path(unrelated))

    def test_stdout_logs_counts_only_and_never_emits_paths_or_control_chars(self) -> None:
        malicious_path = (
            "examples/pqc-jwt-backchannel/evil\n::error::injected-command.txt"
        )
        fake_cat_file = subprocess.CompletedProcess(
            args=["git"], returncode=0, stdout=b"", stderr=b""
        )
        fake_diff = subprocess.CompletedProcess(
            args=["git"],
            returncode=0,
            stdout=malicious_path.encode("utf-8") + b"\x00README.md\x00",
            stderr=b"",
        )

        with tempfile.TemporaryDirectory(prefix="qa-jwt-trigger-counts-") as tmp:
            output_file = Path(tmp) / "github_output.txt"
            log_buf = io.StringIO()
            with mock.patch.object(
                self.trigger.subprocess,
                "run",
                side_effect=[fake_cat_file, fake_diff],
            ):
                should_run = self.trigger.run_cli(
                    {
                        "EVENT_NAME": "pull_request",
                        "FULL_NATIVE_KATS": "false",
                        "PR_BASE_SHA": "a" * 40,
                        "GITHUB_OUTPUT": str(output_file),
                    },
                    stream=log_buf,
                )

            self.assertTrue(should_run)
            self.assertEqual(output_file.read_text(encoding="utf-8"), "run=true\n")
            logged = log_buf.getvalue()
            self.assertIn("matched 1 of 2 changed path(s)", logged)
            self.assertNotIn("evil", logged)
            self.assertNotIn("::error::", logged)
            self.assertEqual(len(logged.splitlines()), 1)

    @unittest.skipUnless(
        HAS_GIT,
        "git executable on PATH is required for git-diff trigger integration tests",
    )
    def test_non_ascii_filename_triggers_and_logs_counts_only_on_cp1252(self) -> None:
        with tempfile.TemporaryDirectory(prefix="qa-jwt-trigger-nonascii-") as tmp:
            repo = Path(tmp)
            base_sha = _init_temp_repo(repo)

            non_ascii_file = repo / "examples" / "pqc-jwt-backchannel" / "日本語メモ.md"
            non_ascii_file.write_text("memo\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "add non-ascii example note")

            output_file = repo / "github_output.txt"
            env = {
                "EVENT_NAME": "pull_request",
                "FULL_NATIVE_KATS": "false",
                "PR_BASE_SHA": base_sha,
                "GITHUB_OUTPUT": str(output_file),
            }

            raw_buf = io.BytesIO()
            cp1252_stream = io.TextIOWrapper(raw_buf, encoding="cp1252", errors="strict")
            should_run = self.trigger.run_cli(env, cwd=repo, stream=cp1252_stream)
            cp1252_stream.flush()

            self.assertTrue(should_run)
            self.assertEqual(output_file.read_text(encoding="utf-8"), "run=true\n")
            logged = raw_buf.getvalue().decode("cp1252")
            self.assertIn("run=true", logged)
            self.assertIn("matched 1 of 1 changed path(s)", logged)
            self.assertNotIn("日本語メモ", logged)

    @unittest.skipUnless(
        HAS_GIT,
        "git executable on PATH is required for git-diff trigger integration tests",
    )
    def test_rename_out_of_watched_path_triggers(self) -> None:
        with tempfile.TemporaryDirectory(prefix="qa-jwt-trigger-rename-") as tmp:
            repo = Path(tmp)
            base_sha = _init_temp_repo(repo)

            (repo / "docs").mkdir(exist_ok=True)
            _git(repo, "mv", "examples/pqc-jwt-backchannel/seed.txt", "docs/seed.txt")
            _git(repo, "commit", "-m", "move file out of watched dir")

            should_run, reason = self.trigger.decide_trigger(
                {
                    "EVENT_NAME": "pull_request",
                    "FULL_NATIVE_KATS": "false",
                    "PR_BASE_SHA": base_sha,
                },
                cwd=repo,
            )
            self.assertTrue(should_run, reason)
            self.assertEqual(reason, "matched 1 of 2 changed path(s)")

    @unittest.skipUnless(
        HAS_GIT,
        "git executable on PATH is required for git-diff trigger integration tests",
    )
    def test_unrelated_docs_skip_and_release_workflow_triggers(self) -> None:
        with tempfile.TemporaryDirectory(prefix="qa-jwt-trigger-paths-") as tmp:
            repo = Path(tmp)
            base_sha = _init_temp_repo(repo)

            (repo / "docs" / "en").mkdir(parents=True)
            (repo / "docs" / "en" / "index.md").write_text("unrelated\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "unrelated docs edit")

            should_run_unrelated, unrelated_reason = self.trigger.decide_trigger(
                {
                    "EVENT_NAME": "pull_request",
                    "FULL_NATIVE_KATS": "false",
                    "PR_BASE_SHA": base_sha,
                },
                cwd=repo,
            )
            self.assertFalse(should_run_unrelated)
            self.assertEqual(unrelated_reason, "no relevant changes across 1 changed path(s)")

            rel_base = _git(repo, "rev-parse", "HEAD")
            (repo / ".github" / "workflows").mkdir(parents=True)
            (repo / ".github" / "workflows" / "release.yml").write_text(
                "name: Release\n", encoding="utf-8"
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "standalone release.yml edit")

            should_run_release, reason = self.trigger.decide_trigger(
                {
                    "EVENT_NAME": "pull_request",
                    "FULL_NATIVE_KATS": "false",
                    "PR_BASE_SHA": rel_base,
                },
                cwd=repo,
            )
            self.assertTrue(should_run_release, reason)
            self.assertEqual(reason, "matched 1 of 1 changed path(s)")

    def test_git_launch_exception_fails_open_and_writes_github_output(self) -> None:
        with tempfile.TemporaryDirectory(prefix="qa-jwt-trigger-exc-") as tmp:
            tmp_dir = Path(tmp)
            output_file = tmp_dir / "github_output.txt"
            log_buf = io.StringIO()

            should_run = self.trigger.run_cli(
                {
                    "EVENT_NAME": "pull_request",
                    "FULL_NATIVE_KATS": "false",
                    "PR_BASE_SHA": "a" * 40,
                    "GITHUB_OUTPUT": str(output_file),
                },
                cwd=tmp_dir,
                git_executable="nonexistent-git-binary-for-fail-open-test",
                stream=log_buf,
            )

            self.assertTrue(should_run)
            self.assertEqual(output_file.read_text(encoding="utf-8"), "run=true\n")
            self.assertIn("fail-open", log_buf.getvalue())

    def test_github_output_committed_before_logging_errors(self) -> None:
        class _FailingStream(io.StringIO):
            def write(self, s: str) -> int:
                raise OSError("simulated console write failure")

        with tempfile.TemporaryDirectory(prefix="qa-jwt-trigger-order-") as tmp:
            output_file = Path(tmp) / "github_output.txt"
            with self.assertRaises(OSError):
                self.trigger.run_cli(
                    {
                        "EVENT_NAME": "workflow_dispatch",
                        "GITHUB_OUTPUT": str(output_file),
                    },
                    stream=_FailingStream(),
                )
            self.assertEqual(output_file.read_text(encoding="utf-8"), "run=true\n")

    def test_always_run_events_tags_and_unavailable_base_sha_fail_open(self) -> None:
        cases = [
            {"EVENT_NAME": "workflow_call", "FULL_NATIVE_KATS": "false"},
            {"EVENT_NAME": "workflow_dispatch", "FULL_NATIVE_KATS": "false"},
            {"EVENT_NAME": "release", "FULL_NATIVE_KATS": "false"},
            {"EVENT_NAME": "push", "GITHUB_REF": "refs/tags/v0.2.0", "FULL_NATIVE_KATS": "false"},
            {"EVENT_NAME": "pull_request", "FULL_NATIVE_KATS": "true"},
            {"EVENT_NAME": "pull_request", "PR_BASE_SHA": ""},
            {"EVENT_NAME": "push", "PUSH_BEFORE_SHA": "0" * 40},
        ]
        for env in cases:
            with self.subTest(env=env):
                should_run, _ = self.trigger.decide_trigger(env)
                self.assertTrue(should_run)


if __name__ == "__main__":
    unittest.main()
