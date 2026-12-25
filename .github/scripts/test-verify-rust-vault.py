"""Test lock drift and recovery with a temporary, network-free Cargo workspace."""

import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import tomllib
import unittest
from unittest.mock import call, patch

SPEC = importlib.util.spec_from_file_location(
    "verify_rust_vault", Path(__file__).with_name("verify-rust-vault.py"),
)
vault = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(vault)

# The path SDK selects a different 1.x release. The CLI's shared 2.x
# dependency keeps the version selected by the public lock.
PUBLIC_LOCK = f"""version = 4

[[package]]
name = "fixture-vault"
version = "0.1.0"
dependencies = ["quantaegis-sdk", "shared 2.0.0"]

[[package]]
name = "quantaegis-sdk"
version = "{vault.PIN_VERSION}"
source = "{vault.REGISTRY}"
dependencies = ["shared 1.0.0"]

[[package]]
name = "shared"
version = "1.0.0"
source = "{vault.REGISTRY}"

[[package]]
name = "shared"
version = "2.0.0"
source = "{vault.REGISTRY}"
"""


def verify_fixture(directory: Path, *, checkout: bool) -> None:
    # The CI script exercises the real registry SDK and builds both CLI modes.
    # The fixture resolves its checkout dependencies against local sources.
    if checkout:
        subprocess.run(
            ["cargo", "metadata", "--locked", "--offline", "--format-version", "1"],
            cwd=directory, check=True, stdout=subprocess.DEVNULL,
        )


class LockVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.example = root / "example"
        sdk = root / "sdk"
        for folder in (self.example / "src", self.example / "tests", sdk / "src"):
            folder.mkdir(parents=True)
        (self.example / "src/main.rs").touch()
        (sdk / "src/lib.rs").touch()
        (self.example / "Cargo.toml").write_text(
            '[package]\nname = "fixture-vault"\nversion = "0.1.0"\nedition = "2021"\n'
            f'[dependencies]\n{vault.PIN}\nshared = "2"\n',
            encoding="utf-8",
        )
        (sdk / "Cargo.toml").write_text(
            '[package]\nname = "quantaegis-sdk"\nversion = "0.4.0"\nedition = "2021"\n'
            '[dependencies]\nshared = "=1.0.1"\n',
            encoding="utf-8",
        )
        cargo_home = root / "cargo-home"
        cargo_home.mkdir()
        vendor = root / "vendor"
        (cargo_home / "config.toml").write_text(
            '[source.crates-io]\nreplace-with = "fixture"\n'
            f'[source.fixture]\ndirectory = {json.dumps(str(vendor), ensure_ascii=False)}\n',
            encoding="utf-8",
        )
        for version in ("1.0.0", "1.0.1", "2.0.0", "2.0.1"):
            crate = vendor / f"shared-{version}"
            (crate / "src").mkdir(parents=True)
            (crate / "src/lib.rs").touch()
            (crate / "Cargo.toml").write_text(
                f'[package]\nname = "shared"\nversion = "{version}"\nedition = "2021"\n',
                encoding="utf-8",
            )
            (crate / ".cargo-checksum.json").write_text(
                '{"files": {}, "package": null}', encoding="utf-8",
            )
        self.public_lock = self.example / "Cargo.lock"
        self.checkout_lock = self.example / "ci/Cargo.lock"
        self.public_lock.write_bytes(PUBLIC_LOCK.encode("utf-8"))
        self.enterContext(patch.multiple(
            vault, EXAMPLE=self.example, SDK=sdk,
            PUBLIC_LOCK=self.public_lock, CHECKOUT_LOCK=self.checkout_lock,
        ))
        self.verify = self.enterContext(patch.object(vault, "verify", side_effect=verify_fixture))
        self.enterContext(patch.dict("os.environ", {
            "CARGO_HOME": str(cargo_home),
            "CARGO_NET_OFFLINE": "true",
        }))

    def run_verifier(self, *args: str) -> None:
        with patch("sys.argv", ["verify-rust-vault.py", *args]):
            vault.main()

    def test_rejects_missing_or_unstamped_checkout_lock(self) -> None:
        with self.assertRaisesRegex(SystemExit, "--refresh-lock"):
            self.run_verifier()
        self.assertFalse(self.checkout_lock.exists())
        self.checkout_lock.parent.mkdir()
        self.checkout_lock.write_bytes(b"version = 4\n")
        with self.assertRaisesRegex(SystemExit, "--refresh-lock"):
            self.run_verifier()
        self.assertEqual(self.checkout_lock.read_bytes(), b"version = 4\n")
        self.verify.assert_not_called()

    def test_detects_lock_only_update_and_refresh_recovers(self) -> None:
        self.run_verifier("--refresh-lock")
        before = self.checkout_lock.read_bytes()
        packages = tomllib.loads(before.decode("utf-8"))["package"]
        self.assertIn({
            "name": "quantaegis-sdk", "version": "0.4.0", "dependencies": ["shared 1.0.1"],
        }, packages)
        self.assertEqual(
            {p["version"] for p in packages if p["name"] == "shared"}, {"1.0.1", "2.0.0"},
        )

        windows_lock = PUBLIC_LOCK.replace("\n", "\r\n").encode("utf-8")
        self.public_lock.write_bytes(windows_lock)
        self.verify.reset_mock()
        self.run_verifier()
        self.assertEqual(self.verify.call_args_list[0], call(self.example, checkout=False))
        self.assertEqual(self.verify.call_args_list[1].kwargs, {"checkout": True})
        self.assertEqual(self.checkout_lock.read_bytes(), before)
        self.assertEqual(self.public_lock.read_bytes(), windows_lock)

        updated = windows_lock.replace(b"2.0.0", b"2.0.1")
        self.public_lock.write_bytes(updated)
        self.verify.reset_mock()
        with self.assertRaisesRegex(SystemExit, "--refresh-lock"):
            self.run_verifier()
        self.verify.assert_not_called()
        self.assertEqual(self.checkout_lock.read_bytes(), before)
        self.assertEqual(self.public_lock.read_bytes(), updated)

        self.run_verifier("--refresh-lock")
        refreshed = self.checkout_lock.read_bytes()
        packages = tomllib.loads(refreshed.decode("utf-8"))["package"]
        self.assertEqual(
            {p["version"] for p in packages if p["name"] == "shared"}, {"1.0.1", "2.0.1"},
        )
        self.run_verifier()
        self.assertEqual(self.checkout_lock.read_bytes(), refreshed)
        self.assertEqual(self.public_lock.read_bytes(), updated)


if __name__ == "__main__":
    unittest.main()
