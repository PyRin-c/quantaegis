"""Regression checks using only the committed public OpenSSL fixture."""

import base64
import hashlib
from itertools import product
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import quantaegis as qa

from verify import message_mu, pinned_key, verify


HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"
DER = FIXTURES / "public.der"
PEM = FIXTURES / "public.pem"
MESSAGE = FIXTURES / "message.bin"
SIGNATURE = FIXTURES / "signature.bin"
PIN = "de36db17c442b76b6356099eb474fe853383f0e5a2387615981c731ea0fc766d"


class OfflineVerification(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.changed = Path(temp.name) / "changed"
        self.der = DER.read_bytes()
        self.pem = PEM.read_bytes()
        self.pk = pinned_key(self.der, "der", PIN)

    def run_cli(self, *args: str) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [sys.executable, "-I", str(HERE / "verify.py"), *args],
            capture_output=True,
            stdin=subprocess.DEVNULL,
        )

    def cli(
        self,
        key: Path,
        encoding: str,
        pin: str = PIN,
        message: Path = MESSAGE,
        signature: Path = SIGNATURE,
    ) -> subprocess.CompletedProcess[bytes]:
        return self.run_cli(
            "--key", str(key), "--format", encoding, "--pin", pin,
            "--message", str(message), "--signature", str(signature),
        )

    def test_cli_public_fixture(self) -> None:
        self.assertEqual(MESSAGE.read_bytes(), bytes(range(256)) * 16 + b"\x00")
        for key, fmt in ((DER, "der"), (PEM, "pem")):
            with self.subTest(encoding=fmt):
                result = self.cli(key, fmt)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), b"Verified Pure ML-DSA-65")

    def test_cli_mixed_syntax_and_help(self) -> None:
        result = self.run_cli(
            f"--key={DER}", "--format", "der", f"--pin={PIN}",
            "--message", str(MESSAGE), f"--signature={SIGNATURE}",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), b"Verified Pure ML-DSA-65")
        for args in (("-h",), ("--pin", "0" * 64, "--help")):
            help_result = self.run_cli(*args)
            self.assertEqual(help_result.returncode, 0)
            self.assertIn(b"--signature", help_result.stdout)
            self.assertNotIn(b"Verified Pure ML-DSA-65", help_result.stdout)

    def test_cli_each_option_must_appear_once(self) -> None:
        # Each pair contains the trusted fixture value and a different legal argument.
        options = {
            "--pin": (PIN, "0" * 64),
            "--key": (str(DER), str(PEM)),
            "--format": ("der", "pem"),
            "--message": (str(MESSAGE), str(DER)),
            "--signature": (str(SIGNATURE), str(DER)),
        }
        for name, (valid, other) in options.items():
            rest = [
                arg for opt, (value, _) in options.items() if opt != name for arg in (opt, value)
            ]
            pairs = ((valid, valid), (valid, other), (other, valid))
            for (first, last), join_first, join_last in product(pairs, (False, True), (False, True)):
                with self.subTest(
                    option=name, same=first == last, valid_first=first == valid,
                    joined=(join_first, join_last),
                ):
                    before = [f"{name}={first}"] if join_first else [name, first]
                    after = [f"{name}={last}"] if join_last else [name, last]
                    result = self.run_cli(*before, *rest, *after)
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(result.stdout, b"")
                    self.assertIn(b"specify this option only once", result.stderr)
                    self.assertNotIn(b"Verified Pure ML-DSA-65", result.stderr)
                    self.assertNotIn(PIN.encode(), result.stderr)
                    self.assertNotIn(b"0" * 64, result.stderr)
                    self.assertNotIn(str(FIXTURES).encode(), result.stderr)

    def test_cli_rejects_bad_inputs_without_traceback(self) -> None:
        self.assertEqual(self.cli(DER, "raw").returncode, 2)
        missing = self.changed
        for result in (
            self.cli(DER, "pem"),
            self.cli(DER, "der", "0" * 64),
            self.cli(DER, "der", message=missing),
            self.cli(DER, "der", message=DER),
            self.cli(DER, "der", signature=DER),
        ):
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, b"")
            self.assertEqual(result.stderr.strip(), b"Verification failed")

    def test_rejects_untrusted_or_malformed_pin(self) -> None:
        for pin in ("", PIN[:-1], PIN + "0", "z" * 64, "0" * 64, PIN + "\n"):
            with self.subTest(length=len(pin)), self.assertRaisesRegex(ValueError, "untrusted"):
                pinned_key(self.der, "der", pin)
        self.assertEqual(pinned_key(self.pem, "pem", PIN.upper()), self.pk)

    def test_rejects_key_substitution_even_with_matching_signature(self) -> None:
        pk, sk = qa.MlDsa65.keygen()
        other = qa.ml_dsa_public_to_spki_der("ML-DSA-65", pk)
        other_pin = hashlib.sha256(other).hexdigest()
        self.changed.write_bytes(other)
        # A trusted but wrong key fails the actual signature check.
        with self.assertRaises(qa.VerificationError):
            verify(self.changed, "der", other_pin, MESSAGE, SIGNATURE)
        signature = self.changed.with_name("replacement.sig")
        signature.write_bytes(qa.MlDsa65.sign(sk, MESSAGE.read_bytes()))
        verify(self.changed, "der", other_pin, MESSAGE, signature)
        with self.assertRaisesRegex(ValueError, "untrusted"):
            verify(self.changed, "der", PIN, MESSAGE, signature)

    def test_rejects_mislabeled_or_raw_keys(self) -> None:
        for data, fmt in (
            (self.der, "pem"),
            (self.pem, "der"),
            (self.pk, "der"),
            (self.pem.replace(b"PUBLIC KEY", b"CERTIFICATE"), "pem"),
        ):
            with self.subTest(encoding=fmt), self.assertRaises(ValueError):
                pinned_key(data, fmt, PIN)

    def test_pem_line_endings(self) -> None:
        for pem in (self.pem.removesuffix(b"\n"), self.pem.replace(b"\n", b"\r\n")):
            self.assertEqual(pinned_key(pem, "pem", PIN), self.pk)

    def test_rejects_pem_extras_or_damage(self) -> None:
        for pem in (
            self.pem * 2, b"extra\n" + self.pem, self.pem + b"x", self.pem + b"\n",
            self.pem.replace(b"\n", b"\n!", 1), self.pem + b"\xff",
        ):
            with self.subTest(length=len(pem)), self.assertRaises(ValueError):
                pinned_key(pem, "pem", PIN)

    def test_rejects_der_extras_or_damage(self) -> None:
        for der in (
            self.der * 2, self.der + b"\x00", self.der[:-1], b"",
            self.der[:21] + b"\x01" + self.der[22:],  # nonzero unused bits
        ):
            with self.subTest(length=len(der)), self.assertRaises(qa.SerializationError):
                pinned_key(der, "der", PIN)

    def test_rejects_null_parameters(self) -> None:
        # Fixed malformed RFC 9881 SPKI, including the two extra bytes in both
        # enclosing lengths. The correct raw key and OID are unchanged.
        der = bytes.fromhex("308207b4300d06096086480165030403120500038207a100") + self.pk
        with self.assertRaises(qa.SerializationError):
            pinned_key(der, "der", PIN)

    def test_rejects_unknown_oid(self) -> None:
        der = self.der[:16] + b"\x7f" + self.der[17:]
        with self.assertRaises(qa.UnsupportedAlgorithmError):
            pinned_key(der, "der", PIN)

    def test_rejects_valid_wrong_parameter_set(self) -> None:
        # ML-DSA-87 passes the default security policy. Require exactly 65.
        pk, _ = qa.MlDsa87.keygen()
        der = qa.ml_dsa_public_to_spki_der("ML-DSA-87", pk)
        with self.assertRaisesRegex(ValueError, "expected ML-DSA-65"):
            pinned_key(der, "der", hashlib.sha256(der).hexdigest())

    def test_rejects_oversized_key_before_decoding(self) -> None:
        self.changed.write_bytes(self.pem + bytes(8192))
        with self.assertRaisesRegex(ValueError, "oversized"):
            verify(self.changed, "pem", PIN, MESSAGE, SIGNATURE)

    def test_rejects_truncated_appended_or_base64_signature(self) -> None:
        sig = SIGNATURE.read_bytes()
        for data in (b"", sig[:-1], sig + b"\x00", base64.b64encode(sig)):
            self.changed.write_bytes(data)
            with self.subTest(length=len(data)), self.assertRaisesRegex(ValueError, "length|oversized"):
                verify(DER, "der", PIN, MESSAGE, self.changed)

    def test_rejects_tampered_signature(self) -> None:
        sig = SIGNATURE.read_bytes()
        self.changed.write_bytes(bytes([sig[0] ^ 1]) + sig[1:])
        with self.assertRaises(qa.VerificationError):
            verify(DER, "der", PIN, MESSAGE, self.changed)

    def test_rejects_message_change_digest_or_mu_as_original(self) -> None:
        data = MESSAGE.read_bytes()
        for message in (
            data[:-1], data + b"\n", b"\x01" + data[1:],
            hashlib.sha512(data).digest(), message_mu(self.pk, MESSAGE),
        ):
            self.changed.write_bytes(message)
            with self.subTest(length=len(message)), self.assertRaises(qa.VerificationError):
                verify(DER, "der", PIN, self.changed, SIGNATURE)
