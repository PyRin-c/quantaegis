"""Live public-key-only exchanges. All inputs and keys are synthetic."""

import hashlib
import hmac
from itertools import product
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import quantaegis as qa

from verify import message_mu, pinned_key, verify


class OpenSSLInterop(unittest.TestCase):
    exe: str
    env: dict[str, str]

    @classmethod
    def setUpClass(cls) -> None:
        if os.name == "nt" and (
            sys.implementation.name != "cpython" or sys.version_info < (3, 13, 0, "final")
        ):
            raise RuntimeError("Use CPython 3.13+ on Windows for private temporary directories")
        exe = shutil.which(os.environ.get("QUANTAEGIS_OPENSSL") or "openssl")
        if not exe:
            raise RuntimeError("Set QUANTAEGIS_OPENSSL to an OpenSSL 3.5+ executable")
        cls.exe = str(Path(exe).resolve())
        cls.env = dict(os.environ, OPENSSL_CONF="")
        version = subprocess.check_output([cls.exe, "version"], env=cls.env, text=True).strip()
        print(f"Python {sys.version.split()[0]}, QuantAegis {qa.__version__}, {version}", flush=True)
        for segment in version.split("(Library:"):
            match = re.match(r"OpenSSL (\d+)\.(\d+)\.", segment.strip())
            if not match or tuple(map(int, match.groups())) < (3, 5):
                raise RuntimeError("OpenSSL CLI and library must both be 3.5+")

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory(prefix="qa-interop-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.message = self.root / "message"
        self.signature = self.root / "signature"
        self.der = self.root / "public.der"
        self.pem = self.root / "public.pem"
        self.ct = self.root / "ciphertext"

    def openssl(self, command: str, *args: str, reject: bool = False) -> bytes:
        proc = subprocess.run(
            [self.exe, command, "-provider", "default", *args],
            cwd=self.root,
            env=self.env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
        )
        if reject:
            self.assertEqual(proc.returncode, 1)
            self.assertIn(b"Signature Verification Failure", proc.stdout)
        else:
            proc.check_returncode()
        return proc.stdout

    def generate_peer(self, algorithm: str) -> None:
        # Only OpenSSL handles private.pem. No private key import by QuantAegis.
        self.openssl("genpkey", "-algorithm", algorithm, "-out", "private.pem")
        for fmt in ("der", "pem"):
            self.openssl(
                "pkey", "-in", "private.pem", "-pubout", "-outform", fmt.upper(),
                "-out", f"public.{fmt}",
            )

    def sign(self, data: str, *options: str) -> None:
        self.openssl(
            "pkeyutl", "-sign", "-rawin", "-inkey", "private.pem",
            "-in", data, "-out", "signature", *options,
        )

    def check_peer_signature(self) -> None:
        # Test-only pin provisioning from the trusted local key generator.
        pin = hashlib.sha256(self.der.read_bytes()).hexdigest()
        for fmt, key in (("der", self.der), ("pem", self.pem)):
            with self.subTest(encoding=fmt):
                verify(key, fmt, pin, self.message, self.signature)
        # Also verify with the one-shot API, independent of the streaming path.
        pk = pinned_key(self.der.read_bytes(), "der", pin)
        qa.MlDsa65.verify(pk, self.message.read_bytes(), self.signature.read_bytes(), ctx=b"")

    def test_openssl_raw_to_sdk(self) -> None:
        self.generate_peer("ML-DSA-65")
        self.message.write_bytes(bytes(range(256)) * 16)  # 4,096 bytes
        self.sign("message")
        self.check_peer_signature()

    def test_openssl_external_mu_to_sdk(self) -> None:
        self.generate_peer("ML-DSA-65")
        self.message.write_bytes(bytes(range(256)) * 512 + b"\x00")
        algorithm, pk = qa.ml_dsa_public_from_spki_der(self.der.read_bytes())
        self.assertEqual(algorithm, "ML-DSA-65")
        mu = message_mu(pk, self.message)
        self.assertEqual(len(mu), 64)
        (self.root / "mu").write_bytes(mu)
        self.sign("mu", "-pkeyopt", "mu:1")
        self.check_peer_signature()
        with self.assertRaises(qa.VerificationError):
            qa.MlDsa65.verify_mu(pk, bytes([mu[0] ^ 1]) + mu[1:], self.signature.read_bytes())
        # Submitting the representative as a raw message hashes it again.
        self.sign("mu")
        qa.MlDsa65.verify(pk, mu, self.signature.read_bytes())
        with self.assertRaises(qa.VerificationError):
            qa.MlDsa65.verify(pk, self.message.read_bytes(), self.signature.read_bytes())
        for malformed in (mu[:-1], mu + b"\x00"):
            (self.root / "mu").write_bytes(malformed)
            with self.subTest(length=len(malformed)), self.assertRaises(subprocess.CalledProcessError):
                self.sign("mu", "-pkeyopt", "mu:1")

    def test_openssl_context_mismatch(self) -> None:
        self.generate_peer("ML-DSA-65")
        self.message.write_bytes(b"same bytes")
        self.sign("message", "-pkeyopt", "hexcontext-string:00ff")
        pin = hashlib.sha256(self.der.read_bytes()).hexdigest()
        pk = pinned_key(self.der.read_bytes(), "der", pin)
        qa.MlDsa65.verify(pk, self.message.read_bytes(), self.signature.read_bytes(), ctx=b"\x00\xff")
        with self.assertRaises(qa.VerificationError):
            verify(self.der, "der", pin, self.message, self.signature)

    def test_rejects_hash_ml_dsa_as_pure(self) -> None:
        self.generate_peer("ML-DSA-65")
        self.message.write_bytes(b"same message, different domain")
        # FIPS 204 Algorithm 4, lines 15-16 and 23. Supply the SHA-512 test
        # input M' (empty context) directly to OpenSSL without Pure encoding.
        prefix = bytes.fromhex("0100 0609608648016503040203")
        encoded = prefix + hashlib.sha512(self.message.read_bytes()).digest()
        (self.root / "prehash").write_bytes(encoded)
        self.sign("prehash", "-pkeyopt", "message-encoding:0")
        self.openssl(
            "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", "public.der",
            "-sigfile", "signature", "-in", "prehash", "-pkeyopt", "message-encoding:0",
        )
        pin = hashlib.sha256(self.der.read_bytes()).hexdigest()
        # Guard against a peer silently applying Pure encoding to M' again.
        pk = pinned_key(self.der.read_bytes(), "der", pin)
        with self.assertRaises(qa.VerificationError):
            qa.MlDsa65.verify(pk, encoded, self.signature.read_bytes())
        with self.assertRaises(qa.VerificationError):
            verify(self.der, "der", pin, self.message, self.signature)

    def test_sdk_to_openssl(self) -> None:
        pk, sk = qa.MlDsa65.keygen()
        self.der.write_bytes(qa.ml_dsa_public_to_spki_der("ML-DSA-65", pk))
        self.pem.write_bytes(qa.ml_dsa_public_to_spki_pem("ML-DSA-65", pk).encode("ascii"))
        self.message.write_bytes(b"binary\x00\xff\r\n")
        mu = message_mu(pk, self.message)
        (self.root / "mu").write_bytes(mu)
        (self.root / "changed-mu").write_bytes(bytes([mu[0] ^ 1]) + mu[1:])
        (self.root / "changed").write_bytes(self.message.read_bytes() + b"\n")
        signatures = (
            ("sign", qa.MlDsa65.sign(sk, self.message.read_bytes())),
            ("sign_mu", qa.MlDsa65.sign_mu(sk, mu)),
        )
        for (method, sig), fmt in product(signatures, ("der", "pem")):
            with self.subTest(method=method, encoding=fmt):
                args = (
                    "-verify", "-rawin", "-pubin", "-inkey", f"public.{fmt}",
                    "-keyform", fmt.upper(), "-sigfile", "signature",
                )
                self.signature.write_bytes(sig)
                self.openssl("pkeyutl", *args, "-in", "message")
                self.openssl("pkeyutl", *args, "-in", "mu", "-pkeyopt", "mu:1")
                self.openssl("pkeyutl", *args, "-in", "changed", reject=True)
                self.openssl("pkeyutl", *args, "-in", "changed-mu", "-pkeyopt", "mu:1", reject=True)
                # The offline verification command used in the AWS KMS guide.
                self.openssl("dgst", "-verify", f"public.{fmt}", "-signature", "signature", "message")

    def test_openssl_recipient_ml_kem_768(self) -> None:
        self.generate_peer("ML-KEM-768")
        der = self.der.read_bytes()
        with self.assertRaises(qa.UnsupportedAlgorithmError):
            qa.ml_dsa_public_from_spki_der(der)
        # Force the packed ML-KEM coefficients out of range (FIPS 203 §7.2).
        malformed = der[:-qa.MlKem768.EK_LEN] + b"\xff" * qa.MlKem768.EK_LEN
        with self.assertRaises(qa.SerializationError):
            qa.ml_kem_public_from_spki_der(malformed)
        for algorithm, ek in (
            qa.ml_kem_public_from_spki_der(der),
            qa.ml_kem_public_from_spki_pem(self.pem.read_text(encoding="ascii")),
        ):
            self.assertEqual(algorithm, "ML-KEM-768")
            ct, secret = qa.MlKem768.encaps(ek)
            self.assertEqual(len(ct), 1088)
            self.assertEqual(len(secret), 32)
            self.ct.write_bytes(ct)
            args = ("-decap", "-inkey", "private.pem", "-in", "ciphertext", "-secret", "-")
            # Capture the 32 bytes via a pipe. Do not print shared secrets on failure.
            self.assertTrue(hmac.compare_digest(secret, self.openssl("pkeyutl", *args)))
            self.ct.write_bytes(bytes([ct[0] ^ 1]) + ct[1:])
            rejected = self.openssl("pkeyutl", *args)
            self.assertEqual(len(rejected), 32)
            self.assertFalse(hmac.compare_digest(secret, rejected))
            self.assertTrue(hmac.compare_digest(rejected, self.openssl("pkeyutl", *args)))
            self.ct.write_bytes(ct[:-1])
            with self.assertRaises(subprocess.CalledProcessError) as failure:
                self.openssl("pkeyutl", *args)
            self.assertEqual(len(failure.exception.stdout), 0)

    def test_sdk_recipient_ml_kem_768(self) -> None:
        ek, dk = qa.MlKem768.keygen()
        self.der.write_bytes(qa.ml_kem_public_to_spki_der("ML-KEM-768", ek))
        self.pem.write_bytes(qa.ml_kem_public_to_spki_pem("ML-KEM-768", ek).encode("ascii"))
        for fmt in ("der", "pem"):
            secret = self.openssl(
                "pkeyutl", "-encap", "-pubin", "-inkey", f"public.{fmt}",
                "-keyform", fmt.upper(), "-out", "ciphertext", "-secret", "-",
            )
            ct = self.ct.read_bytes()
            self.assertEqual(len(ct), 1088)
            self.assertEqual(len(secret), 32)
            self.assertTrue(hmac.compare_digest(secret, qa.MlKem768.decaps(dk, ct)))
            changed = bytes([ct[0] ^ 1]) + ct[1:]
            rejected = qa.MlKem768.decaps(dk, changed)
            self.assertEqual(len(rejected), 32)
            self.assertFalse(hmac.compare_digest(secret, rejected))
            self.assertTrue(hmac.compare_digest(rejected, qa.MlKem768.decaps(dk, changed)))
            with self.assertRaises(qa.InvalidCiphertextError):
                qa.MlKem768.decaps(dk, ct[:-1])
