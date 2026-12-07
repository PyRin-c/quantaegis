"""Automated positive and negative tests for examples/openssl-x509-interop/."""

from __future__ import annotations

import os
from pathlib import Path
import re
import sys
import unittest

EXAMPLE_DIR = Path(__file__).resolve().parents[1]
if str(EXAMPLE_DIR) not in sys.path:
    sys.path.insert(0, str(EXAMPLE_DIR))

from quantaegis import (  # noqa: E402
    InvalidKeyError,
    MlDsa65,
    VerificationError,
    ml_dsa_public_from_spki_pem,
    ml_dsa_seed_to_pkcs8_pem,
)
import x509_interop as interop  # noqa: E402


class TestOpenSslX509Interop(unittest.TestCase):
    openssl_exe: str
    openssl_version: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.openssl_exe = interop.resolve_openssl_executable()
        cls.openssl_version = interop.ensure_supported_openssl(cls.openssl_exe)

    def test_version_parser_checks_both_cli_and_library(self) -> None:
        self.assertTrue(
            interop.is_supported_openssl_version(
                "OpenSSL 3.5.0 8 Apr 2025 (Library: OpenSSL 3.5.0 8 Apr 2025)"
            )
        )
        self.assertTrue(
            interop.is_supported_openssl_version(
                "OpenSSL 4.1.0 23 Oct 2026 (Library: OpenSSL 4.1.0 23 Oct 2026)"
            )
        )
        self.assertFalse(
            interop.is_supported_openssl_version(
                "OpenSSL 3.4.1 11 Feb 2025 (Library: OpenSSL 3.4.1 11 Feb 2025)"
            )
        )
        self.assertFalse(
            interop.is_supported_openssl_version(
                "OpenSSL 3.5.0 8 Apr 2025 (Library: OpenSSL 3.0.13 30 Jan 2024)"
            )
        )

    def test_expanded_keygen_secret_cannot_be_passed_as_pkcs8_seed(self) -> None:
        """MlDsa65.keygen() returns expanded sk (4,032 B), not a 32-byte seed."""
        _, expanded_sk = MlDsa65.keygen()
        self.assertEqual(len(expanded_sk), MlDsa65.SK_LEN)
        with self.assertRaises(InvalidKeyError):
            ml_dsa_seed_to_pkcs8_pem(interop.ALGORITHM_INPUT, expanded_sk)

    def test_end_to_end_x509_chain_and_app_signature(self) -> None:
        """Full happy path + X.509v3 extension assertions + SPKI key binding."""
        result = interop.run_interop_workflow(openssl_exe=self.openssl_exe)

        self.assertEqual(result.decoded_algorithm, interop.EXPECTED_ALGORITHM)
        self.assertEqual(len(result.extracted_pk), MlDsa65.PK_LEN)
        self.assertEqual(len(result.app_signature), MlDsa65.SIG_LEN)

        # Verify expected X.509v3 extensions on both CA and leaf certificates.
        with interop.private_workdir() as workdir:
            ca_path = workdir / "ca.crt.pem"
            leaf_path = workdir / "leaf.crt.pem"
            ca_path.write_text(result.ca_cert_pem, encoding="utf-8")
            leaf_path.write_text(result.leaf_cert_pem, encoding="utf-8")

            ca_text = interop.run_openssl(
                self.openssl_exe,
                ["x509", "-provider", "default", "-in", str(ca_path), "-text", "-noout"],
                cwd=workdir,
            ).stdout
            self.assertRegex(ca_text, r"Signature Algorithm:\s*ML-DSA-65")
            self.assertRegex(ca_text, r"X509v3 Basic Constraints:\s*critical")
            self.assertIn("CA:TRUE", ca_text)
            self.assertRegex(ca_text, r"X509v3 Key Usage:\s*critical")
            self.assertIn("Certificate Sign", ca_text)
            self.assertIn("X509v3 Subject Key Identifier", ca_text)

            leaf_text = interop.run_openssl(
                self.openssl_exe,
                ["x509", "-provider", "default", "-in", str(leaf_path), "-text", "-noout"],
                cwd=workdir,
            ).stdout
            self.assertRegex(leaf_text, r"Signature Algorithm:\s*ML-DSA-65")
            self.assertRegex(leaf_text, r"X509v3 Basic Constraints:\s*critical")
            self.assertIn("CA:FALSE", leaf_text)
            self.assertRegex(leaf_text, r"X509v3 Key Usage:\s*critical")
            self.assertIn("Digital Signature", leaf_text)
            self.assertNotIn("Certificate Sign", leaf_text)
            self.assertIn("X509v3 Authority Key Identifier", leaf_text)

    def test_negative_1_tampered_csr_signature_rejected(self) -> None:
        """Negative test 1: syntactically valid CSR with 1-bit signature tamper is rejected."""
        leaf_keys = interop.generate_mldsa65_seed_keypair()
        with interop.private_workdir() as workdir:
            leaf_key_path = workdir / "leaf.key.pem"
            valid_csr_path = workdir / "leaf.csr.pem"
            tampered_csr_path = workdir / "leaf.tampered.csr.pem"

            interop.write_private_text(leaf_key_path, leaf_keys.pkcs8_pem)
            interop.create_leaf_csr(
                self.openssl_exe,
                leaf_key_path=leaf_key_path,
                leaf_csr_path=valid_csr_path,
                cwd=workdir,
            )
            interop.verify_csr(self.openssl_exe, csr_path=valid_csr_path, cwd=workdir)

            tampered_pem = interop.tamper_csr_signature_bit(
                valid_csr_path.read_text(encoding="utf-8")
            )
            tampered_csr_path.write_text(tampered_pem, encoding="utf-8")

            # Confirm the tampered CSR is still syntactically valid ASN.1/PEM.
            parse_proc = interop.run_openssl(
                self.openssl_exe,
                ["req", "-provider", "default", "-in", str(tampered_csr_path), "-noout", "-subject"],
                cwd=workdir,
                check=False,
            )
            self.assertEqual(
                parse_proc.returncode,
                0,
                f"Tampered CSR should remain syntactically valid; stderr={parse_proc.stderr}",
            )

            # OpenSSL must reject its signature.
            verify_proc = interop.verify_csr(
                self.openssl_exe,
                csr_path=tampered_csr_path,
                cwd=workdir,
                check=False,
            )
            self.assertNotEqual(
                verify_proc.returncode,
                0,
                "OpenSSL unexpectedly accepted a CSR with a tampered signature byte",
            )

    def test_negative_2_leaf_signed_by_other_ca_rejected(self) -> None:
        """Negative test 2: leaf certificate issued by a different CA is rejected."""
        trusted_ca_keys = interop.generate_mldsa65_seed_keypair()
        rogue_ca_keys = interop.generate_mldsa65_seed_keypair()
        leaf_keys = interop.generate_mldsa65_seed_keypair()

        with interop.private_workdir() as workdir:
            trusted_ca_key = workdir / "trusted-ca.key.pem"
            trusted_ca_cert = workdir / "trusted-ca.crt.pem"
            rogue_ca_key = workdir / "rogue-ca.key.pem"
            rogue_ca_cert = workdir / "rogue-ca.crt.pem"
            rogue_serial = workdir / "rogue-ca.srl"
            leaf_key = workdir / "leaf.key.pem"
            leaf_csr = workdir / "leaf.csr.pem"
            rogue_leaf_cert = workdir / "rogue-leaf.crt.pem"

            interop.write_private_text(trusted_ca_key, trusted_ca_keys.pkcs8_pem)
            interop.write_private_text(rogue_ca_key, rogue_ca_keys.pkcs8_pem)
            interop.write_private_text(leaf_key, leaf_keys.pkcs8_pem)

            interop.create_ca_certificate(
                self.openssl_exe,
                ca_key_path=trusted_ca_key,
                ca_cert_path=trusted_ca_cert,
                subject="/CN=QuantAegis Trusted CA",
                cwd=workdir,
            )
            interop.create_ca_certificate(
                self.openssl_exe,
                ca_key_path=rogue_ca_key,
                ca_cert_path=rogue_ca_cert,
                subject="/CN=QuantAegis Rogue CA",
                cwd=workdir,
            )
            interop.create_leaf_csr(
                self.openssl_exe,
                leaf_key_path=leaf_key,
                leaf_csr_path=leaf_csr,
                cwd=workdir,
            )
            interop.issue_leaf_certificate(
                self.openssl_exe,
                leaf_csr_path=leaf_csr,
                ca_cert_path=rogue_ca_cert,
                ca_key_path=rogue_ca_key,
                serial_path=rogue_serial,
                leaf_cert_path=rogue_leaf_cert,
                cwd=workdir,
            )

            # Sanity: the rogue leaf verifies against the rogue CA...
            interop.verify_certificate_chain(
                self.openssl_exe,
                ca_cert_path=rogue_ca_cert,
                leaf_cert_path=rogue_leaf_cert,
                cwd=workdir,
            )

            # ...but MUST be rejected against the trusted CA.
            rejected = interop.verify_certificate_chain(
                self.openssl_exe,
                ca_cert_path=trusted_ca_cert,
                leaf_cert_path=rogue_leaf_cert,
                cwd=workdir,
                check=False,
            )
            self.assertNotEqual(
                rejected.returncode,
                0,
                "OpenSSL unexpectedly trusted a leaf certificate signed by another CA",
            )

    def test_negative_3_app_message_signature_and_ctx_tampering_rejected(self) -> None:
        """Negative test 3: message 1-bit tamper, signature 1-bit tamper, and wrong ctx fail."""
        result = interop.run_interop_workflow(openssl_exe=self.openssl_exe)
        alg, raw_pk = ml_dsa_public_from_spki_pem(result.leaf_spki_pem)
        self.assertEqual(alg, interop.EXPECTED_ALGORITHM)
        self.assertEqual(raw_pk, result.extracted_pk)

        # 3a. 1-bit tamper in application message
        bad_msg = bytearray(result.app_message)
        bad_msg[-1] ^= 0x01
        with self.assertRaises(VerificationError):
            MlDsa65.verify(raw_pk, bytes(bad_msg), result.app_signature, ctx=result.app_ctx)

        # 3b. 1-bit tamper in ML-DSA-65 signature
        bad_sig = bytearray(result.app_signature)
        bad_sig[len(bad_sig) // 2] ^= 0x01
        with self.assertRaises(VerificationError):
            MlDsa65.verify(raw_pk, result.app_message, bytes(bad_sig), ctx=result.app_ctx)

        # 3c. Wrong application context (empty ctx and different non-empty ctx)
        with self.assertRaises(VerificationError):
            MlDsa65.verify(raw_pk, result.app_message, result.app_signature, ctx=b"")
        with self.assertRaises(VerificationError):
            MlDsa65.verify(
                raw_pk,
                result.app_message,
                result.app_signature,
                ctx=b"quantaegis-example-x509-app-v2",
            )

    def test_windows_private_tempdir_version_guard(self) -> None:
        """Windows runtime must reject CPython versions without private mkdtemp ACLs."""
        rejected_versions = [
            (3, 9, 20),
            (3, 10, 0),
            (3, 10, 14),
            (3, 11, 0),
            (3, 11, 9),
            (3, 12, 0),
            (3, 12, 3),
        ]
        for ver in rejected_versions:
            with self.subTest(rejected_windows_cpython=ver):
                self.assertFalse(
                    interop.is_windows_private_tempdir_supported(ver, "cpython")
                )
                with self.assertRaises(RuntimeError):
                    interop.ensure_private_tempdir_supported(
                        os_name="nt", version_info=ver, implementation_name="cpython"
                    )

        # Pre-releases (such as 3.13.0a6 before CVE-2024-4030 landed) and non-CPython
        # implementations on Windows are rejected conservatively.
        prerelease_cases = [
            ((3, 10, 15), "alpha"),
            ((3, 11, 10), "beta"),
            ((3, 12, 4), "candidate"),
            ((3, 13, 0), "alpha"),
            ((3, 13, 0), "beta"),
            ((3, 13, 0), "candidate"),
            ((3, 14, 0), "alpha"),
        ]
        for ver, level in prerelease_cases:
            with self.subTest(rejected_windows_prerelease=(ver, level)):
                self.assertFalse(
                    interop.is_windows_private_tempdir_supported(
                        ver, "cpython", level
                    )
                )
                with self.assertRaises(RuntimeError):
                    interop.ensure_private_tempdir_supported(
                        os_name="nt",
                        version_info=ver,
                        implementation_name="cpython",
                        releaselevel=level,
                    )

        for ver in ((3, 11, 10), (3, 13, 0)):
            with self.subTest(rejected_windows_pypy=ver):
                self.assertFalse(
                    interop.is_windows_private_tempdir_supported(ver, "pypy", "final")
                )
                with self.assertRaises(RuntimeError):
                    interop.ensure_private_tempdir_supported(
                        os_name="nt",
                        version_info=ver,
                        implementation_name="pypy",
                        releaselevel="final",
                    )

        accepted_versions = [
            (3, 10, 15),
            (3, 11, 10),
            (3, 12, 4),
            (3, 13, 0),
            (3, 14, 0),
            (3, 15, 2),
        ]
        for ver in accepted_versions:
            with self.subTest(accepted_windows_cpython=ver):
                self.assertTrue(
                    interop.is_windows_private_tempdir_supported(
                        ver, "cpython", "final"
                    )
                )
                interop.ensure_private_tempdir_supported(
                    os_name="nt",
                    version_info=ver,
                    implementation_name="cpython",
                    releaselevel="final",
                )

        # POSIX enforces 0700/0600 explicitly regardless of Windows CVE-2024-4030 patch level.
        interop.ensure_private_tempdir_supported(
            os_name="posix",
            version_info=(3, 10, 0),
            implementation_name="cpython",
            releaselevel="final",
        )
        interop.ensure_private_tempdir_supported(
            os_name="posix",
            version_info=(3, 13, 0),
            implementation_name="cpython",
            releaselevel="alpha",
        )
        interop.ensure_private_tempdir_supported(
            os_name="posix",
            version_info=(3, 11, 0),
            implementation_name="pypy",
            releaselevel="final",
        )

    def test_csr_requested_extensions_are_not_copied_to_leaf(self) -> None:
        """CA issuance must ignore CSR extensions (`-copy_extensions none`), including SAN/EKU."""
        ca_keys = interop.generate_mldsa65_seed_keypair()
        leaf_keys = interop.generate_mldsa65_seed_keypair()

        with interop.private_workdir() as workdir:
            ca_key = workdir / "ca.key.pem"
            ca_cert = workdir / "ca.crt.pem"
            ca_serial = workdir / "ca.srl"
            leaf_key = workdir / "leaf.key.pem"
            malicious_cnf = workdir / "malicious_req.cnf"
            malicious_csr = workdir / "leaf.malicious.csr.pem"
            leaf_cert = workdir / "leaf.crt.pem"
            control_cert = workdir / "leaf.control_copy.crt.pem"

            interop.write_private_text(ca_key, ca_keys.pkcs8_pem)
            interop.write_private_text(leaf_key, leaf_keys.pkcs8_pem)

            # Append a rogue CSR extension section containing extensions absent
            # from [leaf_ext] (SAN and EKU) in addition to CA:TRUE / keyCertSign.
            base_cnf = interop.OPENSSL_CONF_PATH.read_text(encoding="utf-8")
            malicious_cnf.write_text(
                base_cnf
                + "\n[malicious_req_ext]\n"
                + "basicConstraints = critical, CA:TRUE\n"
                + "keyUsage = critical, keyCertSign\n"
                + "subjectAltName = DNS:rogue.example.invalid\n"
                + "extendedKeyUsage = serverAuth\n",
                encoding="utf-8",
            )

            interop.create_ca_certificate(
                self.openssl_exe,
                ca_key_path=ca_key,
                ca_cert_path=ca_cert,
                cwd=workdir,
            )

            interop.run_openssl(
                self.openssl_exe,
                [
                    "req",
                    "-provider",
                    "default",
                    "-config",
                    str(malicious_cnf),
                    "-new",
                    "-key",
                    str(leaf_key),
                    "-subj",
                    "/CN=Malicious Leaf Requesting Rogue Extensions",
                    "-reqexts",
                    "malicious_req_ext",
                    "-out",
                    str(malicious_csr),
                ],
                config_path=malicious_cnf,
                cwd=workdir,
            )
            interop.verify_csr(self.openssl_exe, csr_path=malicious_csr, cwd=workdir)

            # Confirm the CSR actually carries the non-overlapping SAN and EKU extensions.
            csr_text = interop.run_openssl(
                self.openssl_exe,
                ["req", "-provider", "default", "-in", str(malicious_csr), "-text", "-noout"],
                cwd=workdir,
            ).stdout
            self.assertIn("DNS:rogue.example.invalid", csr_text)
            self.assertIn("TLS Web Server Authentication", csr_text)

            # Production issuance (`-copy_extensions none`) must drop ALL CSR extensions.
            interop.issue_leaf_certificate(
                self.openssl_exe,
                leaf_csr_path=malicious_csr,
                ca_cert_path=ca_cert,
                ca_key_path=ca_key,
                serial_path=ca_serial,
                leaf_cert_path=leaf_cert,
                cwd=workdir,
            )

            leaf_text = interop.run_openssl(
                self.openssl_exe,
                ["x509", "-provider", "default", "-in", str(leaf_cert), "-text", "-noout"],
                cwd=workdir,
            ).stdout
            self.assertIn("CA:FALSE", leaf_text)
            self.assertIn("Digital Signature", leaf_text)
            self.assertNotIn("CA:TRUE", leaf_text)
            self.assertNotIn("Certificate Sign", leaf_text)
            self.assertNotIn("rogue.example.invalid", leaf_text)
            self.assertNotIn("X509v3 Subject Alternative Name", leaf_text)
            self.assertNotIn("TLS Web Server Authentication", leaf_text)
            self.assertNotIn("X509v3 Extended Key Usage", leaf_text)

            # Positive control: with `-copy_extensions copy`, those exact CSR extensions
            # WOULD leak into the leaf certificate, proving this test catches regressions.
            interop.run_openssl(
                self.openssl_exe,
                [
                    "x509",
                    "-provider",
                    "default",
                    "-req",
                    "-in",
                    str(malicious_csr),
                    "-CA",
                    str(ca_cert),
                    "-CAkey",
                    str(ca_key),
                    "-CAcreateserial",
                    "-CAserial",
                    str(ca_serial),
                    "-days",
                    "1",
                    "-extfile",
                    str(interop.OPENSSL_CONF_PATH),
                    "-extensions",
                    "leaf_ext",
                    "-copy_extensions",
                    "copy",
                    "-out",
                    str(control_cert),
                ],
                cwd=workdir,
            )
            control_text = interop.run_openssl(
                self.openssl_exe,
                ["x509", "-provider", "default", "-in", str(control_cert), "-text", "-noout"],
                cwd=workdir,
            ).stdout
            self.assertIn("DNS:rogue.example.invalid", control_text)
            self.assertIn("X509v3 Subject Alternative Name", control_text)
            self.assertIn("TLS Web Server Authentication", control_text)
            self.assertIn("X509v3 Extended Key Usage", control_text)

    @unittest.skipUnless(os.name == "posix", "POSIX file permissions apply on Unix only")
    def test_private_workdir_and_key_file_permissions_on_posix(self) -> None:
        with interop.private_workdir() as workdir:
            self.assertEqual(os.stat(workdir).st_mode & 0o777, 0o700)
            key_path = workdir / "secret.pem"
            interop.write_private_text(key_path, "dummy-secret\n")
            self.assertEqual(os.stat(key_path).st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
