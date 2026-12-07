"""Cross-language verification suite for `examples/c11-ffi-quickstart/`.

Requires only Python's standard library (`unittest`) and `quantaegis`.

Usage:
    python tests/test_quickstart.py --archive path/to/quantaegis-ffi-<ver>-<target>.tar.gz
    python tests/test_quickstart.py --ffi-dir path/to/extracted-quantaegis-ffi-dir
    QUANTAEGIS_FFI_ARCHIVE=... python -m unittest tests/test_quickstart.py
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

EXAMPLE_ROOT = Path(__file__).resolve().parents[1]
PYTHON_DIR = EXAMPLE_ROOT / "python"
if str(PYTHON_DIR) not in sys.path:
    sys.path.insert(0, str(PYTHON_DIR))

from quantaegis import MlDsa65Ed25519, XWing, sha3_256  # noqa: E402

from build_helper import build_quickstart_binary, extract_ffi_archive  # noqa: E402
from manifest_format import (  # noqa: E402
    DEFAULT_MANIFEST_CTX,
    MANIFEST_MAX_BYTES,
    PAYLOAD_MAX_BYTES,
    decode_manifest,
    encode_manifest,
)
from release_signer import run_xwing_exchange, sign_manifest_files  # noqa: E402

# Stage-specific exit codes mirrored from c/quantaegis_quickstart.c
EXIT_OK = 0
EXIT_STAGE_LIMIT = 11
EXIT_STAGE_SIGNATURE = 12
EXIT_STAGE_PARSE = 13
EXIT_STAGE_METADATA = 14
EXIT_STAGE_DIGEST = 15
EXIT_STAGE_KEM = 16

QUANTAEGIS_ERR_INVALID_LENGTH = -2

# Module-level configuration set by CLI flags or environment variables
_ARCHIVE_PATH: Path | None = None
_FFI_DIR: Path | None = None
_EXPECTED_VERSION: str | None = None


def _resolve_ffi_source() -> tuple[Path | None, Path | None]:
    archive = _ARCHIVE_PATH
    ffi_dir = _FFI_DIR
    if archive is None and os.environ.get("QUANTAEGIS_FFI_ARCHIVE"):
        archive = Path(os.environ["QUANTAEGIS_FFI_ARCHIVE"])
    if ffi_dir is None and os.environ.get("QUANTAEGIS_FFI_DIR"):
        ffi_dir = Path(os.environ["QUANTAEGIS_FFI_DIR"])
    return archive, ffi_dir


def _flip_bit(data: bytes, index: int, mask: int = 0x01) -> bytes:
    buf = bytearray(data)
    buf[index] ^= mask
    return bytes(buf)


class TestC11FfiQuickstart(unittest.TestCase):
    """End-to-end Python <-> C11 ABI verification covering Flow 1 and Flow 2."""

    _tmp_ctx: tempfile.TemporaryDirectory[str]
    _work_dir: Path
    _c_binary: Path

    @classmethod
    def setUpClass(cls) -> None:
        archive, ffi_dir = _resolve_ffi_source()
        if archive is None and ffi_dir is None:
            raise unittest.SkipTest(
                "Provide --archive / QUANTAEGIS_FFI_ARCHIVE or --ffi-dir / QUANTAEGIS_FFI_DIR"
            )
        cls._tmp_ctx = tempfile.TemporaryDirectory(prefix="quantaegis-c11-quickstart-")
        cls._work_dir = Path(cls._tmp_ctx.name)
        if archive is not None:
            extracted_root = extract_ffi_archive(archive, cls._work_dir / "extracted")
            # Build inside extracted_root to exercise the archive README's $ORIGIN/@loader_path rpath
            cls._c_binary = build_quickstart_binary(extracted_root, extracted_root)
        else:
            assert ffi_dir is not None
            cls._c_binary = build_quickstart_binary(ffi_dir, cls._work_dir / "bin")

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "_tmp_ctx"):
            cls._tmp_ctx.cleanup()

    def _run_verify(
        self,
        *,
        pk_path: Path,
        manifest_path: Path,
        sig_path: Path,
        payload_path: Path,
        expected_product: str = "quantaegis-agent",
        expected_version: str = "0.2.0",
        ctx: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [
            str(self._c_binary),
            "verify-manifest",
            "--pk",
            str(pk_path),
            "--manifest",
            str(manifest_path),
            "--sig",
            str(sig_path),
            "--payload",
            str(payload_path),
            "--expected-product",
            expected_product,
            "--expected-version",
            expected_version,
        ]
        if ctx is not None:
            cmd.extend(["--ctx", ctx])
        return subprocess.run(cmd, capture_output=True, text=True, check=False)

    # ------------------------------------------------------------------
    # ABI / Version Sanity
    # ------------------------------------------------------------------
    def test_abi_and_version(self) -> None:
        res = subprocess.run(
            [str(self._c_binary), "version"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("abi=1 ", res.stdout)
        expected_ver = _EXPECTED_VERSION or os.environ.get("QUANTAEGIS_EXPECTED_VERSION")
        if expected_ver:
            self.assertIn(f"version={expected_ver}", res.stdout)

    # ------------------------------------------------------------------
    # Flow 1: Offline Distribution Manifest + Real File Verification
    # ------------------------------------------------------------------
    def test_flow1_manifest_positive_and_empty_payload(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            payload = d / "release.bin"
            payload.write_bytes(b"QuantAegis offline release payload v0.2.0\n" * 64)

            pk_path, manifest_path, sig_path = sign_manifest_files(
                payload_path=payload,
                product="quantaegis-agent",
                version="0.2.0",
                out_dir=d,
            )
            self.assertEqual(pk_path.stat().st_size, 1984)
            self.assertEqual(sig_path.stat().st_size, 3373)

            product, version, digest = decode_manifest(manifest_path.read_bytes())
            self.assertEqual(product, "quantaegis-agent")
            self.assertEqual(version, "0.2.0")
            self.assertEqual(digest, sha3_256(payload.read_bytes()))

            res = self._run_verify(
                pk_path=pk_path,
                manifest_path=manifest_path,
                sig_path=sig_path,
                payload_path=payload,
            )
            self.assertEqual(res.returncode, EXIT_OK, msg=res.stderr)
            self.assertIn("[ok] verified manifest and payload", res.stdout)

            # Empty 0-byte payload also verifies cleanly (exercises NULL-allowed input_len == 0)
            empty_payload = d / "empty.bin"
            empty_payload.write_bytes(b"")
            pk2, man2, sig2 = sign_manifest_files(
                payload_path=empty_payload,
                product="quantaegis-agent",
                version="0.2.0",
                out_dir=d / "empty",
            )
            res_empty = self._run_verify(
                pk_path=pk2,
                manifest_path=man2,
                sig_path=sig2,
                payload_path=empty_payload,
            )
            self.assertEqual(res_empty.returncode, EXIT_OK, msg=res_empty.stderr)

    def test_flow1_negative_stage_by_stage(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            payload_bytes = b"authentic firmware image bytes" * 32
            payload = d / "payload.bin"
            payload.write_bytes(payload_bytes)

            pk, sk = MlDsa65Ed25519.keygen()
            digest = sha3_256(payload_bytes)
            manifest = encode_manifest("quantaegis-agent", "0.2.0", digest)
            sig = MlDsa65Ed25519.sign(sk, manifest, ctx=DEFAULT_MANIFEST_CTX)

            pk_path = d / "pk.bin"
            manifest_path = d / "manifest.bin"
            sig_path = d / "manifest.sig"
            pk_path.write_bytes(pk)
            manifest_path.write_bytes(manifest)
            sig_path.write_bytes(sig)

            # 1. Manifest 1-bit tamper -> rejected at Stage 2 (signature)
            bad_manifest = d / "manifest_tampered.bin"
            bad_manifest.write_bytes(_flip_bit(manifest, 10))
            res = self._run_verify(
                pk_path=pk_path,
                manifest_path=bad_manifest,
                sig_path=sig_path,
                payload_path=payload,
            )
            self.assertEqual(res.returncode, EXIT_STAGE_SIGNATURE, msg=res.stderr)
            self.assertIn("[stage:signature]", res.stderr)

            # 2. Signature PQ-half (ML-DSA-65, byte 0) 1-bit tamper -> Stage 2
            bad_sig_pq = d / "sig_pq_tampered.bin"
            bad_sig_pq.write_bytes(_flip_bit(sig, 0))
            res = self._run_verify(
                pk_path=pk_path,
                manifest_path=manifest_path,
                sig_path=bad_sig_pq,
                payload_path=payload,
            )
            self.assertEqual(res.returncode, EXIT_STAGE_SIGNATURE, msg=res.stderr)
            self.assertIn("[stage:signature]", res.stderr)

            # 3. Signature Ed25519-half (last byte, 3372) 1-bit tamper -> Stage 2
            bad_sig_ed = d / "sig_ed_tampered.bin"
            bad_sig_ed.write_bytes(_flip_bit(sig, len(sig) - 1))
            res = self._run_verify(
                pk_path=pk_path,
                manifest_path=manifest_path,
                sig_path=bad_sig_ed,
                payload_path=payload,
            )
            self.assertEqual(res.returncode, EXIT_STAGE_SIGNATURE, msg=res.stderr)
            self.assertIn("[stage:signature]", res.stderr)

            # 4. Wrong context string -> Stage 2
            res = self._run_verify(
                pk_path=pk_path,
                manifest_path=manifest_path,
                sig_path=sig_path,
                payload_path=payload,
                ctx="quantaegis-example-manifest-v2",
            )
            self.assertEqual(res.returncode, EXIT_STAGE_SIGNATURE, msg=res.stderr)
            self.assertIn("[stage:signature]", res.stderr)

            # 5. Wrong pinned public key -> Stage 2
            other_pk, _other_sk = MlDsa65Ed25519.keygen()
            other_pk_path = d / "other_pk.bin"
            other_pk_path.write_bytes(other_pk)
            res = self._run_verify(
                pk_path=other_pk_path,
                manifest_path=manifest_path,
                sig_path=sig_path,
                payload_path=payload,
            )
            self.assertEqual(res.returncode, EXIT_STAGE_SIGNATURE, msg=res.stderr)
            self.assertIn("[stage:signature]", res.stderr)

            # 5b. Wrong-length signature / public key -> Stage 2 with QUANTAEGIS_ERR_INVALID_LENGTH (-2)
            short_sig_path = d / "short_sig.bin"
            short_sig_path.write_bytes(sig[:-1])
            res = self._run_verify(
                pk_path=pk_path,
                manifest_path=manifest_path,
                sig_path=short_sig_path,
                payload_path=payload,
            )
            self.assertEqual(res.returncode, EXIT_STAGE_SIGNATURE, msg=res.stderr)
            self.assertIn(f"code={QUANTAEGIS_ERR_INVALID_LENGTH}", res.stderr)

            empty_pk_path = d / "empty_pk.bin"
            empty_pk_path.write_bytes(b"")
            res = self._run_verify(
                pk_path=empty_pk_path,
                manifest_path=manifest_path,
                sig_path=sig_path,
                payload_path=payload,
            )
            self.assertEqual(res.returncode, EXIT_STAGE_SIGNATURE, msg=res.stderr)
            self.assertIn(f"code={QUANTAEGIS_ERR_INVALID_LENGTH}", res.stderr)

            # 6. Signed manifest unchanged, candidate payload modified -> Stage 5 (digest)
            tampered_payload = d / "payload_tampered.bin"
            tampered_payload.write_bytes(_flip_bit(payload_bytes, 0))
            res = self._run_verify(
                pk_path=pk_path,
                manifest_path=manifest_path,
                sig_path=sig_path,
                payload_path=tampered_payload,
            )
            self.assertEqual(res.returncode, EXIT_STAGE_DIGEST, msg=res.stderr)
            self.assertIn("[stage:digest]", res.stderr)

            # 7. Validly signed manifest with wrong `product` -> passes signature & parse, rejected at Stage 4
            wrong_prod_manifest = encode_manifest("other-product", "0.2.0", digest)
            wrong_prod_sig = MlDsa65Ed25519.sign(sk, wrong_prod_manifest, ctx=DEFAULT_MANIFEST_CTX)
            wrong_prod_man_path = d / "wrong_prod.bin"
            wrong_prod_sig_path = d / "wrong_prod.sig"
            wrong_prod_man_path.write_bytes(wrong_prod_manifest)
            wrong_prod_sig_path.write_bytes(wrong_prod_sig)
            res = self._run_verify(
                pk_path=pk_path,
                manifest_path=wrong_prod_man_path,
                sig_path=wrong_prod_sig_path,
                payload_path=payload,
                expected_product="quantaegis-agent",
                expected_version="0.2.0",
            )
            self.assertEqual(res.returncode, EXIT_STAGE_METADATA, msg=res.stderr)
            self.assertIn("[stage:metadata]", res.stderr)
            self.assertIn("product mismatch", res.stderr)

            # 8. Validly signed manifest with wrong `version` -> passes signature & parse, rejected at Stage 4
            wrong_ver_manifest = encode_manifest("quantaegis-agent", "0.1.9", digest)
            wrong_ver_sig = MlDsa65Ed25519.sign(sk, wrong_ver_manifest, ctx=DEFAULT_MANIFEST_CTX)
            wrong_ver_man_path = d / "wrong_ver.bin"
            wrong_ver_sig_path = d / "wrong_ver.sig"
            wrong_ver_man_path.write_bytes(wrong_ver_manifest)
            wrong_ver_sig_path.write_bytes(wrong_ver_sig)
            res = self._run_verify(
                pk_path=pk_path,
                manifest_path=wrong_ver_man_path,
                sig_path=wrong_ver_sig_path,
                payload_path=payload,
                expected_product="quantaegis-agent",
                expected_version="0.2.0",
            )
            self.assertEqual(res.returncode, EXIT_STAGE_METADATA, msg=res.stderr)
            self.assertIn("[stage:metadata]", res.stderr)
            self.assertIn("version mismatch", res.stderr)

            # 9. Validly signed manifest with trailing extra bytes -> passes limit & signature, rejected at Stage 3
            trailing_manifest = manifest + b"\x00"
            self.assertLessEqual(len(trailing_manifest), MANIFEST_MAX_BYTES)
            trailing_sig = MlDsa65Ed25519.sign(sk, trailing_manifest, ctx=DEFAULT_MANIFEST_CTX)
            trailing_man_path = d / "trailing.bin"
            trailing_sig_path = d / "trailing.sig"
            trailing_man_path.write_bytes(trailing_manifest)
            trailing_sig_path.write_bytes(trailing_sig)
            res = self._run_verify(
                pk_path=pk_path,
                manifest_path=trailing_man_path,
                sig_path=trailing_sig_path,
                payload_path=payload,
            )
            self.assertEqual(res.returncode, EXIT_STAGE_PARSE, msg=res.stderr)
            self.assertIn("[stage:parse]", res.stderr)
            self.assertIn("trailing bytes", res.stderr)

            # 10. Oversized manifest (> MANIFEST_MAX_BYTES), even validly signed -> rejected at Stage 1 BEFORE verify
            oversized_manifest = manifest + (b"X" * (MANIFEST_MAX_BYTES + 1 - len(manifest)))
            self.assertEqual(len(oversized_manifest), MANIFEST_MAX_BYTES + 1)
            oversized_sig = MlDsa65Ed25519.sign(sk, oversized_manifest, ctx=DEFAULT_MANIFEST_CTX)
            oversized_man_path = d / "oversized_manifest.bin"
            oversized_sig_path = d / "oversized_manifest.sig"
            oversized_man_path.write_bytes(oversized_manifest)
            oversized_sig_path.write_bytes(oversized_sig)
            res = self._run_verify(
                pk_path=pk_path,
                manifest_path=oversized_man_path,
                sig_path=oversized_sig_path,
                payload_path=payload,
            )
            self.assertEqual(res.returncode, EXIT_STAGE_LIMIT, msg=res.stderr)
            self.assertIn("[stage:limit]", res.stderr)

            # 11. Oversized candidate payload (> PAYLOAD_MAX_BYTES) -> rejected at Stage 1 BEFORE verify/hash
            oversized_payload = d / "oversized_payload.bin"
            oversized_payload.write_bytes(b"\xaa" * (PAYLOAD_MAX_BYTES + 1))
            res = self._run_verify(
                pk_path=pk_path,
                manifest_path=manifest_path,
                sig_path=sig_path,
                payload_path=oversized_payload,
            )
            self.assertEqual(res.returncode, EXIT_STAGE_LIMIT, msg=res.stderr)
            self.assertIn("[stage:limit]", res.stderr)

    # ------------------------------------------------------------------
    # Flow 2: Cross-Language Hybrid Key Exchange (C11 X-Wing <-> Python)
    # ------------------------------------------------------------------
    def test_flow2_normal_responder_public_only_boundary(self) -> None:
        # Positive normal-boundary run: only public ek (1,216 B) and ct (1,120 B) cross processes
        run_xwing_exchange(self._c_binary)

        # Negative normal-boundary run: wrong-length ciphertext rejected by C ABI
        proc = subprocess.Popen(
            [str(self._c_binary), "xwing-responder"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        try:
            ek_line = proc.stdout.readline()
            self.assertTrue(ek_line.startswith("EK "))
            ek = bytes.fromhex(ek_line[3:].strip())
            self.assertEqual(len(ek), XWing.EK_LEN)

            ct, _ss = XWing.encaps(ek)
            truncated_ct = ct[:-1]
            proc.stdin.write(f"CT {truncated_ct.hex()}\n")
            proc.stdin.flush()
            proc.stdin.close()

            reply = proc.stdout.readline().strip()
            rc = proc.wait(timeout=30)
            self.assertEqual(rc, EXIT_STAGE_KEM)
            self.assertTrue(
                reply.startswith(f"DECAPS_ERR {QUANTAEGIS_ERR_INVALID_LENGTH} "),
                msg=f"Unexpected reply: {reply!r}",
            )
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)

    def test_flow2_harness_shared_secret_match_implicit_rejection_and_invalid_lengths(self) -> None:
        proc = subprocess.Popen(
            [str(self._c_binary), "xwing-harness"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        try:
            ek_line = proc.stdout.readline()
            self.assertTrue(ek_line.startswith("EK "), msg=f"Unexpected output: {ek_line!r}")
            ek = bytes.fromhex(ek_line[3:].strip())
            self.assertEqual(len(ek), XWing.EK_LEN)
            XWing.validate_ek(ek)

            def send_cmd(line: str) -> str:
                assert proc.stdin is not None and proc.stdout is not None
                proc.stdin.write(line + "\n")
                proc.stdin.flush()
                return proc.stdout.readline().strip()

            # 1. Valid Python XWing.encaps(ek) -> C11 decaps returns QUANTAEGIS_OK + shared secret MATCH
            ct, ss_py = XWing.encaps(ek)
            self.assertEqual(len(ct), XWing.CT_LEN)
            self.assertEqual(len(ss_py), XWing.SHARED_SECRET_LEN)
            self.assertEqual(send_cmd(f"DECAPS_CHECK {ct.hex()} {ss_py.hex()}"), "RESULT OK MATCH")

            # 2. 1-bit tamper in ML-KEM-768 portion of X-Wing ct (bytes 0..1088) ->
            #    C11 decaps MUST return QUANTAEGIS_OK with a DIFFERENT shared secret (implicit rejection)
            ct_mlkem_tampered = _flip_bit(ct, 0)
            self.assertEqual(
                send_cmd(f"DECAPS_CHECK {ct_mlkem_tampered.hex()} {ss_py.hex()}"),
                "RESULT OK MISMATCH",
            )

            # 3. Wrong-length ciphertexts -> QUANTAEGIS_ERR_INVALID_LENGTH (-2)
            for bad_ct in (ct[:-1], ct + b"\x00", b""):
                reply = send_cmd(f"DECAPS_CHECK {bad_ct.hex()} {ss_py.hex()}")
                self.assertTrue(
                    reply.startswith(f"RESULT ERR {QUANTAEGIS_ERR_INVALID_LENGTH} "),
                    msg=f"Expected INVALID_LENGTH for ct len={len(bad_ct)}, got {reply!r}",
                )

            # 4. Wrong-length encapsulation keys -> QUANTAEGIS_ERR_INVALID_LENGTH (-2)
            self.assertEqual(send_cmd(f"VALIDATE_EK {ek.hex()}"), "RESULT OK")
            for bad_ek in (ek[:-1], ek + b"\x00"):
                reply = send_cmd(f"VALIDATE_EK {bad_ek.hex()}")
                self.assertTrue(
                    reply.startswith(f"RESULT ERR {QUANTAEGIS_ERR_INVALID_LENGTH} "),
                    msg=f"Expected INVALID_LENGTH for ek len={len(bad_ek)}, got {reply!r}",
                )

            proc.stdin.write("QUIT\n")
            proc.stdin.flush()
            proc.stdin.close()
            rc = proc.wait(timeout=30)
            stderr_text = proc.stderr.read()
            self.assertEqual(rc, EXIT_OK, msg=stderr_text)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)


def main(argv: list[str] | None = None) -> int:
    global _ARCHIVE_PATH, _FFI_DIR, _EXPECTED_VERSION
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--archive", type=Path, help="Path to packaged quantaegis-ffi archive (.tar.gz / .zip)")
    group.add_argument("--ffi-dir", type=Path, help="Path to extracted quantaegis-ffi directory")
    parser.add_argument("--expected-version", help="Assert that quantaegis_version_string() matches this version")
    args, remaining = parser.parse_known_args(argv)

    _ARCHIVE_PATH = args.archive
    _FFI_DIR = args.ffi_dir
    _EXPECTED_VERSION = args.expected_version

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestC11FfiQuickstart)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
