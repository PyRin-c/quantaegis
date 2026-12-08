"""Conditional independent ML-DSA-65 interop tests against Node.js >= 24.6.

Node.js introduced ML-DSA ``KeyObject`` and RFC 9964 ``AKP`` JWK support in
Node 24.6.0. On CI runners with Node 22 (or environments without ``node``),
these tests skip automatically with an explanatory reason.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import unittest
from typing import Any

EXAMPLE_DIR = Path(__file__).resolve().parents[1]
if str(EXAMPLE_DIR) not in sys.path:
    sys.path.insert(0, str(EXAMPLE_DIR))

import pqc_jwt_backchannel as mod  # noqa: E402

NODE_PEER_SCRIPT = EXAMPLE_DIR / "node_interop_peer.mjs"
MIN_NODE_VERSION = (24, 6)
_NODE_VER_RE = re.compile(r"v(\d+)\.(\d+)\.(\d+)")


def _detect_node_version() -> tuple[int, int, int] | None:
    node_bin = shutil.which("node")
    if node_bin is None:
        return None
    try:
        proc = subprocess.run(
            [node_bin, "--version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    match = _NODE_VER_RE.search(proc.stdout.strip())
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


DETECTED_NODE_VERSION = _detect_node_version()
HAS_NODE_MLDSA = (
    DETECTED_NODE_VERSION is not None
    and DETECTED_NODE_VERSION[:2] >= MIN_NODE_VERSION
)


def _run_node_peer(payload: dict[str, Any]) -> dict[str, Any]:
    node_bin = shutil.which("node")
    assert node_bin is not None
    proc = subprocess.run(
        [node_bin, str(NODE_PEER_SCRIPT)],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    result: Any = json.loads(proc.stdout)
    assert isinstance(result, dict)
    return result


@unittest.skipUnless(
    HAS_NODE_MLDSA,
    f"Node.js >= 24.6 is required for ML-DSA KeyObject/AKP JWK interop "
    f"(detected: {DETECTED_NODE_VERSION})",
)
class TestNode246MlDsa65Interop(unittest.TestCase):
    """Bidirectional pure ML-DSA-65 AKP JWK + JWS/JWT interop with Node.js >= 24.6."""

    def test_node_verifies_rfc9964_figure4(self) -> None:
        fig4 = mod.load_rfc9964_figure4()
        pub_jwk = mod.parse_private_jwk(fig4["jwk"]).to_public_jwk_dict()
        res = _run_node_peer({"op": "verify_jws", "jwk": pub_jwk, "jws": fig4["jws"]})
        self.assertTrue(res["ok"])

    def test_python_signs_node_verifies_and_rejects_tamper(self) -> None:
        kp = mod.generate_ml_dsa_65_keypair()
        token = mod.issue_backchannel_jwt(
            kp,
            issuer="https://bff.internal.example",
            subject="svc-checkout",
            audience="svc-ledger",
            now=1_780_000_000,
            ttl_seconds=120,
        )
        res = _run_node_peer(
            {"op": "verify_jws", "jwk": kp.to_public_jwk_dict(), "jws": token}
        )
        self.assertTrue(res["ok"])

        # Flip 1 byte in signature -> Node must reject
        h64, p64, s64 = token.split(".")
        raw_sig = bytearray(mod.b64url_decode_strict(s64, label="sig"))
        raw_sig[0] ^= 0x01
        tampered = f"{h64}.{p64}.{mod.b64url_encode(bytes(raw_sig))}"
        res_bad = _run_node_peer(
            {"op": "verify_jws", "jwk": kp.to_public_jwk_dict(), "jws": tampered}
        )
        self.assertFalse(res_bad["ok"])

    def test_node_signs_python_strict_verifier_accepts_and_rejects_tamper(self) -> None:
        issuer = "https://node-peer.internal.example"
        subject = "svc-node-edge"
        audience = "svc-ledger"
        now = 1_780_000_000

        res = _run_node_peer(
            {
                "op": "sign_backchannel_jwt",
                "issuer": issuer,
                "subject": subject,
                "audience": audience,
                "iat": now,
                "exp": now + 120,
                "jti": "node-interop-jti-001",
            }
        )
        self.assertTrue(res["ok"])
        node_pub_jwk = mod.parse_public_jwk(res["public_jwk"])
        self.assertEqual(node_pub_jwk.kid, mod.compute_akp_thumbprint(node_pub_jwk.pub))

        trust = mod.LocalTrustTable()
        trust.register_issuer(issuer, allowed_subjects={subject}, public_keys=[node_pub_jwk])
        verifier = mod.BackchannelJwtVerifier(trust, expected_audience=audience)

        verified = verifier.verify(res["jwt"], now=now + 10)
        self.assertEqual(verified.issuer, issuer)
        self.assertEqual(verified.subject, subject)
        self.assertEqual(verified.jti, "node-interop-jti-001")

        # Flip 1 byte in Node-generated signature -> Python strict verifier must reject
        h64, p64, s64 = res["jwt"].split(".")
        raw_sig = bytearray(mod.b64url_decode_strict(s64, label="sig"))
        raw_sig[-1] ^= 0x01
        tampered = f"{h64}.{p64}.{mod.b64url_encode(bytes(raw_sig))}"
        with self.assertRaises(mod.SignatureVerificationError) as ctx:
            verifier.verify(tampered, now=now + 10)
        self.assertEqual(ctx.exception.code, "invalid_signature")


if __name__ == "__main__":
    unittest.main()
