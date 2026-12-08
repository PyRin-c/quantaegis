"""Comprehensive tests for examples/pqc-jwt-backchannel/pqc_jwt_backchannel.py.

Covers:
- Layer 1 (RFC 9964 Appendix A.1 Figure 4 JWS signature verification + 1-byte tamper
  rejection + raw ASCII signing input preservation + AKP JWK/thumbprint validation)
- Layer 2 (strict backchannel JWT verifier rejecting Figure 4, issuer isolation on
  identical kid, non-string iss/kid pre-lookup checks, wrong typ/alg/aud/sub,
  duplicate JSON keys in header/claims/JWK, NaN/Infinity, b64/crit/jku/jwk/x5u,
  unpadded base64url canonicalization, expiration/clock-skew/max-lifetime, oversized
  inputs, signature-before-claims ordering, and SecurityPolicy.HYBRID_REQUIRED rejection)
- 3-stage zero-downtime key rotation (distinguishing retired kid from expired token)
- BFF 4 KB cookie boundary (98 B Set-Cookie value / 110 B header line) and
  same-fixture ASCII byte length comparison (Ed25519 / ML-DSA-44 / ML-DSA-65 / opaque)
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys
import unittest
from typing import Any

EXAMPLE_DIR = Path(__file__).resolve().parents[1]
if str(EXAMPLE_DIR) not in sys.path:
    sys.path.insert(0, str(EXAMPLE_DIR))

from quantaegis import MlDsa65, PolicyViolationError, SecurityPolicy  # noqa: E402

import pqc_jwt_backchannel as mod  # noqa: E402


def _tamper_b64url_byte(segment: str, byte_index: int = 0) -> str:
    raw = bytearray(mod.b64url_decode_strict(segment, label="tamper target"))
    raw[byte_index] ^= 0x01
    return mod.b64url_encode(bytes(raw))


def _craft_raw_jwt(
    sk: bytes,
    raw_header_json: bytes,
    raw_payload_json: bytes,
) -> str:
    h64 = mod.b64url_encode(raw_header_json)
    p64 = mod.b64url_encode(raw_payload_json)
    signing_input = f"{h64}.{p64}".encode("ascii")
    sig = MlDsa65.sign(sk, signing_input, ctx=b"")
    return f"{h64}.{p64}.{mod.b64url_encode(sig)}"


class TestLayer1Rfc9964Jws(unittest.TestCase):
    """Layer 1: RFC 9964 Appendix A.1 Figure 4 & AKP JWK compliance."""

    fig4: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.fig4 = mod.load_rfc9964_figure4()

    def test_figure4_key_derivation_thumbprint_and_jws_verify(self) -> None:
        seed = bytes.fromhex(self.fig4["priv"])
        self.assertEqual(len(seed), 32)

        priv_kp = mod.parse_private_jwk(self.fig4["jwk"])
        self.assertEqual(priv_kp.seed, seed)
        self.assertEqual(priv_kp.pk, bytes.fromhex(self.fig4["raw_public_key"]))
        self.assertEqual(len(priv_kp.pk), MlDsa65.PK_LEN)

        # RFC 7638 / RFC 9964 §6 AKP JWK Thumbprint matches Figure 4 kid verbatim.
        thumbprint = mod.compute_akp_thumbprint(priv_kp.pk)
        self.assertEqual(thumbprint, self.fig4["jwk"]["kid"])
        self.assertEqual(thumbprint, "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM")

        # Layer 1 JWS verifies raw ASCII protected64.payload64 without re-serialization.
        pub_jwk = priv_kp.public_jwk()
        verified = mod.verify_jws_compact(self.fig4["jws"], pub_jwk)
        self.assertEqual(verified.signing_input, bytes.fromhex(self.fig4["raw_to_be_signed"]))
        self.assertEqual(verified.signature, bytes.fromhex(self.fig4["raw_signature"]))
        self.assertEqual(len(verified.signature), MlDsa65.SIG_LEN)
        self.assertEqual(
            verified.payload.decode("utf-8"),
            "It\u2019s a dangerous business, Frodo, going out your door.",
        )

        # Also verify through single-key AgileSignature.verify_with_keyring path.
        verified_agile = mod.verify_jws_compact(
            self.fig4["jws"],
            pub_jwk,
            use_agile_keyring=True,
            policy=SecurityPolicy.CRYPTREC_CATEGORY3_PLUS,
        )
        self.assertEqual(verified_agile.payload, verified.payload)

    def test_figure4_1_byte_tamper_rejected(self) -> None:
        pub_jwk = mod.parse_private_jwk(self.fig4["jwk"]).public_jwk()
        h64, p64, s64 = self.fig4["jws"].split(".")

        # Tamper 1 byte in signature
        tampered_sig = f"{h64}.{p64}.{_tamper_b64url_byte(s64, 17)}"
        with self.assertRaises(mod.SignatureVerificationError) as ctx:
            mod.verify_jws_compact(tampered_sig, pub_jwk)
        self.assertEqual(ctx.exception.code, "invalid_signature")

        # Tamper 1 byte in payload
        tampered_payload = f"{h64}.{_tamper_b64url_byte(p64, 0)}.{s64}"
        with self.assertRaises(mod.SignatureVerificationError) as ctx:
            mod.verify_jws_compact(tampered_payload, pub_jwk)
        self.assertEqual(ctx.exception.code, "invalid_signature")

        # Tamper 1 byte in protected header (preserving valid JSON with whitespace)
        raw_hdr = mod.b64url_decode_strict(h64, label="hdr")
        padded_hdr = mod.b64url_encode(raw_hdr + b" ")
        tampered_hdr = f"{padded_hdr}.{p64}.{s64}"
        with self.assertRaises(mod.SignatureVerificationError) as ctx:
            mod.verify_jws_compact(tampered_hdr, pub_jwk)
        self.assertEqual(ctx.exception.code, "invalid_signature")

    def test_jws_verifies_non_canonical_json_whitespace_without_reserializing(self) -> None:
        kp = mod.generate_ml_dsa_65_keypair()
        raw_hdr = b'{ "alg" : "ML-DSA-65" , "kid" : "' + kp.kid.encode("ascii") + b'" }'
        raw_payload = b'{ "msg" : "keep exact wire bytes" }'
        token = _craft_raw_jwt(kp.sk, raw_hdr, raw_payload)
        verified = mod.verify_jws_compact(token, kp.public_jwk())
        self.assertEqual(verified.payload, raw_payload)

    def test_jwk_validation_rejects_priv_in_public_and_duplicate_keys_and_bad_lengths(self) -> None:
        kp = mod.generate_ml_dsa_65_keypair()

        # RFC 9964 §3: priv MUST NOT appear in public JWK
        with self.assertRaises(mod.MalformedJwkError) as ctx:
            mod.parse_public_jwk(kp.to_private_jwk_dict())
        self.assertEqual(ctx.exception.code, "public_jwk_contains_priv")

        # Duplicate JSON key in public JWK
        pub_b64 = mod.b64url_encode(kp.pk)
        dup_jwk_json = (
            f'{{"kty":"AKP","alg":"ML-DSA-65","alg":"ML-DSA-65",'
            f'"pub":"{pub_b64}","kid":"{kp.kid}"}}'
        )
        with self.assertRaises(mod.MalformedJwkError) as ctx:
            mod.parse_public_jwk(dup_jwk_json)
        self.assertEqual(ctx.exception.code, "duplicate_json_key")

        # Composite or non-ML-DSA-65 alg rejected
        for bad_alg in ("MLDSA65-Ed25519", "ML-DSA-44", "ML-DSA-87", "EdDSA"):
            bad_jwk = dict(kp.to_public_jwk_dict(), alg=bad_alg)
            with self.subTest(bad_alg=bad_alg):
                with self.assertRaises(mod.MalformedJwkError) as ctx:
                    mod.parse_public_jwk(bad_jwk)
                self.assertEqual(ctx.exception.code, "unsupported_jwk_alg")

        # Wrong priv seed length (e.g. expanded 4,032-byte sk instead of 32-byte seed)
        expanded_priv_jwk = dict(kp.to_private_jwk_dict(), priv=mod.b64url_encode(kp.sk))
        with self.assertRaises(mod.MalformedJwkError) as ctx:
            mod.parse_private_jwk(expanded_priv_jwk)
        self.assertEqual(ctx.exception.code, "invalid_jwk_priv_len")

        # Mismatched pub vs priv seed
        other = mod.generate_ml_dsa_65_keypair()
        mismatched = dict(kp.to_private_jwk_dict(), pub=mod.b64url_encode(other.pk))
        with self.assertRaises(mod.MalformedJwkError) as ctx:
            mod.parse_private_jwk(mismatched)
        self.assertEqual(ctx.exception.code, "jwk_pub_priv_mismatch")


class TestLayer2StrictBackchannelJwt(unittest.TestCase):
    """Layer 2: Strict RFC 9964 + RFC 8725 backchannel JWT verifier & rotation."""

    def setUp(self) -> None:
        self.issuer_a = "https://bff-a.internal.example"
        self.issuer_b = "https://bff-b.internal.example"
        self.audience = "svc-ledger"
        self.now = 1_780_000_000
        self.kp_a1 = mod.generate_ml_dsa_65_keypair(kid="shared-kid-01")
        self.kp_b1 = mod.generate_ml_dsa_65_keypair(kid="shared-kid-01")

        self.trust = mod.LocalTrustTable()
        self.trust.register_issuer(
            self.issuer_a,
            allowed_subjects={"svc-checkout", "svc-orders"},
            public_keys=[self.kp_a1.public_jwk()],
        )
        self.trust.register_issuer(
            self.issuer_b,
            allowed_subjects={"svc-billing"},
            public_keys=[self.kp_b1.public_jwk()],
        )
        self.verifier = mod.BackchannelJwtVerifier(
            self.trust,
            expected_audience=self.audience,
            clock_skew_seconds=30,
            max_lifetime_seconds=300,
        )

    def test_rfc9964_figure4_intentionally_rejected_by_strict_jwt_verifier(self) -> None:
        fig4 = mod.load_rfc9964_figure4()
        fig4_pub = mod.parse_private_jwk(fig4["jwk"]).public_jwk()
        trust = mod.LocalTrustTable()
        trust.register_issuer(
            "https://rfc9964.example",
            allowed_subjects={"frodo"},
            public_keys=[fig4_pub],
        )
        strict_verifier = mod.BackchannelJwtVerifier(trust, expected_audience=self.audience)
        with self.assertRaises(mod.HeaderValidationError) as ctx:
            strict_verifier.verify(fig4["jws"], now=self.now)
        self.assertEqual(ctx.exception.code, "invalid_typ")

    def test_valid_jwt_accepted_by_both_direct_and_single_key_agile_verifier(self) -> None:
        token = mod.issue_backchannel_jwt(
            self.kp_a1,
            issuer=self.issuer_a,
            subject="svc-checkout",
            audience=self.audience,
            now=self.now,
            ttl_seconds=120,
        )
        verified = self.verifier.verify(token, now=self.now + 10)
        self.assertEqual(verified.issuer, self.issuer_a)
        self.assertEqual(verified.subject, "svc-checkout")
        self.assertEqual(verified.audience, self.audience)
        self.assertEqual(verified.kid, self.kp_a1.kid)
        self.assertEqual(verified.alg, mod.ALG_ML_DSA_65)

        agile_verifier = mod.BackchannelJwtVerifier(
            self.trust,
            expected_audience=self.audience,
            use_agile_keyring=True,
            policy=SecurityPolicy.CRYPTREC_CATEGORY3_PLUS,
        )
        verified_agile = agile_verifier.verify(token, now=self.now + 10)
        self.assertEqual(verified_agile.jti, verified.jti)

    def test_hybrid_required_policy_rejects_pure_mldsa65_on_both_paths(self) -> None:
        token = mod.issue_backchannel_jwt(
            self.kp_a1,
            issuer=self.issuer_a,
            subject="svc-checkout",
            audience=self.audience,
            now=self.now,
            ttl_seconds=120,
        )
        for use_agile in (False, True):
            with self.subTest(layer="jwt", use_agile_keyring=use_agile):
                hybrid_verifier = mod.BackchannelJwtVerifier(
                    self.trust,
                    expected_audience=self.audience,
                    use_agile_keyring=use_agile,
                    policy=SecurityPolicy.HYBRID_REQUIRED,
                )
                with self.assertRaises(PolicyViolationError):
                    hybrid_verifier.verify(token, now=self.now + 10)

            with self.subTest(layer="jws", use_agile_keyring=use_agile):
                with self.assertRaises(PolicyViolationError):
                    mod.verify_jws_compact(
                        token,
                        self.kp_a1.public_jwk(),
                        use_agile_keyring=use_agile,
                        policy=SecurityPolicy.HYBRID_REQUIRED,
                    )

    def test_same_kid_different_issuer_isolation(self) -> None:
        # Both issuer_a and issuer_b have kid="shared-kid-01" with DIFFERENT keys.
        token_a = mod.issue_backchannel_jwt(
            self.kp_a1,
            issuer=self.issuer_a,
            subject="svc-checkout",
            audience=self.audience,
            now=self.now,
        )
        token_b = mod.issue_backchannel_jwt(
            self.kp_b1,
            issuer=self.issuer_b,
            subject="svc-billing",
            audience=self.audience,
            now=self.now,
        )
        self.assertEqual(self.verifier.verify(token_a, now=self.now).issuer, self.issuer_a)
        self.assertEqual(self.verifier.verify(token_b, now=self.now).issuer, self.issuer_b)

        # Token signed by issuer_a's key but claiming issuer_b MUST fail signature check
        # because lookup uses (issuer_b, "shared-kid-01") -> kp_b1's public key only.
        forged_cross_issuer = mod.issue_backchannel_jwt(
            self.kp_a1,
            issuer=self.issuer_b,
            subject="svc-billing",
            audience=self.audience,
            now=self.now,
        )
        with self.assertRaises(mod.SignatureVerificationError) as ctx:
            self.verifier.verify(forged_cross_issuer, now=self.now)
        self.assertEqual(ctx.exception.code, "invalid_signature")

    def test_non_string_iss_and_kid_rejected_before_dict_lookup(self) -> None:
        base_claims: dict[str, Any] = {
            "iss": self.issuer_a,
            "sub": "svc-checkout",
            "aud": self.audience,
            "iat": self.now,
            "exp": self.now + 120,
            "jti": "jti-1",
        }
        base_header: dict[str, Any] = {
            "alg": mod.ALG_ML_DSA_65,
            "typ": mod.BACKCHANNEL_JWT_TYP,
            "kid": self.kp_a1.kid,
        }

        # Unhashable types (list, dict) and primitives (int, bool, None, "")
        for bad_val in ([self.issuer_a], {"a": 1}, 123, True, None, ""):
            with self.subTest(bad_kid=bad_val):
                hdr = dict(base_header, kid=bad_val)
                tok = _craft_raw_jwt(
                    self.kp_a1.sk,
                    json.dumps(hdr).encode("utf-8"),
                    json.dumps(base_claims).encode("utf-8"),
                )
                with self.assertRaises(mod.HeaderValidationError) as ctx:
                    self.verifier.verify(tok, now=self.now)
                self.assertEqual(ctx.exception.code, "invalid_kid_type")

            with self.subTest(bad_iss=bad_val):
                clm = dict(base_claims, iss=bad_val)
                tok = _craft_raw_jwt(
                    self.kp_a1.sk,
                    json.dumps(base_header).encode("utf-8"),
                    json.dumps(clm).encode("utf-8"),
                )
                with self.assertRaises(mod.IssuerValidationError) as iss_ctx:
                    self.verifier.verify(tok, now=self.now)
                self.assertEqual(iss_ctx.exception.code, "invalid_iss_type")

    def test_wrong_typ_and_wrong_alg_rejected(self) -> None:
        claims = json.dumps(
            {
                "iss": self.issuer_a,
                "sub": "svc-checkout",
                "aud": self.audience,
                "iat": self.now,
                "exp": self.now + 120,
                "jti": "jti-2",
            }
        ).encode("utf-8")

        for bad_typ in (None, "JWT", "at+jwt", "application/jwt", 42):
            with self.subTest(bad_typ=bad_typ):
                hdr: dict[str, Any] = {"alg": mod.ALG_ML_DSA_65, "kid": self.kp_a1.kid}
                if bad_typ is not None:
                    hdr["typ"] = bad_typ
                tok = _craft_raw_jwt(self.kp_a1.sk, json.dumps(hdr).encode("utf-8"), claims)
                with self.assertRaises(mod.HeaderValidationError) as ctx:
                    self.verifier.verify(tok, now=self.now)
                self.assertEqual(ctx.exception.code, "invalid_typ")

        for bad_alg in ("none", "EdDSA", "ML-DSA-44", "ML-DSA-87", "MLDSA65-Ed25519", 65):
            with self.subTest(bad_alg=bad_alg):
                hdr = {
                    "alg": bad_alg,
                    "typ": mod.BACKCHANNEL_JWT_TYP,
                    "kid": self.kp_a1.kid,
                }
                tok = _craft_raw_jwt(self.kp_a1.sk, json.dumps(hdr).encode("utf-8"), claims)
                with self.assertRaises(mod.HeaderValidationError) as ctx:
                    self.verifier.verify(tok, now=self.now)
                self.assertEqual(ctx.exception.code, "unsupported_alg")

    def test_wrong_aud_and_unauthorized_sub_rejected_after_signature(self) -> None:
        # Wrong audience
        bad_aud = mod.issue_backchannel_jwt(
            self.kp_a1,
            issuer=self.issuer_a,
            subject="svc-checkout",
            audience="svc-other",
            now=self.now,
        )
        with self.assertRaises(mod.ClaimValidationError) as ctx:
            self.verifier.verify(bad_aud, now=self.now)
        self.assertEqual(ctx.exception.code, "aud_mismatch")

        # Unauthorized subject for issuer_a (even though "svc-billing" is allowed for issuer_b)
        bad_sub = mod.issue_backchannel_jwt(
            self.kp_a1,
            issuer=self.issuer_a,
            subject="svc-billing",
            audience=self.audience,
            now=self.now,
        )
        with self.assertRaises(mod.ClaimValidationError) as ctx:
            self.verifier.verify(bad_sub, now=self.now)
        self.assertEqual(ctx.exception.code, "unauthorized_sub")

        # Signature verification MUST precede claim validation (tampered sig + expired/wrong aud)
        h64, p64, s64 = bad_aud.split(".")
        tampered = f"{h64}.{p64}.{_tamper_b64url_byte(s64, 0)}"
        with self.assertRaises(mod.SignatureVerificationError) as sig_ctx:
            self.verifier.verify(tampered, now=self.now + 10_000)
        self.assertEqual(sig_ctx.exception.code, "invalid_signature")

    def test_duplicate_json_keys_and_nonstandard_constants_rejected(self) -> None:
        good_hdr = json.dumps(
            {
                "alg": mod.ALG_ML_DSA_65,
                "typ": mod.BACKCHANNEL_JWT_TYP,
                "kid": self.kp_a1.kid,
            }
        ).encode("utf-8")
        good_claims = json.dumps(
            {
                "iss": self.issuer_a,
                "sub": "svc-checkout",
                "aud": self.audience,
                "iat": self.now,
                "exp": self.now + 120,
                "jti": "jti-dup",
            }
        ).encode("utf-8")

        # Duplicate key in header
        dup_hdr = (
            b'{"alg":"ML-DSA-65","alg":"ML-DSA-65",'
            b'"typ":"quantaegis-backchannel+jwt","kid":"shared-kid-01"}'
        )
        tok_dup_hdr = _craft_raw_jwt(self.kp_a1.sk, dup_hdr, good_claims)
        with self.assertRaises(mod.MalformedTokenError) as ctx:
            self.verifier.verify(tok_dup_hdr, now=self.now)
        self.assertEqual(ctx.exception.code, "duplicate_json_key")

        # Duplicate key in claims (top-level)
        dup_claims = (
            f'{{"iss":"{self.issuer_a}","sub":"svc-checkout","sub":"svc-admin",'
            f'"aud":"{self.audience}","iat":{self.now},"exp":{self.now + 120},"jti":"j1"}}'
        ).encode("utf-8")
        tok_dup_claims = _craft_raw_jwt(self.kp_a1.sk, good_hdr, dup_claims)
        with self.assertRaises(mod.MalformedTokenError) as ctx:
            self.verifier.verify(tok_dup_claims, now=self.now)
        self.assertEqual(ctx.exception.code, "duplicate_json_key")

        # Duplicate key nested inside claims
        nested_dup_claims = (
            f'{{"iss":"{self.issuer_a}","sub":"svc-checkout","aud":"{self.audience}",'
            f'"iat":{self.now},"exp":{self.now + 120},"jti":"j2",'
            f'"meta":{{"role":"reader","role":"admin"}}}}'
        ).encode("utf-8")
        tok_nested_dup = _craft_raw_jwt(self.kp_a1.sk, good_hdr, nested_dup_claims)
        with self.assertRaises(mod.MalformedTokenError) as ctx:
            self.verifier.verify(tok_nested_dup, now=self.now)
        self.assertEqual(ctx.exception.code, "duplicate_json_key")

        # Non-standard JSON constants (NaN, Infinity, -Infinity)
        for const in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(json_constant=const):
                bad_const_claims = (
                    f'{{"iss":"{self.issuer_a}","sub":"svc-checkout","aud":"{self.audience}",'
                    f'"iat":{self.now},"exp":{self.now + 120},"jti":"j3","score":{const}}}'
                ).encode("utf-8")
                tok = _craft_raw_jwt(self.kp_a1.sk, good_hdr, bad_const_claims)
                with self.assertRaises(mod.MalformedTokenError) as ctx:
                    self.verifier.verify(tok, now=self.now)
                self.assertEqual(ctx.exception.code, "invalid_json_constant")

    def test_forbidden_headers_b64_crit_jwk_jku_x5u_rejected(self) -> None:
        good_claims = json.dumps(
            {
                "iss": self.issuer_a,
                "sub": "svc-checkout",
                "aud": self.audience,
                "iat": self.now,
                "exp": self.now + 120,
                "jti": "jti-hdr",
            }
        ).encode("utf-8")

        forbidden_cases: list[tuple[str, Any, str]] = [
            ("b64", False, "forbidden_header_b64"),
            ("b64", True, "forbidden_header_b64"),
            ("crit", ["b64"], "forbidden_header_crit"),
            ("jwk", self.kp_a1.to_public_jwk_dict(), "forbidden_header_jwk"),
            ("jku", "https://attacker.example/jwks.json", "forbidden_header_jku"),
            ("x5u", "https://attacker.example/cert.pem", "forbidden_header_x5u"),
            ("x5c", ["MIIB..."], "forbidden_header_x5c"),
        ]
        for param, val, expected_code in forbidden_cases:
            with self.subTest(param=param, val=val):
                hdr = {
                    "alg": mod.ALG_ML_DSA_65,
                    "typ": mod.BACKCHANNEL_JWT_TYP,
                    "kid": self.kp_a1.kid,
                    param: val,
                }
                if param == "b64" and val is False:
                    # RFC 7797 detached/unencoded payload format
                    h64 = mod.b64url_encode(json.dumps(hdr).encode("utf-8"))
                    sig = MlDsa65.sign(self.kp_a1.sk, f"{h64}.raw-payload".encode("ascii"), ctx=b"")
                    tok = f"{h64}.raw-payload.{mod.b64url_encode(sig)}"
                else:
                    tok = _craft_raw_jwt(self.kp_a1.sk, json.dumps(hdr).encode("utf-8"), good_claims)
                with self.assertRaises(mod.HeaderValidationError) as ctx:
                    self.verifier.verify(tok, now=self.now)
                self.assertEqual(ctx.exception.code, expected_code)

    def test_base64url_strictness_expiration_lifetime_and_oversized_input(self) -> None:
        token = mod.issue_backchannel_jwt(
            self.kp_a1,
            issuer=self.issuer_a,
            subject="svc-checkout",
            audience=self.audience,
            now=self.now,
            ttl_seconds=120,
        )
        h64, p64, s64 = token.split(".")

        # Padded Base64url rejected
        with self.assertRaises(mod.MalformedTokenError) as ctx:
            self.verifier.verify(f"{h64}=.{p64}.{s64}", now=self.now)
        self.assertEqual(ctx.exception.code, "invalid_base64url")

        # Trailing newline rejected (guarding against Python regex '$' pitfall)
        with self.assertRaises(mod.MalformedTokenError):
            self.verifier.verify(f"{token}\n", now=self.now)

        # Non-canonical trailing bits in Base64url rejected ("AB" decodes to b"\x00", encodes to "AA")
        with self.assertRaises(mod.MalformedTokenError) as ctx:
            mod.b64url_decode_strict("AB", label="non-canonical")
        self.assertEqual(ctx.exception.code, "non_canonical_base64url")

        # Expired token rejected with TokenExpiredError (exp + clock_skew = now + 150)
        self.verifier.verify(token, now=self.now + 149)
        with self.assertRaises(mod.TokenExpiredError) as exp_ctx:
            self.verifier.verify(token, now=self.now + 150)
        self.assertEqual(exp_ctx.exception.code, "token_expired")

        # Future iat beyond clock skew rejected
        with self.assertRaises(mod.ClaimValidationError) as iat_ctx:
            self.verifier.verify(token, now=self.now - 31)
        self.assertEqual(iat_ctx.exception.code, "iat_in_future")

        # Lifetime exceeding max_lifetime_seconds rejected
        long_lived = mod.issue_backchannel_jwt(
            self.kp_a1,
            issuer=self.issuer_a,
            subject="svc-checkout",
            audience=self.audience,
            now=self.now,
            ttl_seconds=301,
        )
        with self.assertRaises(mod.ClaimValidationError) as life_ctx:
            self.verifier.verify(long_lived, now=self.now)
        self.assertEqual(life_ctx.exception.code, "lifetime_exceeded")

        # Boolean exp/iat rejected (in Python isinstance(True, int) is True)
        bool_claims = json.dumps(
            {
                "iss": self.issuer_a,
                "sub": "svc-checkout",
                "aud": self.audience,
                "iat": True,
                "exp": self.now + 120,
                "jti": "jti-bool",
            }
        ).encode("utf-8")
        good_hdr = json.dumps(
            {
                "alg": mod.ALG_ML_DSA_65,
                "typ": mod.BACKCHANNEL_JWT_TYP,
                "kid": self.kp_a1.kid,
            }
        ).encode("utf-8")
        tok_bool = _craft_raw_jwt(self.kp_a1.sk, good_hdr, bool_claims)
        with self.assertRaises(mod.ClaimValidationError) as bool_ctx:
            self.verifier.verify(tok_bool, now=self.now)
        self.assertEqual(bool_ctx.exception.code, "invalid_iat_type")

        # Oversized token rejected before decoding
        oversized = "a" * (self.verifier.max_token_bytes + 1)
        with self.assertRaises(mod.MalformedTokenError) as ctx:
            self.verifier.verify(oversized, now=self.now)
        self.assertEqual(ctx.exception.code, "oversized_input")

    def test_nbf_null_and_nonfinite_json_numbers_rejected(self) -> None:
        good_hdr = json.dumps(
            {
                "alg": mod.ALG_ML_DSA_65,
                "typ": mod.BACKCHANNEL_JWT_TYP,
                "kid": self.kp_a1.kid,
            }
        ).encode("utf-8")

        # Signed JWT with explicit nbf: null must be rejected (unlike omitted nbf).
        nbf_null_claims = json.dumps(
            {
                "iss": self.issuer_a,
                "sub": "svc-checkout",
                "aud": self.audience,
                "iat": self.now,
                "exp": self.now + 120,
                "nbf": None,
                "jti": "jti-nbf-null",
            }
        ).encode("utf-8")
        tok_nbf_null = _craft_raw_jwt(self.kp_a1.sk, good_hdr, nbf_null_claims)
        with self.assertRaises(mod.ClaimValidationError) as nbf_ctx:
            self.verifier.verify(tok_nbf_null, now=self.now)
        self.assertEqual(nbf_ctx.exception.code, "invalid_nbf_type")

        # Non-finite JSON numbers (e.g. 1e400 -> inf, -1e400 -> -inf) rejected in claims, header, and JWK.
        for bad_num in ("1e400", "-1e400", "1e309"):
            with self.subTest(bad_claims_num=bad_num):
                raw_claims = (
                    f'{{"iss":"{self.issuer_a}","sub":"svc-checkout","aud":"{self.audience}",'
                    f'"iat":{self.now},"exp":{self.now + 120},"jti":"j-inf","weight":{bad_num}}}'
                ).encode("utf-8")
                tok_inf = _craft_raw_jwt(self.kp_a1.sk, good_hdr, raw_claims)
                with self.assertRaises(mod.MalformedTokenError) as num_ctx:
                    self.verifier.verify(tok_inf, now=self.now)
                self.assertEqual(num_ctx.exception.code, "invalid_json_number")

            with self.subTest(bad_hdr_num=bad_num):
                raw_hdr = (
                    f'{{"alg":"ML-DSA-65","typ":"quantaegis-backchannel+jwt",'
                    f'"kid":"{self.kp_a1.kid}","x":{bad_num}}}'
                ).encode("utf-8")
                raw_claims_ok = json.dumps(
                    {
                        "iss": self.issuer_a,
                        "sub": "svc-checkout",
                        "aud": self.audience,
                        "iat": self.now,
                        "exp": self.now + 120,
                        "jti": "j-ok",
                    }
                ).encode("utf-8")
                tok_hdr_inf = _craft_raw_jwt(self.kp_a1.sk, raw_hdr, raw_claims_ok)
                with self.assertRaises(mod.MalformedTokenError) as hdr_num_ctx:
                    self.verifier.verify(tok_hdr_inf, now=self.now)
                self.assertEqual(hdr_num_ctx.exception.code, "invalid_json_number")

        # Non-finite JSON number in JWK JSON rejected
        pub_b64 = mod.b64url_encode(self.kp_a1.pk)
        jwk_inf = (
            f'{{"kty":"AKP","alg":"ML-DSA-65","pub":"{pub_b64}",'
            f'"kid":"{self.kp_a1.kid}","ver":1e400}}'
        )
        with self.assertRaises(mod.MalformedJwkError) as jwk_num_ctx:
            mod.parse_public_jwk(jwk_inf)
        self.assertEqual(jwk_num_ctx.exception.code, "invalid_json_number")

        # Issuance side rejects non-finite floats (allow_nan=False)
        for bad_float in (float("inf"), float("-inf"), float("nan")):
            with self.subTest(issue_float=bad_float):
                with self.assertRaises(ValueError):
                    mod.issue_backchannel_jwt(
                        self.kp_a1,
                        issuer=self.issuer_a,
                        subject="svc-checkout",
                        audience=self.audience,
                        now=self.now,
                        extra_claims={"score": bad_float},
                    )
                with self.assertRaises(ValueError):
                    mod.sign_jws_compact(
                        self.kp_a1.sk,
                        b"payload",
                        header={"alg": mod.ALG_ML_DSA_65, "x": bad_float},
                    )

    def test_three_stage_zero_downtime_key_rotation(self) -> None:
        k1 = mod.generate_ml_dsa_65_keypair()
        k2 = mod.generate_ml_dsa_65_keypair()
        issuer = "https://rotation.internal.example"
        trust = mod.LocalTrustTable()
        trust.register_issuer(issuer, allowed_subjects={"svc-api"}, public_keys=[k1.public_jwk()])
        verifier = mod.BackchannelJwtVerifier(
            trust,
            expected_audience=self.audience,
            clock_skew_seconds=30,
            max_lifetime_seconds=300,
        )

        # Stage 0: k1 active
        tok_k1 = mod.issue_backchannel_jwt(
            k1,
            issuer=issuer,
            subject="svc-api",
            audience=self.audience,
            now=self.now,
            ttl_seconds=120,
        )
        self.assertEqual(verifier.verify(tok_k1, now=self.now + 5).kid, k1.kid)

        # Stage 1: pre-distribute k2 public key; k1 still signs & verifies
        trust.add_public_key(issuer, k2.public_jwk())
        self.assertEqual(set(trust.active_kids(issuer)), {k1.kid, k2.kid})
        self.assertEqual(verifier.verify(tok_k1, now=self.now + 10).kid, k1.kid)

        # Stage 2: cut over issuer signing to k2 at t_cutover; both in-flight k1 and new k2 accepted
        t_cutover = self.now + 20
        tok_k2_cutover = mod.issue_backchannel_jwt(
            k2,
            issuer=issuer,
            subject="svc-api",
            audience=self.audience,
            now=t_cutover,
            ttl_seconds=120,
        )
        self.assertEqual(verifier.verify(tok_k1, now=t_cutover + 10).kid, k1.kid)
        self.assertEqual(verifier.verify(tok_k2_cutover, now=t_cutover + 10).kid, k2.kid)

        # Stage 3: after full wait window (max_lifetime + clock_skew + cache_ttl) from t_cutover,
        # demonstrate at the EXACT SAME timestamp t_retire:
        #   1) Before retiring k1: old k1 token fails as TokenExpiredError ("token_expired")
        #   2) After retiring k1: identical old k1 token fails as UnknownKeyError
        #      ("unknown_or_retired_kid") — distinct from expiration
        #   3) Fresh k2 token issued near t_retire is accepted cleanly
        cache_ttl_seconds = 60
        t_retire = (
            t_cutover
            + verifier.max_lifetime_seconds
            + verifier.clock_skew_seconds
            + cache_ttl_seconds
        )
        tok_k2_fresh = mod.issue_backchannel_jwt(
            k2,
            issuer=issuer,
            subject="svc-api",
            audience=self.audience,
            now=t_retire - 10,
            ttl_seconds=120,
        )

        # (1) Before removing k1 at t_retire -> TokenExpiredError ("token_expired")
        with self.assertRaises(mod.TokenExpiredError) as before_retire_ctx:
            verifier.verify(tok_k1, now=t_retire)
        self.assertEqual(before_retire_ctx.exception.code, "token_expired")

        # (2) Remove k1, then verify the IDENTICAL tok_k1 at the EXACT SAME t_retire
        #     -> UnknownKeyError ("unknown_or_retired_kid")
        trust.remove_public_key(issuer, k1.kid)
        self.assertEqual(trust.active_kids(issuer), (k2.kid,))
        with self.assertRaises(mod.UnknownKeyError) as after_retire_ctx:
            verifier.verify(tok_k1, now=t_retire)
        self.assertEqual(after_retire_ctx.exception.code, "unknown_or_retired_kid")
        self.assertNotIsInstance(after_retire_ctx.exception, mod.TokenExpiredError)
        self.assertNotEqual(before_retire_ctx.exception.code, after_retire_ctx.exception.code)

        # (3) Fresh k2 token verifies cleanly at t_retire
        self.assertEqual(verifier.verify(tok_k2_fresh, now=t_retire).kid, k2.kid)

    def test_requirements_txt_hashes_are_valid_64_hex_sha256(self) -> None:
        req_path = EXAMPLE_DIR / "requirements.txt"
        content = req_path.read_text(encoding="utf-8")
        hashes = re.findall(r"--hash=sha256:([0-9a-fA-F]+)", content)
        self.assertEqual(len(hashes), 30)
        for digest in hashes:
            self.assertEqual(len(digest), 64, f"Invalid SHA-256 hex length: {digest}")
            self.assertEqual(digest, digest.lower())


class TestBffBoundaryAndSizes(unittest.TestCase):
    """BFF 4 KB cookie boundary and same-fixture ASCII byte-length comparison."""

    def test_opaque_host_session_cookie_exact_dimensions(self) -> None:
        cookie = mod.issue_browser_session_cookie()
        self.assertEqual(len(cookie.session_id), 43)
        self.assertTrue(cookie.set_cookie_value.startswith("__Host-session="))
        self.assertNotIn("Domain=", cookie.set_cookie_value)
        self.assertIn("; Secure; HttpOnly; Path=/; SameSite=Lax", cookie.set_cookie_value)
        self.assertEqual(cookie.set_cookie_value_bytes, 98)
        self.assertEqual(cookie.set_cookie_header_line_bytes, 110)
        mod.assert_browser_cookie_safe(cookie.set_cookie_value)

    def test_bff_gateway_mints_backchannel_jwt_and_blocks_jwt_in_cookie(self) -> None:
        kp = mod.generate_ml_dsa_65_keypair()
        issuer = "https://bff.internal.example"
        bff = mod.BffSessionGateway(issuer, kp)
        cookie = bff.login_browser("svc-checkout")

        jwt_token = bff.mint_backchannel_jwt_for_cookie(
            cookie.session_id,
            target_audience="svc-ledger",
            now=1_780_000_000,
        )
        # Attempting to put the ML-DSA-65 JWT in a browser cookie MUST fail
        jwt_cookie_val = mod.format_host_session_cookie_value(jwt_token)
        with self.assertRaises(mod.CookieBoundaryError) as ctx:
            mod.assert_browser_cookie_safe(jwt_cookie_val)
        self.assertEqual(ctx.exception.code, "cookie_exceeds_4kb")

        # Even a short synthetic JWT is rejected by the BFF cookie guard
        short_jwt_cookie = mod.format_host_session_cookie_value("aaa.bbb.ccc")
        with self.assertRaises(mod.CookieBoundaryError) as ctx:
            mod.assert_browser_cookie_safe(short_jwt_cookie)
        self.assertEqual(ctx.exception.code, "jwt_in_browser_cookie_forbidden")

        # Unknown browser session ID rejected
        with self.assertRaises(mod.CookieBoundaryError) as ctx:
            bff.mint_backchannel_jwt_for_cookie(
                mod.issue_browser_session_cookie().session_id,
                target_audience="svc-ledger",
            )
        self.assertEqual(ctx.exception.code, "unknown_session")

    def test_same_fixture_ascii_byte_length_comparison(self) -> None:
        entries = {e.alg: e for e in mod.measure_same_fixture_sizes()}
        self.assertEqual(set(entries.keys()), {"EdDSA", "ML-DSA-44", "ML-DSA-65", "opaque-32B"})

        ed = entries["EdDSA"]
        d44 = entries["ML-DSA-44"]
        d65 = entries["ML-DSA-65"]
        opaque = entries["opaque-32B"]

        self.assertEqual(ed.raw_signature_bytes, 64)
        self.assertEqual(d44.raw_signature_bytes, 2420)
        self.assertEqual(d65.raw_signature_bytes, 3309)

        # Verify cookie boundary outcomes
        self.assertFalse(ed.exceeds_4096_cookie_limit)
        self.assertFalse(d44.exceeds_4096_cookie_limit)
        self.assertTrue(d65.exceeds_4096_cookie_limit)
        self.assertGreater(d65.set_cookie_value_ascii_bytes, 4096)
        self.assertEqual(opaque.set_cookie_value_ascii_bytes, 98)
        self.assertEqual(opaque.set_cookie_line_ascii_bytes, 110)
        self.assertFalse(opaque.exceeds_4096_cookie_limit)

        # Ordering sanity
        self.assertLess(opaque.set_cookie_value_ascii_bytes, ed.set_cookie_value_ascii_bytes)
        self.assertLess(ed.token_ascii_bytes, d44.token_ascii_bytes)
        self.assertLess(d44.token_ascii_bytes, d65.token_ascii_bytes)


if __name__ == "__main__":
    unittest.main()
