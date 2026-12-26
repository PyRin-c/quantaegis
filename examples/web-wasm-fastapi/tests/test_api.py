"""Comprehensive FastAPI backend tests for QuantAegis PQC Secure Drop & Policy Cutover."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import sys
import threading
import uuid

import httpx
import pytest
from quantaegis import (
    AgileKem,
    Envelope,
    MlDsa65Ed25519,
    MlKem512,
    SecurityPolicy,
    ml_kem_public_from_spki_pem,
    ml_kem_public_to_spki_pem,
    sha3_256,
)

DEMO_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = DEMO_DIR.parents[1]
if str(DEMO_DIR) not in sys.path:
    sys.path.insert(0, str(DEMO_DIR))

import app as demo_app  # noqa: E402
import framing  # noqa: E402

BASE_URL = "http://127.0.0.1:8000"
SAME_ORIGIN_HEADERS = {
    "Origin": BASE_URL,
    "Content-Type": "application/json",
    "Sec-Fetch-Site": "same-origin",
}


def _run(coro):
    return asyncio.run(coro)


def _build_client(app) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url=BASE_URL,
    )


def _seal_envelope_for_bootstrap(
    bootstrap: dict,
    *,
    kem_name: str,
    plaintext: bytes,
    aad: bytes,
) -> bytes:
    kem_entry = next(item for item in bootstrap["kems"] if item["algorithm"] == kem_name)
    raw_ek = framing.b64u_decode_strict(kem_entry["ek_b64u"])
    alg_id = "x-wing" if kem_name == "X-Wing" else "ml-kem-768"
    policy = (
        SecurityPolicy.HYBRID_REQUIRED
        if kem_name == "X-Wing"
        else SecurityPolicy.CRYPTREC_CATEGORY3_PLUS
    )
    agile_pk = AgileKem.public_from_raw(alg_id, raw_ek, policy=policy)
    return Envelope.seal(agile_pk, plaintext, aad=aad, aead="aes-256-gcm", policy=policy)


def _make_submission_payload(
    bootstrap: dict,
    *,
    challenge_id: str,
    kem_name: str,
    plaintext: bytes,
    sign_client: bool = True,
    aad_override: bytes | None = None,
    submission_id: str | None = None,
) -> tuple[dict, bytes, str]:
    sub_id = submission_id or str(uuid.uuid4())
    aad = (
        aad_override
        if aad_override is not None
        else framing.build_caller_aad(
            challenge_id=challenge_id,
            submission_id=sub_id,
            kem_name=kem_name,
        )
    )
    envelope = _seal_envelope_for_bootstrap(
        bootstrap,
        kem_name=kem_name,
        plaintext=plaintext,
        aad=aad,
    )
    payload: dict[str, object] = {
        "challenge_id": challenge_id,
        "submission_id": sub_id,
        "envelope_b64u": framing.b64u_encode(envelope),
    }
    if sign_client:
        client_vk, client_sk = MlDsa65Ed25519.keygen()
        submit_frame = framing.encode_submit_frame(
            challenge_id=challenge_id,
            submission_id=sub_id,
            envelope_sha3_256=sha3_256(envelope),
        )
        client_sig = MlDsa65Ed25519.sign(client_sk, submit_frame, ctx=framing.CTX_SUBMIT)
        payload["client_vk_b64u"] = framing.b64u_encode(client_vk)
        payload["client_sig_b64u"] = framing.b64u_encode(client_sig)
    return payload, envelope, sub_id


def test_fragmented_json_respects_byte_limit_and_strict_utf8() -> None:
    def parse(raw: bytes, limit: int):
        chunks = iter(raw)

        async def receive():
            value = next(chunks, None)
            return {
                "type": "http.request",
                "body": bytes([value]) if value is not None else b"",
                "more_body": value is not None,
            }

        request = demo_app.Request({"type": "http"}, receive)
        return _run(demo_app._read_json_object_bounded(request, limit))

    raw = '{"label":"日本語"}'.encode()
    assert parse(raw, len(raw)) == {"label": "日本語"}
    with pytest.raises(demo_app.HTTPException) as exc:
        parse(raw, len(raw) - 1)
    assert exc.value.status_code == 413
    for invalid in [b"", b'{"x":1,"x":2}', b'{"x":"\xff"}', b'{"x":NaN}']:
        with pytest.raises(demo_app.HTTPException) as exc:
            parse(invalid, len(invalid))
        assert exc.value.status_code == 400


def test_shared_framing_vectors_exact_match() -> None:
    vectors = json.loads((DEMO_DIR / "tests" / "framing_vectors.json").read_text(encoding="utf-8"))
    assert vectors["contexts"]["keybundle"] == framing.CTX_KEYBUNDLE.decode("ascii")
    assert vectors["contexts"]["submit"] == framing.CTX_SUBMIT.decode("ascii")
    assert vectors["contexts"]["receipt"] == framing.CTX_RECEIPT.decode("ascii")
    for ctx in (framing.CTX_KEYBUNDLE, framing.CTX_SUBMIT, framing.CTX_RECEIPT):
        assert len(ctx) <= 255

    kb_in = vectors["keybundle"]["input"]
    kb_frame = framing.encode_keybundle_frame(
        service=kb_in["service"],
        purpose=kb_in["purpose"],
        bundle_id=kb_in["bundle_id"],
        issued_at=kb_in["issued_at"],
        expires_at=kb_in["expires_at"],
        raw_ek_xwing=framing.b64u_decode_strict(kb_in["raw_ek_xwing_b64u"], expected_len=1216),
        raw_ek_768=framing.b64u_decode_strict(kb_in["raw_ek_768_b64u"], expected_len=1184),
    )
    assert len(kb_frame) == vectors["keybundle"]["expected_len"]
    assert sha3_256(kb_frame).hex() == vectors["keybundle"]["expected_sha3_256_hex"]
    assert kb_frame == framing.b64u_decode_strict(vectors["keybundle"]["expected_frame_b64u"])

    sub_in = vectors["submit"]["input"]
    sub_frame = framing.encode_submit_frame(
        challenge_id=sub_in["challenge_id"],
        submission_id=sub_in["submission_id"],
        envelope_sha3_256=bytes.fromhex(sub_in["envelope_sha3_256_hex"]),
    )
    assert sub_frame.hex() == vectors["submit"]["expected_frame_hex"]

    rcpt_in = vectors["receipt"]["input"]
    rcpt_frame = framing.encode_receipt_frame(
        submission_id=rcpt_in["submission_id"],
        challenge_id=rcpt_in["challenge_id"],
        kem_name=rcpt_in["kem_name"],
        aead_name=rcpt_in["aead_name"],
        active_policy=rcpt_in["active_policy"],
        policy_epoch=rcpt_in["policy_epoch"],
        envelope_sha3_256=bytes.fromhex(rcpt_in["envelope_sha3_256_hex"]),
        received_at=rcpt_in["received_at"],
        client_signed=rcpt_in["client_signed"],
    )
    assert rcpt_frame.hex() == vectors["receipt"]["expected_frame_hex"]

    aad = framing.build_caller_aad(**vectors["caller_aad"]["input"])
    assert aad.decode("ascii") == vectors["caller_aad"]["expected_utf8"]

    raw_ek_768 = framing.b64u_decode_strict(vectors["spki_pem_768"]["raw_ek_768_b64u"], expected_len=1184)
    assert ml_kem_public_to_spki_pem("ml-kem-768", raw_ek_768) == vectors["spki_pem_768"]["expected_pem"]


def test_archived_qaen_v1_fixture_python_open() -> None:
    fixture_dir = REPO_ROOT / "crates" / "quantaegis-sdk" / "tests" / "fixtures" / "envelope_v1"
    envelope = (fixture_dir / "corpus" / "aes-256-gcm.bin").read_bytes()
    recipient_dk = (fixture_dir / "recipient.bin").read_bytes()
    assert len(envelope) == 1166
    assert Envelope.inspect(envelope) == ("X-Wing", "AES-256-GCM", 1120)
    sk_wire = AgileKem.secret_from_raw("x-wing", recipient_dk, policy=SecurityPolicy.HYBRID_REQUIRED)
    pt = Envelope.open_with_keyring(
        [sk_wire],
        envelope,
        aad=b"quantaegis-fuzz-aad",
        policy=SecurityPolicy.HYBRID_REQUIRED,
    )
    assert pt == b"archived envelope v1"


def test_bootstrap_signature_spki_and_security_headers() -> None:
    app = demo_app.create_app(allow_policy_toggle=False)

    async def scenario() -> None:
        async with _build_client(app) as client:
            idx = await client.get("/")
            assert idx.status_code == 200
            assert idx.headers["content-security-policy"] == demo_app.STRICT_CSP
            assert idx.headers["x-content-type-options"] == "nosniff"
            assert idx.headers["referrer-policy"] == "no-referrer"
            assert idx.headers["cache-control"] == "no-store"
            assert "access-control-allow-origin" not in idx.headers

            boot_resp = await client.get("/api/v1/bootstrap")
            assert boot_resp.status_code == 200
            assert boot_resp.headers["content-security-policy"] == demo_app.STRICT_CSP
            assert boot_resp.headers["cache-control"] == "no-store"
            boot = boot_resp.json()

            assert boot["policy_toggle_enabled"] is False
            assert boot["active_policy"] == "cryptrec_category3_plus"
            assert boot["policy_epoch"] == 1
            assert "admin_token" not in json.dumps(boot)

            ek_xwing = framing.b64u_decode_strict(boot["kems"][0]["ek_b64u"], expected_len=1216)
            ek_768 = framing.b64u_decode_strict(boot["kems"][1]["ek_b64u"], expected_len=1184)
            server_pk = framing.b64u_decode_strict(
                boot["server_sig_pk_b64u"], expected_len=MlDsa65Ed25519.PK_LEN
            )
            bundle_sig = framing.b64u_decode_strict(
                boot["bundle_sig_b64u"], expected_len=MlDsa65Ed25519.SIG_LEN
            )

            frame = framing.encode_keybundle_frame(
                service=boot["service"],
                purpose=boot["purpose"],
                bundle_id=boot["bundle_id"],
                issued_at=boot["issued_at"],
                expires_at=boot["expires_at"],
                raw_ek_xwing=ek_xwing,
                raw_ek_768=ek_768,
            )
            MlDsa65Ed25519.verify(server_pk, frame, bundle_sig, ctx=framing.CTX_KEYBUNDLE)

            # SPKI PEM must decode to the exact signed raw ML-KEM-768 key.
            alg, decoded_ek = ml_kem_public_from_spki_pem(boot["kems"][1]["spki_pem"])
            assert alg == "ML-KEM-768"
            assert decoded_ek == ek_768

            # Whitelisted static/vendor delivery and MIME verification.
            wasm_resp = await client.get("/vendor/quantaegis/quantaegis_wasm.wasm")
            assert wasm_resp.status_code == 200
            assert wasm_resp.headers["content-type"].startswith("application/wasm")
            assert wasm_resp.headers["x-content-type-options"] == "nosniff"

            mjs_resp = await client.get("/vendor/quantaegis/quantaegis.mjs")
            assert mjs_resp.status_code == 200
            assert "javascript" in mjs_resp.headers["content-type"]

            assert (await client.get("/vendor/quantaegis/package.json")).status_code == 404
            assert (await client.get("/static/does-not-exist.mjs")).status_code == 404

    _run(scenario())


def test_both_kems_submit_receipt_and_no_plaintext_leak() -> None:
    app = demo_app.create_app(allow_policy_toggle=False)

    async def scenario() -> None:
        async with _build_client(app) as client:
            boot = (await client.get("/api/v1/bootstrap")).json()
            server_pk = framing.b64u_decode_strict(
                boot["server_sig_pk_b64u"], expected_len=MlDsa65Ed25519.PK_LEN
            )

            secret_msg = b"TOP-SECRET-PLAINTEXT-MUST-NEVER-APPEAR-IN-RESPONSE"
            secret_hash_hex = sha3_256(secret_msg).hex()

            for kem_name, sign_client in (("X-Wing", True), ("ML-KEM-768", True), ("X-Wing", False)):
                ch_resp = await client.post(
                    "/api/v1/challenge",
                    headers=SAME_ORIGIN_HEADERS,
                    json={"require_client_signature": sign_client},
                )
                assert ch_resp.status_code == 200
                ch = ch_resp.json()
                assert ch["require_client_signature"] is sign_client

                payload, envelope, sub_id = _make_submission_payload(
                    boot,
                    challenge_id=ch["challenge_id"],
                    kem_name=kem_name,
                    plaintext=secret_msg,
                    sign_client=sign_client,
                )
                sub_resp = await client.post(
                    "/api/v1/submissions",
                    headers=SAME_ORIGIN_HEADERS,
                    json=payload,
                )
                assert sub_resp.status_code == 200
                raw_text = sub_resp.text
                assert secret_msg.decode("ascii") not in raw_text
                assert secret_hash_hex not in raw_text

                rcpt = sub_resp.json()
                assert rcpt["submission_id"] == sub_id
                assert rcpt["challenge_id"] == ch["challenge_id"]
                assert rcpt["kem_name"] == kem_name
                assert rcpt["aead_name"] == "AES-256-GCM"
                assert rcpt["envelope_sha3_256_hex"] == sha3_256(envelope).hex()
                assert rcpt["client_signed"] is sign_client
                assert rcpt["plaintext_bytes"] == len(secret_msg)

                rcpt_frame = framing.encode_receipt_frame(
                    submission_id=rcpt["submission_id"],
                    challenge_id=rcpt["challenge_id"],
                    kem_name=rcpt["kem_name"],
                    aead_name=rcpt["aead_name"],
                    active_policy=rcpt["active_policy"],
                    policy_epoch=rcpt["policy_epoch"],
                    envelope_sha3_256=bytes.fromhex(rcpt["envelope_sha3_256_hex"]),
                    received_at=rcpt["received_at"],
                    client_signed=rcpt["client_signed"],
                )
                rcpt_sig = framing.b64u_decode_strict(
                    rcpt["receipt_sig_b64u"], expected_len=MlDsa65Ed25519.SIG_LEN
                )
                MlDsa65Ed25519.verify(server_pk, rcpt_frame, rcpt_sig, ctx=framing.CTX_RECEIPT)

    _run(scenario())


def test_wrong_aad_consumes_challenge_and_returns_generic_400() -> None:
    app = demo_app.create_app(allow_policy_toggle=False)

    async def scenario() -> None:
        async with _build_client(app) as client:
            boot = (await client.get("/api/v1/bootstrap")).json()
            ch = (
                await client.post("/api/v1/challenge", headers=SAME_ORIGIN_HEADERS, json={})
            ).json()

            # Valid fresh challenge + valid client signature over envelope, but wrong AAD inside AEAD.
            payload, _, _ = _make_submission_payload(
                boot,
                challenge_id=ch["challenge_id"],
                kem_name="X-Wing",
                plaintext=b"wrong-aad-payload",
                sign_client=True,
                aad_override=b"quantaegis-demo-v1|ch=wrong|sub=wrong|kem=X-Wing",
            )
            r1 = await client.post("/api/v1/submissions", headers=SAME_ORIGIN_HEADERS, json=payload)
            assert r1.status_code == 400
            assert r1.json()["error"] == "decryption_failed"

            # Challenge was atomically consumed at Stage 3 despite Stage 4 failure.
            r2 = await client.post("/api/v1/submissions", headers=SAME_ORIGIN_HEADERS, json=payload)
            assert r2.status_code == 409
            assert r2.json()["error"] == "challenge_invalid_or_used"

    _run(scenario())


def test_concurrent_replay_allows_strictly_one_200_and_rest_409() -> None:
    app = demo_app.create_app(allow_policy_toggle=False)

    async def scenario() -> None:
        async with _build_client(app) as client:
            boot = (await client.get("/api/v1/bootstrap")).json()
            ch = (
                await client.post("/api/v1/challenge", headers=SAME_ORIGIN_HEADERS, json={})
            ).json()
            payload, _, _ = _make_submission_payload(
                boot,
                challenge_id=ch["challenge_id"],
                kem_name="X-Wing",
                plaintext=b"concurrent-replay-test",
                sign_client=True,
            )

            responses = await asyncio.gather(
                *[
                    client.post("/api/v1/submissions", headers=SAME_ORIGIN_HEADERS, json=payload)
                    for _ in range(5)
                ]
            )
            statuses = sorted(r.status_code for r in responses)
            assert statuses == [200, 409, 409, 409, 409]

    _run(scenario())


def test_policy_cutover_with_fresh_challenges_and_admin_guards() -> None:
    # Default disabled mode always returns 403.
    disabled_app = demo_app.create_app(allow_policy_toggle=False)

    async def scenario_disabled() -> None:
        async with _build_client(disabled_app) as client:
            r = await client.post(
                "/api/v1/admin/policy",
                headers=SAME_ORIGIN_HEADERS,
                json={"policy": "hybrid_required"},
            )
            assert r.status_code == 403
            assert r.json()["error"] == "policy_toggle_disabled"

    _run(scenario_disabled())

    # Enabled mode enforces Host, Origin, Content-Type, and startup session admin token.
    enabled_app = demo_app.create_app(allow_policy_toggle=True)
    token = enabled_app.state.demo.admin_token
    assert token is not None and len(token) >= 32

    async def scenario_enabled() -> None:
        async with _build_client(enabled_app) as client:
            boot = (await client.get("/api/v1/bootstrap")).json()
            assert boot["policy_toggle_enabled"] is True

            # Missing token -> 403
            r_no_tok = await client.post(
                "/api/v1/admin/policy",
                headers=SAME_ORIGIN_HEADERS,
                json={"policy": "hybrid_required"},
            )
            assert r_no_tok.status_code == 403

            # Wrong token -> 403
            r_bad_tok = await client.post(
                "/api/v1/admin/policy",
                headers={**SAME_ORIGIN_HEADERS, "X-Demo-Admin-Token": "wrong-token"},
                json={"policy": "hybrid_required"},
            )
            assert r_bad_tok.status_code == 403

            # Cross-origin Origin -> 403
            r_bad_origin = await client.post(
                "/api/v1/admin/policy",
                headers={
                    "Origin": "https://evil.example",
                    "Content-Type": "application/json",
                    "X-Demo-Admin-Token": token,
                },
                json={"policy": "hybrid_required"},
            )
            assert r_bad_origin.status_code == 403

            # X-Forwarded-Proto / X-Forwarded-Host must NOT bypass strict Origin/Host check
            r_fwd = await client.post(
                "/api/v1/admin/policy",
                headers={
                    "Origin": "https://127.0.0.1:8000",
                    "X-Forwarded-Proto": "https",
                    "X-Forwarded-Host": "127.0.0.1:8000",
                    "Content-Type": "application/json",
                    "X-Demo-Admin-Token": token,
                },
                json={"policy": "hybrid_required"},
            )
            assert r_fwd.status_code == 403

            # Disallowed Host -> 403
            r_bad_host = await client.post(
                "/api/v1/admin/policy",
                headers={
                    "Host": "evil.example:8000",
                    "Origin": "http://evil.example:8000",
                    "Content-Type": "application/json",
                    "X-Demo-Admin-Token": token,
                },
                json={"policy": "hybrid_required"},
            )
            assert r_bad_host.status_code == 403

            # Non-JSON Content-Type -> 415
            r_bad_ct = await client.post(
                "/api/v1/admin/policy",
                headers={
                    "Origin": BASE_URL,
                    "Content-Type": "text/plain",
                    "X-Demo-Admin-Token": token,
                },
                content='{"policy":"hybrid_required"}',
            )
            assert r_bad_ct.status_code == 415

            # ML-KEM-768 succeeds under initial CRYPTREC_CATEGORY3_PLUS
            ch1 = (
                await client.post("/api/v1/challenge", headers=SAME_ORIGIN_HEADERS, json={})
            ).json()
            p1, _, _ = _make_submission_payload(
                boot,
                challenge_id=ch1["challenge_id"],
                kem_name="ML-KEM-768",
                plaintext=b"before-cutover",
            )
            assert (
                await client.post("/api/v1/submissions", headers=SAME_ORIGIN_HEADERS, json=p1)
            ).status_code == 200

            # Cutover to HYBRID_REQUIRED
            r_cutover = await client.post(
                "/api/v1/admin/policy",
                headers={**SAME_ORIGIN_HEADERS, "X-Demo-Admin-Token": token},
                json={"policy": "hybrid_required"},
            )
            assert r_cutover.status_code == 200
            assert r_cutover.json() == {"active_policy": "hybrid_required", "policy_epoch": 2}

            # Fresh challenge + ML-KEM-768 -> 422 PolicyViolationError
            ch2 = (
                await client.post("/api/v1/challenge", headers=SAME_ORIGIN_HEADERS, json={})
            ).json()
            p2, _, _ = _make_submission_payload(
                boot,
                challenge_id=ch2["challenge_id"],
                kem_name="ML-KEM-768",
                plaintext=b"after-cutover-mlkem",
            )
            r_mlkem = await client.post("/api/v1/submissions", headers=SAME_ORIGIN_HEADERS, json=p2)
            assert r_mlkem.status_code == 422
            assert r_mlkem.json()["error"] == "policy_violation"
            assert r_mlkem.json()["policy_epoch"] == 2

            # Fresh challenge + X-Wing -> 200 OK with epoch 2
            ch3 = (
                await client.post("/api/v1/challenge", headers=SAME_ORIGIN_HEADERS, json={})
            ).json()
            p3, _, _ = _make_submission_payload(
                boot,
                challenge_id=ch3["challenge_id"],
                kem_name="X-Wing",
                plaintext=b"after-cutover-xwing",
            )
            r_xwing = await client.post("/api/v1/submissions", headers=SAME_ORIGIN_HEADERS, json=p3)
            assert r_xwing.status_code == 200
            assert r_xwing.json()["active_policy"] == "hybrid_required"
            assert r_xwing.json()["policy_epoch"] == 2

    _run(scenario_enabled())


def test_validation_boundaries_origin_limits_and_expiry() -> None:
    app = demo_app.create_app(
        allow_policy_toggle=False,
        max_challenges=2,
        challenge_ttl_seconds=0.15,
        max_submission_body_bytes=16 * 1024,
    )

    async def scenario() -> None:
        async with _build_client(app) as client:
            boot = (await client.get("/api/v1/bootstrap")).json()

            # Missing Origin / cross-origin on /challenge -> 403
            assert (
                await client.post(
                    "/api/v1/challenge",
                    headers={"Content-Type": "application/json"},
                    json={},
                )
            ).status_code == 403
            assert (
                await client.post(
                    "/api/v1/challenge",
                    headers={"Origin": "http://evil.example", "Content-Type": "application/json"},
                    json={},
                )
            ).status_code == 403

            # Bounded challenge store capacity (max_challenges=2 -> 3rd gets 429)
            c1 = (await client.post("/api/v1/challenge", headers=SAME_ORIGIN_HEADERS, json={})).json()
            c2 = (await client.post("/api/v1/challenge", headers=SAME_ORIGIN_HEADERS, json={})).json()
            c3 = await client.post("/api/v1/challenge", headers=SAME_ORIGIN_HEADERS, json={})
            assert c3.status_code == 429

            # Partial client signature (vk without sig) -> 400
            p_partial, _, _ = _make_submission_payload(
                boot,
                challenge_id=c1["challenge_id"],
                kem_name="X-Wing",
                plaintext=b"partial-sig",
                sign_client=True,
            )
            del p_partial["client_sig_b64u"]
            assert (
                await client.post("/api/v1/submissions", headers=SAME_ORIGIN_HEADERS, json=p_partial)
            ).status_code == 400

            # Missing required client signature when challenge fixed require_client_signature=True -> 400
            p_unsigned, _, _ = _make_submission_payload(
                boot,
                challenge_id=c1["challenge_id"],
                kem_name="X-Wing",
                plaintext=b"unsigned",
                sign_client=False,
            )
            assert (
                await client.post("/api/v1/submissions", headers=SAME_ORIGIN_HEADERS, json=p_unsigned)
            ).status_code == 400

            # Uppercase UUIDv4 rejected -> 400
            p_upper, _, _ = _make_submission_payload(
                boot,
                challenge_id=c1["challenge_id"],
                kem_name="X-Wing",
                plaintext=b"upper",
                submission_id=str(uuid.uuid4()).lower(),
            )
            p_upper["submission_id"] = str(p_upper["submission_id"]).upper()
            assert (
                await client.post("/api/v1/submissions", headers=SAME_ORIGIN_HEADERS, json=p_upper)
            ).status_code == 400

            # Non-canonical Base64url (padded '=') rejected -> 400
            p_padded = dict(p_unsigned)
            p_padded["envelope_b64u"] = str(p_padded["envelope_b64u"]) + "="
            assert (
                await client.post("/api/v1/submissions", headers=SAME_ORIGIN_HEADERS, json=p_padded)
            ).status_code == 400

            # Non-canonical Base64url (non-zero trailing unused bits) rejected -> 400
            assert framing.b64u_encode(b"\x00") == "AA"
            with pytest.raises(ValueError, match="non-canonical"):
                framing.b64u_decode_strict("AB")

            # Disallowed AEAD (ChaCha20-Poly1305 with X-Wing) rejected -> 400
            raw_ek_xw = framing.b64u_decode_strict(boot["kems"][0]["ek_b64u"], expected_len=1216)
            pk_xw = AgileKem.public_from_raw(
                "x-wing", raw_ek_xw, policy=SecurityPolicy.HYBRID_REQUIRED
            )
            env_chacha = Envelope.seal(
                pk_xw,
                b"disallowed-aead",
                aead="chacha20-poly1305",
                policy=SecurityPolicy.HYBRID_REQUIRED,
            )
            r_chacha = await client.post(
                "/api/v1/submissions",
                headers=SAME_ORIGIN_HEADERS,
                json={
                    "challenge_id": c1["challenge_id"],
                    "submission_id": str(uuid.uuid4()),
                    "envelope_b64u": framing.b64u_encode(env_chacha),
                },
            )
            assert r_chacha.status_code == 400
            assert r_chacha.json()["error"] == "unsupported_suite"

            # Tampered client signature -> generic 400 (VerificationError)
            p_bad_sig, _, _ = _make_submission_payload(
                boot,
                challenge_id=c1["challenge_id"],
                kem_name="X-Wing",
                plaintext=b"bad-client-sig",
                sign_client=True,
            )
            raw_sig = bytearray(
                framing.b64u_decode_strict(
                    str(p_bad_sig["client_sig_b64u"]), expected_len=MlDsa65Ed25519.SIG_LEN
                )
            )
            raw_sig[0] ^= 0x01
            p_bad_sig["client_sig_b64u"] = framing.b64u_encode(bytes(raw_sig))
            r_bad_sig = await client.post(
                "/api/v1/submissions",
                headers=SAME_ORIGIN_HEADERS,
                json=p_bad_sig,
            )
            assert r_bad_sig.status_code == 400
            assert r_bad_sig.json()["error"] == "invalid_client_signature"

            # Disallowed suite (ML-KEM-512) rejected -> 400
            ek512, _ = MlKem512.keygen()
            pk512 = AgileKem.public_from_raw("ml-kem-512", ek512, policy=SecurityPolicy.PERMISSIVE)
            env512 = Envelope.seal(pk512, b"disallowed-suite", policy=SecurityPolicy.PERMISSIVE)
            assert (
                await client.post(
                    "/api/v1/submissions",
                    headers=SAME_ORIGIN_HEADERS,
                    json={
                        "challenge_id": c1["challenge_id"],
                        "submission_id": str(uuid.uuid4()),
                        "envelope_b64u": framing.b64u_encode(env512),
                    },
                )
            ).status_code == 400

            # Oversized body -> 413
            r_big = await client.post(
                "/api/v1/submissions",
                headers=SAME_ORIGIN_HEADERS,
                content=b"{" + (b" " * (20 * 1024)) + b"}",
            )
            assert r_big.status_code == 413

            # Wait for challenge TTL expiration -> 409
            await asyncio.sleep(0.22)
            p_expired, _, _ = _make_submission_payload(
                boot,
                challenge_id=c2["challenge_id"],
                kem_name="X-Wing",
                plaintext=b"expired",
                sign_client=True,
            )
            r_exp = await client.post(
                "/api/v1/submissions",
                headers=SAME_ORIGIN_HEADERS,
                json=p_expired,
            )
            assert r_exp.status_code == 409

    _run(scenario())


def test_epoch_cutover_during_receipt_signing_rejects_with_422_and_409() -> None:
    """Synchronized regression test: policy cutover while receipt signing is in flight."""
    for kem_name, expected_status, expected_error in (
        ("ML-KEM-768", 422, "policy_violation"),
        ("X-Wing", 409, "policy_epoch_changed"),
    ):
        app = demo_app.create_app(allow_policy_toggle=True)
        state = app.state.demo
        token = state.admin_token
        assert token is not None

        async def scenario(
            target_kem: str = kem_name,
            want_status: int = expected_status,
            want_error: str = expected_error,
        ) -> None:
            loop = asyncio.get_running_loop()
            entered_sign = asyncio.Event()
            release_sign = threading.Event()
            orig_sign = state.sign_receipt

            def synced_sign_receipt(receipt_frame: bytes) -> bytes:
                loop.call_soon_threadsafe(entered_sign.set)
                assert release_sign.wait(timeout=5.0), "timed out waiting for cutover release"
                return orig_sign(receipt_frame)

            state.sign_receipt = synced_sign_receipt  # type: ignore[method-assign]

            async with _build_client(app) as client:
                boot = (await client.get("/api/v1/bootstrap")).json()
                ch = (
                    await client.post("/api/v1/challenge", headers=SAME_ORIGIN_HEADERS, json={})
                ).json()
                payload, _, _ = _make_submission_payload(
                    boot,
                    challenge_id=ch["challenge_id"],
                    kem_name=target_kem,
                    plaintext=b"receipt-signing-epoch-race",
                    sign_client=True,
                )

                submit_task = asyncio.create_task(
                    client.post("/api/v1/submissions", headers=SAME_ORIGIN_HEADERS, json=payload)
                )
                await asyncio.wait_for(entered_sign.wait(), timeout=5.0)

                cutover_resp = await client.post(
                    "/api/v1/admin/policy",
                    headers={**SAME_ORIGIN_HEADERS, "X-Demo-Admin-Token": token},
                    json={"policy": "hybrid_required"},
                )
                assert cutover_resp.status_code == 200
                assert cutover_resp.json() == {"active_policy": "hybrid_required", "policy_epoch": 2}

                release_sign.set()
                submit_resp = await submit_task
                assert submit_resp.status_code == want_status
                body = submit_resp.json()
                assert body["error"] == want_error
                assert body["active_policy"] == "hybrid_required"
                assert body["policy_epoch"] == 2

        _run(scenario())


def test_duplicate_json_keys_nonstandard_constants_and_one_sided_null_rejected() -> None:
    app = demo_app.create_app(allow_policy_toggle=True)
    token = app.state.demo.admin_token
    assert token is not None

    async def scenario() -> None:
        async with _build_client(app) as client:
            boot = (await client.get("/api/v1/bootstrap")).json()

            # Duplicate keys rejected on /challenge, /admin/policy, and /submissions -> 400
            r_dup_ch = await client.post(
                "/api/v1/challenge",
                headers=SAME_ORIGIN_HEADERS,
                content=b'{"require_client_signature": false, "require_client_signature": true}',
            )
            assert r_dup_ch.status_code == 400
            assert r_dup_ch.json()["error"] == "invalid_json"

            r_dup_admin = await client.post(
                "/api/v1/admin/policy",
                headers={**SAME_ORIGIN_HEADERS, "X-Demo-Admin-Token": token},
                content=b'{"policy": "cryptrec_category3_plus", "policy": "hybrid_required"}',
            )
            assert r_dup_admin.status_code == 400
            assert r_dup_admin.json()["error"] == "invalid_json"

            # Non-standard JSON constants (NaN / Infinity) rejected -> 400
            for raw_bad in (b'{"require_client_signature": NaN}', b'{"require_client_signature": Infinity}'):
                r_const = await client.post(
                    "/api/v1/challenge",
                    headers=SAME_ORIGIN_HEADERS,
                    content=raw_bad,
                )
                assert r_const.status_code == 400
                assert r_const.json()["error"] == "invalid_json"

            # Duplicate key on /submissions rejected -> 400
            ch_opt = (
                await client.post(
                    "/api/v1/challenge",
                    headers=SAME_ORIGIN_HEADERS,
                    json={"require_client_signature": False},
                )
            ).json()
            base_payload, _, _ = _make_submission_payload(
                boot,
                challenge_id=ch_opt["challenge_id"],
                kem_name="X-Wing",
                plaintext=b"optional-sig-checks",
                sign_client=False,
            )
            dup_sub_raw = (
                '{"challenge_id": "'
                + str(base_payload["challenge_id"])
                + '", "challenge_id": "'
                + str(base_payload["challenge_id"])
                + '", "submission_id": "'
                + str(base_payload["submission_id"])
                + '", "envelope_b64u": "'
                + str(base_payload["envelope_b64u"])
                + '"}'
            ).encode("utf-8")
            r_dup_sub = await client.post(
                "/api/v1/submissions",
                headers=SAME_ORIGIN_HEADERS,
                content=dup_sub_raw,
            )
            assert r_dup_sub.status_code == 400
            assert r_dup_sub.json()["error"] == "invalid_json"

            # Optional signature mode: one-sided explicit null MUST be rejected with 400
            signed_sample, _, _ = _make_submission_payload(
                boot,
                challenge_id=ch_opt["challenge_id"],
                kem_name="X-Wing",
                plaintext=b"one-sided-null",
                sign_client=True,
            )
            one_sided_cases = [
                {**base_payload, "client_vk_b64u": None},
                {**base_payload, "client_sig_b64u": None},
                {**signed_sample, "client_vk_b64u": None},
                {**signed_sample, "client_sig_b64u": None},
            ]
            for bad_payload in one_sided_cases:
                r_bad = await client.post(
                    "/api/v1/submissions",
                    headers=SAME_ORIGIN_HEADERS,
                    json=bad_payload,
                )
                assert r_bad.status_code == 400
                assert r_bad.json()["error"] == "invalid_request"

            # Omitting both keys still succeeds under require_client_signature=False
            r_ok = await client.post(
                "/api/v1/submissions",
                headers=SAME_ORIGIN_HEADERS,
                json=base_payload,
            )
            assert r_ok.status_code == 200
            assert r_ok.json()["client_signed"] is False

    _run(scenario())


def test_malformed_origin_non_ascii_admin_token_and_broken_content_type_guards() -> None:
    app = demo_app.create_app(allow_policy_toggle=True)
    token = app.state.demo.admin_token
    assert token is not None

    async def scenario() -> None:
        async with _build_client(app) as client:
            # Malformed Origin headers must return 403 (never 500)
            bad_origins: list[str | bytes] = [
                "http://[::1",
                "http://[bad",
                "http://[127.0.0.1]",
                "http://[127.0.0.1]:8000",
                "http://127.0.0.1:99999",
                "http://127.0.0.1:" + ("9" * 5000),
                "http://127.0.0.1:08000",
                "http://127.0.0.1:8000?",
                "http://127.0.0.1:8000#",
                "http://127.0.0.1:8000/",
                "http://user@127.0.0.1:8000",
                "null",
                b"http://127.0.0.1:\xb2",
            ]
            for bad_origin in bad_origins:
                r = await client.post(
                    "/api/v1/challenge",
                    headers=[(b"origin", bad_origin if isinstance(bad_origin, bytes) else bad_origin.encode("ascii")), (b"content-type", b"application/json")],
                    json={},
                )
                assert r.status_code == 403, f"expected 403 for Origin={bad_origin!r}, got {r.status_code}"

            # Ultra-long numeric port and bracketed IPv4 in Host header must return 403 (never 500)
            for bad_host in (
                "127.0.0.1:" + ("9" * 5000),
                "[127.0.0.1]",
                "[127.0.0.1]:8000",
                "[localhost]:8000",
            ):
                r_host = await client.get("/api/v1/bootstrap", headers={"Host": bad_host})
                assert r_host.status_code == 403, f"expected 403 for Host={bad_host[:32]!r}, got {r_host.status_code}"

            # Valid bracketed IPv6 loopback Host + matching Origin still succeeds
            r_ipv6 = await client.post(
                "/api/v1/challenge",
                headers={
                    "Host": "[::1]:8000",
                    "Origin": "http://[::1]:8000",
                    "Content-Type": "application/json",
                },
                json={},
            )
            assert r_ipv6.status_code == 200

            # Duplicate Origin headers -> 403
            r_dup_origin = await client.post(
                "/api/v1/challenge",
                headers=[
                    ("Origin", BASE_URL),
                    ("Origin", "https://evil.example"),
                    ("Content-Type", "application/json"),
                ],
                json={},
            )
            assert r_dup_origin.status_code == 403

            # Non-ASCII admin token must return 403 (never 500 from hmac.compare_digest TypeError)
            r_non_ascii_tok = await client.post(
                "/api/v1/admin/policy",
                headers=[
                    (b"origin", BASE_URL.encode("ascii")),
                    (b"content-type", b"application/json"),
                    (b"sec-fetch-site", b"same-origin"),
                    (b"x-demo-admin-token", b"tok\xe9n-non-ascii"),
                ],
                json={"policy": "hybrid_required"},
            )
            assert r_non_ascii_tok.status_code == 403
            assert r_non_ascii_tok.json()["error"] == "invalid_admin_token"

            # Duplicate X-Demo-Admin-Token headers -> 403
            r_dup_tok = await client.post(
                "/api/v1/admin/policy",
                headers=[
                    ("Origin", BASE_URL),
                    ("Content-Type", "application/json"),
                    ("X-Demo-Admin-Token", token),
                    ("X-Demo-Admin-Token", "extra"),
                ],
                json={"policy": "hybrid_required"},
            )
            assert r_dup_tok.status_code == 403

            # Malformed Content-Type headers -> 415
            bad_content_types: list[str | bytes] = [
                "application/json;",
                ";application/json",
                "application/json;;",
                "application/json; ch arset=utf-8",
                "application/json; charset=utf-8; charset=utf-8",
                "application/json; charset=latin-1",
                b"application/json; charset=\xe9",
                "text/plain",
                "",
            ]
            for bad_ct in bad_content_types:
                r = await client.post(
                    "/api/v1/challenge",
                    headers=[
                        (b"origin", BASE_URL.encode("ascii")),
                        (b"content-type", bad_ct if isinstance(bad_ct, bytes) else bad_ct.encode("ascii")),
                    ],
                    content=b"{}",
                )
                assert r.status_code == 415, f"expected 415 for Content-Type={bad_ct!r}, got {r.status_code}"

            # Duplicate Content-Type headers -> 415
            r_dup_ct = await client.post(
                "/api/v1/challenge",
                headers=[
                    ("Origin", BASE_URL),
                    ("Content-Type", "application/json"),
                    ("Content-Type", "text/plain"),
                ],
                content=b"{}",
            )
            assert r_dup_ct.status_code == 415

            # Valid Content-Type with canonical charset=utf-8 accepted -> 200
            for good_ct in (
                "application/json",
                "application/json; charset=utf-8",
                'application/json; charset="utf-8"',
            ):
                r_ok = await client.post(
                    "/api/v1/challenge",
                    headers={"Origin": BASE_URL, "Content-Type": good_ct},
                    content=b"{}",
                )
                assert r_ok.status_code == 200, f"expected 200 for Content-Type={good_ct!r}, got {r_ok.status_code}"

    _run(scenario())
