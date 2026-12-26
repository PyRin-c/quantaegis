"""QuantAegis PQC Secure Drop & Policy Cutover — FastAPI Backend.

Single-worker, ``reload=False`` local reference demo pairing the published
``quantaegis`` Python package with ``@quantaegis/wasm`` in a Zero-Bundler
browser UI.

Security & deployment notes:
- All state (startup-generated signing/KEM keys, bounded challenge store,
  active policy, policy epoch, and optional session admin token) lives in
  process memory; run with a single worker and ``reload=False``.
- ``POST /api/v1/admin/policy`` is disabled by default (HTTP 403). Opt in
  locally with ``DEMO_ALLOW_POLICY_TOGGLE=1``; the server generates a
  startup session admin token and enforces allowed ``Host``, strict
  Same-Origin ``Origin``, ``Content-Type: application/json``, and
  constant-time token verification.
- Never trust ``X-Forwarded-*`` headers in this local demo.
- Decrypted plaintext is never logged, hashed, previewed, or returned.
"""

from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hmac
import ipaddress
import json
import mimetypes
import os
from pathlib import Path
import secrets
import sys
import time
from typing import Any
from urllib.parse import urlsplit
import uuid

_APP_DIR = str(Path(__file__).resolve().parent)
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

import anyio
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
import quantaegis
from quantaegis import (
    AgileKem,
    DecryptionError,
    Envelope,
    InvalidCiphertextError,
    InvalidKeyError,
    MlDsa65Ed25519,
    MlKem768,
    PolicyViolationError,
    QuantAegisError,
    SecurityPolicy,
    VerificationError,
    XWing,
    ml_kem_public_to_spki_pem,
    sha3_256,
)

from framing import (
    ALLOWED_AEAD_NAME,
    ALLOWED_KEM_CT_LENS,
    CHALLENGE_RAW_LEN,
    CTX_KEYBUNDLE,
    CTX_RECEIPT,
    CTX_SUBMIT,
    KEYBUNDLE_PURPOSE,
    MLKEM768_EK_LEN,
    SERVICE_ID,
    XWING_EK_LEN,
    b64u_decode_strict,
    b64u_encode,
    build_caller_aad,
    encode_keybundle_frame,
    encode_receipt_frame,
    encode_submit_frame,
    is_valid_challenge_id,
    is_valid_lowercase_uuid4,
)

mimetypes.add_type("application/wasm", ".wasm")

DEMO_DIR = Path(__file__).resolve().parent
STATIC_DIR = DEMO_DIR / "static"
REPO_ROOT = DEMO_DIR.parents[1]

STRICT_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'wasm-unsafe-eval'; "
    "style-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)

DEFAULT_ALLOWED_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
DEFAULT_MAX_CHALLENGES = 1024
DEFAULT_CHALLENGE_TTL_SECONDS = 120.0
DEFAULT_MAX_ENVELOPE_BYTES = 64 * 1024
DEFAULT_MAX_SUBMISSION_BODY_BYTES = 128 * 1024
DEFAULT_MAX_SMALL_JSON_BYTES = 4 * 1024
DEFAULT_RATE_WINDOW_SECONDS = 60.0
DEFAULT_CHALLENGE_RATE_LIMIT = 120
DEFAULT_SUBMISSION_RATE_LIMIT = 120
DEFAULT_ADMIN_RATE_LIMIT = 30
DEFAULT_MAX_CONCURRENT_CRYPTO = 8

STATIC_ALLOWLIST: dict[str, tuple[str, str]] = {
    "styles.css": ("styles.css", "text/css; charset=utf-8"),
    "app.mjs": ("app.mjs", "text/javascript; charset=utf-8"),
    "qaen.mjs": ("qaen.mjs", "text/javascript; charset=utf-8"),
    "framing.mjs": ("framing.mjs", "text/javascript; charset=utf-8"),
}

POLICY_MAP: dict[str, SecurityPolicy] = {
    SecurityPolicy.CRYPTREC_CATEGORY3_PLUS.value: SecurityPolicy.CRYPTREC_CATEGORY3_PLUS,
    SecurityPolicy.HYBRID_REQUIRED.value: SecurityPolicy.HYBRID_REQUIRED,
}

SUBMISSION_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "challenge_id",
        "submission_id",
        "envelope_b64u",
        "client_vk_b64u",
        "client_sig_b64u",
    }
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _format_utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_host_header(raw_host: str) -> tuple[str, int | None] | None:
    """Strictly parse an HTTP Host header without trusting X-Forwarded-*."""
    if (
        not raw_host
        or not raw_host.isascii()
        or any(ord(c) < 0x21 or ord(c) > 0x7E for c in raw_host)
        or "/" in raw_host
        or "@" in raw_host
        or "\\" in raw_host
        or "?" in raw_host
        or "#" in raw_host
    ):
        return None
    if raw_host.startswith("["):
        end_bracket = raw_host.find("]")
        if end_bracket <= 1:
            return None
        raw_ipv6 = raw_host[1:end_bracket]
        if "%" in raw_ipv6:
            return None
        try:
            hostname = str(ipaddress.IPv6Address(raw_ipv6))
        except ValueError:
            return None
        rest = raw_host[end_bracket + 1 :]
        if not rest:
            return hostname, None
        if not rest.startswith(":"):
            return None
        port_str = rest[1:]
    else:
        if "[" in raw_host or "]" in raw_host or raw_host.count(":") > 1:
            return None
        if ":" in raw_host:
            hostname, port_str = raw_host.split(":", 1)
            hostname = hostname.lower()
        else:
            return raw_host.lower(), None

    if not hostname:
        return None
    if (
        not port_str
        or len(port_str) > 5
        or not port_str.isascii()
        or not port_str.isdigit()
        or port_str.startswith("0")
    ):
        return None
    port = int(port_str)
    if port < 1 or port > 65535:
        return None
    return hostname, port


def _canonical_origin(scheme: str, hostname: str, port: int | None) -> str:
    host_display = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if scheme == "https" else 80
    if port is None or port == default_port:
        return f"{scheme}://{host_display}"
    return f"{scheme}://{host_display}:{port}"


def _parse_origin_header(raw_origin: str) -> tuple[str, str, int | None] | None:
    if (
        not raw_origin
        or raw_origin == "null"
        or not raw_origin.isascii()
        or any(ord(c) < 0x21 or ord(c) > 0x7E for c in raw_origin)
        or "?" in raw_origin
        or "#" in raw_origin
        or "\\" in raw_origin
    ):
        return None
    try:
        parsed = urlsplit(raw_origin)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    if not parsed.netloc or parsed.path or parsed.query or parsed.fragment:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if raw_origin.lower() != f"{scheme}://{parsed.netloc.lower()}":
        return None
    host_parsed = _parse_host_header(parsed.netloc)
    if host_parsed is None:
        return None
    hostname, port = host_parsed
    return scheme, hostname, port


def _check_json_content_type(request: Request) -> None:
    ct_values = request.headers.getlist("content-type")
    if len(ct_values) != 1:
        raise HTTPException(
            status_code=415,
            detail={
                "error": "unsupported_media_type",
                "detail": "Content-Type must be application/json.",
            },
        )
    raw_ct = ct_values[0]
    if not raw_ct or not raw_ct.isascii() or any(ord(c) < 0x20 or ord(c) > 0x7E for c in raw_ct):
        raise HTTPException(
            status_code=415,
            detail={
                "error": "unsupported_media_type",
                "detail": "Malformed Content-Type header.",
            },
        )
    raw_parts = raw_ct.split(";", 2)
    if len(raw_parts) > 2:
        raise HTTPException(
            status_code=415,
            detail={
                "error": "unsupported_media_type",
                "detail": "Unsupported Content-Type parameter.",
            },
        )
    media_type = raw_parts[0].strip(" \t")
    if media_type.lower() != "application/json":
        raise HTTPException(
            status_code=415,
            detail={
                "error": "unsupported_media_type",
                "detail": "Content-Type must be application/json.",
            },
        )
    if len(raw_parts) == 2:
        param = raw_parts[1].strip(" \t")
        if param.lower() not in ("charset=utf-8", 'charset="utf-8"'):
            raise HTTPException(
                status_code=415,
                detail={
                    "error": "unsupported_media_type",
                    "detail": "Unsupported Content-Type parameter.",
                },
            )


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON object key")
        obj[key] = value
    return obj


def _reject_json_constant(_value: str) -> Any:
    raise ValueError("non-standard JSON constant")


async def _read_json_object_bounded(request: Request, max_bytes: int) -> dict[str, Any]:
    """Stream request body with a hard byte limit before strict JSON parsing."""
    # Avoid retaining an object and a list slot per fragment.
    raw_body = bytearray()
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=413,
                detail={
                    "error": "payload_too_large",
                    "detail": f"Request body exceeds maximum of {max_bytes} bytes.",
                },
            )
        raw_body.extend(chunk)

    if not raw_body:
        raise HTTPException(
            status_code=400,
            detail={"error": "invalid_json", "detail": "Request body must be a JSON object."},
        )
    try:
        text = raw_body.decode("utf-8")
        del raw_body
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": "invalid_json", "detail": "Malformed JSON payload."},
        ) from exc

    if not isinstance(parsed, dict):
        raise HTTPException(
            status_code=400,
            detail={"error": "invalid_json", "detail": "Request body must be a JSON object."},
        )
    return parsed


def resolve_vendor_assets(*, local_mode: bool | None = None) -> tuple[Path, Path]:
    """Resolve ``quantaegis.mjs`` and ``quantaegis_wasm.wasm`` paths.

    - Default mode uses ``examples/web-wasm-fastapi/node_modules/@quantaegis/wasm``.
    - Local checkout mode (``QUANTAEGIS_DEMO_LOCAL=1``) uses ``wasm/quantaegis.mjs``
      and ``target/wasm32-unknown-unknown/release/quantaegis_wasm.wasm`` (or
      ``QUANTAEGIS_WASM_PATH`` override) so CI tests the checked-out build.
    """
    use_local = (
        local_mode
        if local_mode is not None
        else os.environ.get("QUANTAEGIS_DEMO_LOCAL") == "1"
    )
    if use_local:
        mjs_path = REPO_ROOT / "wasm" / "quantaegis.mjs"
        wasm_override = os.environ.get("QUANTAEGIS_WASM_PATH")
        wasm_path = (
            Path(wasm_override).resolve()
            if wasm_override
            else REPO_ROOT / "target" / "wasm32-unknown-unknown" / "release" / "quantaegis_wasm.wasm"
        )
        return mjs_path, wasm_path

    pkg_dir = DEMO_DIR / "node_modules" / "@quantaegis" / "wasm"
    return pkg_dir / "quantaegis.mjs", pkg_dir / "quantaegis_wasm.wasm"


@dataclass(slots=True)
class ChallengeRecord:
    challenge_id: str
    expires_at: float
    require_client_signature: bool


class SlidingWindowLimiter:
    """In-memory monotonic sliding-window rate limiter."""

    def __init__(self, max_requests: int, window_seconds: float) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: deque[float] = deque()

    def allow(self, now: float) -> bool:
        cutoff = now - self.window_seconds
        while self._hits and self._hits[0] <= cutoff:
            self._hits.popleft()
        if len(self._hits) >= self.max_requests:
            return False
        self._hits.append(now)
        return True


class DemoState:
    """In-memory cryptographic keys, challenge store, policy/epoch, and guards."""

    def __init__(
        self,
        *,
        allow_policy_toggle: bool = False,
        allowed_hosts: frozenset[str] = DEFAULT_ALLOWED_HOSTS,
        max_challenges: int = DEFAULT_MAX_CHALLENGES,
        challenge_ttl_seconds: float = DEFAULT_CHALLENGE_TTL_SECONDS,
        max_envelope_bytes: int = DEFAULT_MAX_ENVELOPE_BYTES,
        max_submission_body_bytes: int = DEFAULT_MAX_SUBMISSION_BODY_BYTES,
        challenge_rate_limit: int = DEFAULT_CHALLENGE_RATE_LIMIT,
        submission_rate_limit: int = DEFAULT_SUBMISSION_RATE_LIMIT,
        admin_rate_limit: int = DEFAULT_ADMIN_RATE_LIMIT,
        rate_window_seconds: float = DEFAULT_RATE_WINDOW_SECONDS,
        max_concurrent_crypto: int = DEFAULT_MAX_CONCURRENT_CRYPTO,
        local_vendor_mode: bool | None = None,
        emit_admin_token_notice: bool = False,
    ) -> None:
        self.allow_policy_toggle = allow_policy_toggle
        self.allowed_hosts = allowed_hosts
        self.max_challenges = max_challenges
        self.challenge_ttl_seconds = challenge_ttl_seconds
        self.max_envelope_bytes = max_envelope_bytes
        self.max_submission_body_bytes = max_submission_body_bytes
        self.local_vendor_mode = local_vendor_mode

        # Generate raw KEM keys first so raw public keys can be served to @quantaegis/wasm
        # while AgileKem.secret_from_raw wraps the secret keys for Envelope.open_with_keyring.
        raw_ek_xwing, raw_dk_xwing = XWing.keygen()
        raw_ek_768, raw_dk_768 = MlKem768.keygen()
        assert len(raw_ek_xwing) == XWING_EK_LEN
        assert len(raw_ek_768) == MLKEM768_EK_LEN

        sk_xwing_wire = AgileKem.secret_from_raw(
            "x-wing",
            raw_dk_xwing,
            policy=SecurityPolicy.HYBRID_REQUIRED,
        )
        sk_768_wire = AgileKem.secret_from_raw(
            "ml-kem-768",
            raw_dk_768,
            policy=SecurityPolicy.CRYPTREC_CATEGORY3_PLUS,
        )
        self.kem_keyring: tuple[bytes, bytes] = (sk_xwing_wire, sk_768_wire)
        self.raw_ek_xwing: bytes = raw_ek_xwing
        self.raw_ek_768: bytes = raw_ek_768
        self.spki_pem_768: str = ml_kem_public_to_spki_pem("ml-kem-768", raw_ek_768)

        # Startup-generated ephemeral signing keypair (local same-origin trust demo only).
        self.server_sig_pk, self._server_sig_sk = MlDsa65Ed25519.keygen()

        issued_dt = _utc_now()
        expires_dt = issued_dt + timedelta(hours=24)
        self.bundle_id: str = str(uuid.uuid4())
        self.bundle_issued_at: str = _format_utc_iso(issued_dt)
        self.bundle_expires_at: str = _format_utc_iso(expires_dt)

        bundle_frame = encode_keybundle_frame(
            service=SERVICE_ID,
            purpose=KEYBUNDLE_PURPOSE,
            bundle_id=self.bundle_id,
            issued_at=self.bundle_issued_at,
            expires_at=self.bundle_expires_at,
            raw_ek_xwing=self.raw_ek_xwing,
            raw_ek_768=self.raw_ek_768,
        )
        self.bundle_sig: bytes = MlDsa65Ed25519.sign(
            self._server_sig_sk,
            bundle_frame,
            ctx=CTX_KEYBUNDLE,
        )

        # Policy state and concurrency/rate-limit primitives.
        self._lock = asyncio.Lock()
        self.crypto_semaphore = asyncio.Semaphore(max_concurrent_crypto)
        self._active_policy: SecurityPolicy = SecurityPolicy.CRYPTREC_CATEGORY3_PLUS
        self._policy_epoch: int = 1
        self._challenges: dict[str, ChallengeRecord] = {}
        self._challenge_limiter = SlidingWindowLimiter(challenge_rate_limit, rate_window_seconds)
        self._submission_limiter = SlidingWindowLimiter(submission_rate_limit, rate_window_seconds)
        self._admin_limiter = SlidingWindowLimiter(admin_rate_limit, rate_window_seconds)

        # Startup-issued session admin token (only active when explicitly opted in).
        self.admin_token: str | None = secrets.token_urlsafe(32) if allow_policy_toggle else None
        if self.admin_token is not None and emit_admin_token_notice:
            print(
                f"QUANTAEGIS_DEMO_ADMIN_TOKEN={self.admin_token}",
                file=sys.stderr,
                flush=True,
            )

    def _purge_expired_locked(self, now: float) -> None:
        expired = [cid for cid, rec in self._challenges.items() if now >= rec.expires_at]
        for cid in expired:
            del self._challenges[cid]

    async def get_policy_snapshot(self) -> tuple[SecurityPolicy, int]:
        async with self._lock:
            return self._active_policy, self._policy_epoch

    async def set_policy(self, new_policy: SecurityPolicy) -> tuple[SecurityPolicy, int]:
        async with self._lock:
            if new_policy != self._active_policy:
                self._active_policy = new_policy
                self._policy_epoch += 1
            return self._active_policy, self._policy_epoch

    async def check_admin_rate_limit(self) -> bool:
        async with self._lock:
            return self._admin_limiter.allow(time.monotonic())

    async def check_submission_rate_limit(self) -> bool:
        async with self._lock:
            return self._submission_limiter.allow(time.monotonic())

    async def issue_challenge(self, *, require_client_signature: bool) -> tuple[str, int, bool]:
        async with self._lock:
            now = time.monotonic()
            if not self._challenge_limiter.allow(now):
                raise HTTPException(
                    status_code=429,
                    detail={
                        "error": "rate_limit_exceeded",
                        "detail": "Challenge issuance rate limit exceeded.",
                    },
                )
            self._purge_expired_locked(now)
            if len(self._challenges) >= self.max_challenges:
                raise HTTPException(
                    status_code=429,
                    detail={
                        "error": "challenge_store_full",
                        "detail": "Active challenge capacity reached; retry shortly.",
                    },
                )
            challenge_id = b64u_encode(secrets.token_bytes(CHALLENGE_RAW_LEN))
            self._challenges[challenge_id] = ChallengeRecord(
                challenge_id=challenge_id,
                expires_at=now + self.challenge_ttl_seconds,
                require_client_signature=require_client_signature,
            )
            return challenge_id, int(self.challenge_ttl_seconds), require_client_signature

    async def peek_live_challenge(self, challenge_id: str) -> ChallengeRecord | None:
        async with self._lock:
            now = time.monotonic()
            self._purge_expired_locked(now)
            rec = self._challenges.get(challenge_id)
            if rec is None or now >= rec.expires_at:
                self._challenges.pop(challenge_id, None)
                return None
            return rec

    async def consume_challenge_atomic(self, challenge_id: str) -> ChallengeRecord | None:
        """Re-verify TTL and atomically delete the challenge inside the lock."""
        async with self._lock:
            now = time.monotonic()
            rec = self._challenges.pop(challenge_id, None)
            if rec is None or now >= rec.expires_at:
                return None
            return rec

    def sign_receipt(self, receipt_frame: bytes) -> bytes:
        return MlDsa65Ed25519.sign(self._server_sig_sk, receipt_frame, ctx=CTX_RECEIPT)

    def verify_admin_token(self, provided_token: str | None) -> bool:
        if (
            not self.allow_policy_toggle
            or self.admin_token is None
            or not isinstance(provided_token, str)
            or not provided_token
            or not provided_token.isascii()
        ):
            return False
        return hmac.compare_digest(
            provided_token.encode("ascii"),
            self.admin_token.encode("ascii"),
        )


def _validate_host(request: Request, allowed_hosts: frozenset[str]) -> tuple[str, int | None]:
    host_values = request.headers.getlist("host")
    if len(host_values) != 1:
        raise HTTPException(
            status_code=403,
            detail={"error": "forbidden_host", "detail": "Disallowed Host header."},
        )
    parsed = _parse_host_header(host_values[0])
    if parsed is None or parsed[0] not in allowed_hosts:
        raise HTTPException(
            status_code=403,
            detail={"error": "forbidden_host", "detail": "Disallowed Host header."},
        )
    return parsed


def _enforce_same_origin(request: Request, allowed_hosts: frozenset[str]) -> None:
    """Enforce allowed Host, strict Origin match, and Sec-Fetch-Site (when sent)."""
    hostname, port = _validate_host(request, allowed_hosts)
    scheme = request.url.scheme.lower()
    if scheme not in ("http", "https"):
        raise HTTPException(
            status_code=403,
            detail={"error": "forbidden_origin", "detail": "Unsupported request scheme."},
        )

    sec_fetch_values = request.headers.getlist("sec-fetch-site")
    if len(sec_fetch_values) > 1 or (
        len(sec_fetch_values) == 1 and sec_fetch_values[0].strip().lower() != "same-origin"
    ):
        raise HTTPException(
            status_code=403,
            detail={"error": "forbidden_origin", "detail": "Cross-site fetch rejected."},
        )

    origin_values = request.headers.getlist("origin")
    if len(origin_values) != 1:
        raise HTTPException(
            status_code=403,
            detail={"error": "forbidden_origin", "detail": "Origin header is required."},
        )
    parsed_origin = _parse_origin_header(origin_values[0])
    if parsed_origin is None:
        raise HTTPException(
            status_code=403,
            detail={"error": "forbidden_origin", "detail": "Malformed Origin header."},
        )
    expected = _canonical_origin(scheme, hostname, port)
    actual = _canonical_origin(*parsed_origin)
    if actual != expected:
        raise HTTPException(
            status_code=403,
            detail={"error": "forbidden_origin", "detail": "Cross-origin request rejected."},
        )


def _assert_policy_epoch_unchanged(
    *,
    current_policy: SecurityPolicy,
    current_epoch: int,
    snapshot_epoch: int,
    kem_name: str,
) -> None:
    if current_epoch == snapshot_epoch:
        return
    if current_policy == SecurityPolicy.HYBRID_REQUIRED and kem_name != "X-Wing":
        raise HTTPException(
            status_code=422,
            detail={
                "error": "policy_violation",
                "detail": "Policy cutover to hybrid_required completed during request processing.",
                "active_policy": current_policy.value,
                "policy_epoch": current_epoch,
            },
        )
    raise HTTPException(
        status_code=409,
        detail={
            "error": "policy_epoch_changed",
            "detail": "Security policy changed during request; retry with a fresh challenge.",
            "active_policy": current_policy.value,
            "policy_epoch": current_epoch,
        },
    )


def _apply_security_headers(response: Response) -> Response:
    response.headers["Content-Security-Policy"] = STRICT_CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


def create_app(
    *,
    allow_policy_toggle: bool | None = None,
    allowed_hosts: frozenset[str] = DEFAULT_ALLOWED_HOSTS,
    max_challenges: int = DEFAULT_MAX_CHALLENGES,
    challenge_ttl_seconds: float = DEFAULT_CHALLENGE_TTL_SECONDS,
    max_envelope_bytes: int = DEFAULT_MAX_ENVELOPE_BYTES,
    max_submission_body_bytes: int = DEFAULT_MAX_SUBMISSION_BODY_BYTES,
    challenge_rate_limit: int = DEFAULT_CHALLENGE_RATE_LIMIT,
    submission_rate_limit: int = DEFAULT_SUBMISSION_RATE_LIMIT,
    admin_rate_limit: int = DEFAULT_ADMIN_RATE_LIMIT,
    rate_window_seconds: float = DEFAULT_RATE_WINDOW_SECONDS,
    max_concurrent_crypto: int = DEFAULT_MAX_CONCURRENT_CRYPTO,
    local_vendor_mode: bool | None = None,
    emit_admin_token_notice: bool = False,
) -> FastAPI:
    """Create a configured FastAPI application instance."""
    toggle_enabled = (
        allow_policy_toggle
        if allow_policy_toggle is not None
        else os.environ.get("DEMO_ALLOW_POLICY_TOGGLE") == "1"
    )

    state = DemoState(
        allow_policy_toggle=toggle_enabled,
        allowed_hosts=allowed_hosts,
        max_challenges=max_challenges,
        challenge_ttl_seconds=challenge_ttl_seconds,
        max_envelope_bytes=max_envelope_bytes,
        max_submission_body_bytes=max_submission_body_bytes,
        challenge_rate_limit=challenge_rate_limit,
        submission_rate_limit=submission_rate_limit,
        admin_rate_limit=admin_rate_limit,
        rate_window_seconds=rate_window_seconds,
        max_concurrent_crypto=max_concurrent_crypto,
        local_vendor_mode=local_vendor_mode,
        emit_admin_token_notice=emit_admin_token_notice,
    )

    app = FastAPI(
        title="QuantAegis PQC Secure Drop & Policy Cutover Demo",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.demo = state

    @app.middleware("http")
    async def security_headers_and_host_guard(request: Request, call_next: Any) -> Response:
        try:
            _validate_host(request, state.allowed_hosts)
        except HTTPException as exc:
            resp = JSONResponse(status_code=exc.status_code, content=exc.detail)
            return _apply_security_headers(resp)
        response = await call_next(request)
        return _apply_security_headers(response)

    @app.exception_handler(HTTPException)
    async def http_exception_handler(_request: Request, exc: HTTPException) -> JSONResponse:
        content = (
            exc.detail
            if isinstance(exc.detail, dict)
            else {"error": "request_error", "detail": str(exc.detail)}
        )
        return _apply_security_headers(JSONResponse(status_code=exc.status_code, content=content))

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        _request: Request, _exc: RequestValidationError
    ) -> JSONResponse:
        # Never echo raw request payloads, keys, or plaintext in validation errors.
        return _apply_security_headers(
            JSONResponse(
                status_code=400,
                content={"error": "validation_error", "detail": "Invalid request format."},
            )
        )

    @app.exception_handler(Exception)
    async def generic_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
        return _apply_security_headers(
            JSONResponse(
                status_code=500,
                content={"error": "internal_error", "detail": "Internal server error."},
            )
        )

    @app.get("/")
    async def index() -> FileResponse:
        index_path = STATIC_DIR / "index.html"
        if not index_path.is_file():
            raise HTTPException(status_code=404, detail={"error": "not_found", "detail": "Not found."})
        return FileResponse(index_path, media_type="text/html; charset=utf-8")

    @app.get("/static/{asset_name}")
    async def serve_static(asset_name: str) -> FileResponse:
        entry = STATIC_ALLOWLIST.get(asset_name)
        if entry is None:
            raise HTTPException(status_code=404, detail={"error": "not_found", "detail": "Not found."})
        filename, media_type = entry
        file_path = STATIC_DIR / filename
        if not file_path.is_file():
            raise HTTPException(status_code=404, detail={"error": "not_found", "detail": "Not found."})
        return FileResponse(file_path, media_type=media_type)

    @app.get("/vendor/quantaegis/{asset_name}")
    async def serve_vendor(asset_name: str) -> FileResponse:
        mjs_path, wasm_path = resolve_vendor_assets(local_mode=state.local_vendor_mode)
        if asset_name == "quantaegis.mjs":
            target, media_type = mjs_path, "text/javascript; charset=utf-8"
        elif asset_name == "quantaegis_wasm.wasm":
            target, media_type = wasm_path, "application/wasm"
        else:
            raise HTTPException(status_code=404, detail={"error": "not_found", "detail": "Not found."})
        if not target.is_file():
            raise HTTPException(
                status_code=404,
                detail={
                    "error": "wasm_asset_missing",
                    "detail": (
                        "Required @quantaegis/wasm asset is missing. Run `npm ci --ignore-scripts` "
                        "in examples/web-wasm-fastapi/ or build locally with QUANTAEGIS_DEMO_LOCAL=1."
                    ),
                },
            )
        return FileResponse(target, media_type=media_type)

    @app.get("/api/v1/bootstrap")
    async def bootstrap() -> dict[str, Any]:
        active_policy, policy_epoch = await state.get_policy_snapshot()
        return {
            "service": SERVICE_ID,
            "purpose": KEYBUNDLE_PURPOSE,
            "bundle_id": state.bundle_id,
            "issued_at": state.bundle_issued_at,
            "expires_at": state.bundle_expires_at,
            "quantaegis_version": quantaegis.__version__,
            "trust_model": (
                "Local same-origin trust demo with a startup-generated signing keypair. "
                "Verifying this bundle against the server_sig_pk returned here checks "
                "self-consistency only; active MITM defense requires TLS and an out-of-band "
                "pre-trusted/pinned verifying key."
            ),
            "kems": [
                {
                    "algorithm": "X-Wing",
                    "ek_len": XWING_EK_LEN,
                    "ct_len": ALLOWED_KEM_CT_LENS["X-Wing"],
                    "ek_b64u": b64u_encode(state.raw_ek_xwing),
                },
                {
                    "algorithm": "ML-KEM-768",
                    "ek_len": MLKEM768_EK_LEN,
                    "ct_len": ALLOWED_KEM_CT_LENS["ML-KEM-768"],
                    "ek_b64u": b64u_encode(state.raw_ek_768),
                    "spki_pem": state.spki_pem_768,
                },
            ],
            "server_sig_alg": "MLDSA65-Ed25519-SHA512",
            "server_sig_pk_b64u": b64u_encode(state.server_sig_pk),
            "bundle_sig_b64u": b64u_encode(state.bundle_sig),
            "active_policy": active_policy.value,
            "policy_epoch": policy_epoch,
            "policy_toggle_enabled": state.allow_policy_toggle,
            "limits": {
                "max_envelope_bytes": state.max_envelope_bytes,
                "max_submission_body_bytes": state.max_submission_body_bytes,
                "challenge_ttl_seconds": int(state.challenge_ttl_seconds),
            },
        }

    @app.post("/api/v1/challenge")
    async def create_challenge(request: Request) -> dict[str, Any]:
        _enforce_same_origin(request, state.allowed_hosts)
        _check_json_content_type(request)
        body = await _read_json_object_bounded(request, DEFAULT_MAX_SMALL_JSON_BYTES)

        unknown = set(body.keys()) - {"require_client_signature"}
        if unknown:
            raise HTTPException(
                status_code=400,
                detail={"error": "invalid_request", "detail": "Unexpected field in challenge request."},
            )
        req_sig = body.get("require_client_signature", True)
        if not isinstance(req_sig, bool):
            raise HTTPException(
                status_code=400,
                detail={
                    "error": "invalid_request",
                    "detail": "require_client_signature must be a boolean.",
                },
            )

        challenge_id, ttl_seconds, fixed_req_sig = await state.issue_challenge(
            require_client_signature=req_sig
        )
        return {
            "challenge_id": challenge_id,
            "expires_in_seconds": ttl_seconds,
            "require_client_signature": fixed_req_sig,
        }

    @app.post("/api/v1/submissions")
    async def submit_envelope(request: Request) -> dict[str, Any]:
        _enforce_same_origin(request, state.allowed_hosts)
        _check_json_content_type(request)
        if not await state.check_submission_rate_limit():
            raise HTTPException(
                status_code=429,
                detail={
                    "error": "rate_limit_exceeded",
                    "detail": "Submission rate limit exceeded.",
                },
            )

        # Stage 1: Stream size limit, strict JSON schema, canonical Base64url,
        # lowercase UUIDv4, and allowed QAEN v1 suite inspection.
        body = await _read_json_object_bounded(request, state.max_submission_body_bytes)
        if not set(body.keys()).issubset(SUBMISSION_ALLOWED_KEYS):
            raise HTTPException(
                status_code=400,
                detail={"error": "invalid_request", "detail": "Unexpected field in submission."},
            )

        challenge_id = body.get("challenge_id")
        submission_id = body.get("submission_id")
        envelope_b64u = body.get("envelope_b64u")
        client_vk_b64u = body.get("client_vk_b64u")
        client_sig_b64u = body.get("client_sig_b64u")

        if not is_valid_challenge_id(challenge_id):
            raise HTTPException(
                status_code=400,
                detail={"error": "invalid_request", "detail": "Invalid challenge_id format."},
            )
        if not is_valid_lowercase_uuid4(submission_id):
            raise HTTPException(
                status_code=400,
                detail={"error": "invalid_request", "detail": "submission_id must be lowercase UUIDv4."},
            )
        if not isinstance(envelope_b64u, str):
            raise HTTPException(
                status_code=400,
                detail={"error": "invalid_request", "detail": "envelope_b64u must be a string."},
            )
        try:
            envelope = b64u_decode_strict(envelope_b64u, max_len=state.max_envelope_bytes)
        except ValueError as exc:
            raise HTTPException(
                status_code=400,
                detail={"error": "invalid_request", "detail": "Invalid envelope_b64u encoding or size."},
            ) from exc
        if len(envelope) < 26:
            raise HTTPException(
                status_code=400,
                detail={"error": "invalid_request", "detail": "Envelope is too short."},
            )

        vk_key_present = "client_vk_b64u" in body
        sig_key_present = "client_sig_b64u" in body
        if vk_key_present != sig_key_present:
            raise HTTPException(
                status_code=400,
                detail={
                    "error": "invalid_request",
                    "detail": "client_vk_b64u and client_sig_b64u must either both be provided or both omitted.",
                },
            )

        vk_present = client_vk_b64u is not None
        sig_present = client_sig_b64u is not None
        if vk_present != sig_present:
            raise HTTPException(
                status_code=400,
                detail={
                    "error": "invalid_request",
                    "detail": "client_vk_b64u and client_sig_b64u must either both be provided or both omitted.",
                },
            )

        client_vk: bytes | None = None
        client_sig: bytes | None = None
        if vk_present and sig_present:
            if not isinstance(client_vk_b64u, str) or not isinstance(client_sig_b64u, str):
                raise HTTPException(
                    status_code=400,
                    detail={"error": "invalid_request", "detail": "Client key/signature must be strings."},
                )
            try:
                client_vk = b64u_decode_strict(client_vk_b64u, expected_len=MlDsa65Ed25519.PK_LEN)
                client_sig = b64u_decode_strict(client_sig_b64u, expected_len=MlDsa65Ed25519.SIG_LEN)
            except ValueError as exc:
                raise HTTPException(
                    status_code=400,
                    detail={
                        "error": "invalid_request",
                        "detail": "Invalid client_vk_b64u or client_sig_b64u encoding/length.",
                    },
                ) from exc

        # Do not keep the Base64 strings alive across the asynchronous work.
        del body, envelope_b64u, client_vk_b64u, client_sig_b64u
        try:
            kem_name, aead_name, kem_ct_len = Envelope.inspect(envelope)
        except QuantAegisError as exc:
            raise HTTPException(
                status_code=400,
                detail={"error": "invalid_envelope", "detail": "Malformed QAEN v1 envelope."},
            ) from exc

        if ALLOWED_KEM_CT_LENS.get(kem_name) != kem_ct_len or aead_name != ALLOWED_AEAD_NAME:
            raise HTTPException(
                status_code=400,
                detail={
                    "error": "unsupported_suite",
                    "detail": "Only X-Wing/1120 or ML-KEM-768/1088 with AES-256-GCM are permitted.",
                },
            )

        # Stage 2: Verify live challenge existence and bounded-concurrency client signature.
        live_record = await state.peek_live_challenge(challenge_id)
        if live_record is None:
            raise HTTPException(
                status_code=409,
                detail={
                    "error": "challenge_invalid_or_used",
                    "detail": "Challenge is unknown, expired, or already consumed.",
                },
            )

        has_client_sig = client_vk is not None and client_sig is not None
        if live_record.require_client_signature and not has_client_sig:
            raise HTTPException(
                status_code=400,
                detail={
                    "error": "client_signature_required",
                    "detail": "This challenge requires a valid ephemeral client signature.",
                },
            )

        envelope_hash = sha3_256(envelope)

        if has_client_sig:
            assert client_vk is not None and client_sig is not None
            submit_frame = encode_submit_frame(
                challenge_id=challenge_id,
                submission_id=submission_id,
                envelope_sha3_256=envelope_hash,
            )
            async with state.crypto_semaphore:
                try:
                    await anyio.to_thread.run_sync(
                        lambda: MlDsa65Ed25519.verify(
                            client_vk,
                            submit_frame,
                            client_sig,
                            ctx=CTX_SUBMIT,
                        )
                    )
                except (VerificationError, InvalidKeyError, QuantAegisError) as exc:
                    raise HTTPException(
                        status_code=400,
                        detail={
                            "error": "invalid_client_signature",
                            "detail": "Client signature verification failed.",
                        },
                    ) from exc

        # Stage 3: Atomically re-check TTL and consume the single-use challenge.
        # Consumption boundary: once consumed here, the challenge is NOT refunded even
        # if Stage 4 fails (policy violation or decryption/AAD failure).
        consumed = await state.consume_challenge_atomic(challenge_id)
        if consumed is None:
            raise HTTPException(
                status_code=409,
                detail={
                    "error": "challenge_invalid_or_used",
                    "detail": "Challenge is unknown, expired, or already consumed.",
                },
            )

        # Stage 4: Server-reconstructed AAD + shared policy/epoch snapshot for open & receipt.
        expected_aad = build_caller_aad(
            challenge_id=consumed.challenge_id,
            submission_id=submission_id,
            kem_name=kem_name,
        )
        snapshot_policy, snapshot_epoch = await state.get_policy_snapshot()

        async with state.crypto_semaphore:
            try:
                plaintext = await anyio.to_thread.run_sync(
                    lambda: Envelope.open_with_keyring(
                        state.kem_keyring,
                        envelope,
                        aad=expected_aad,
                        policy=snapshot_policy,
                    )
                )
            except PolicyViolationError as exc:
                raise HTTPException(
                    status_code=422,
                    detail={
                        "error": "policy_violation",
                        "detail": "Envelope KEM violates the active security policy.",
                        "active_policy": snapshot_policy.value,
                        "policy_epoch": snapshot_epoch,
                    },
                ) from exc
            except (DecryptionError, InvalidCiphertextError, InvalidKeyError, QuantAegisError) as exc:
                raise HTTPException(
                    status_code=400,
                    detail={
                        "error": "decryption_failed",
                        "detail": "Envelope authentication or decryption failed.",
                    },
                ) from exc

        plaintext_bytes = len(plaintext)
        # Drop plaintext immediately; never log, preview, or hash decrypted plaintext.
        del plaintext

        # Immediate cutover enforcement: re-check policy epoch after decryption completes.
        current_policy, current_epoch = await state.get_policy_snapshot()
        _assert_policy_epoch_unchanged(
            current_policy=current_policy,
            current_epoch=current_epoch,
            snapshot_epoch=snapshot_epoch,
            kem_name=kem_name,
        )

        received_at = _format_utc_iso(_utc_now())
        receipt_frame = encode_receipt_frame(
            submission_id=submission_id,
            challenge_id=consumed.challenge_id,
            kem_name=kem_name,
            aead_name=aead_name,
            active_policy=snapshot_policy.value,
            policy_epoch=snapshot_epoch,
            envelope_sha3_256=envelope_hash,
            received_at=received_at,
            client_signed=has_client_sig,
        )
        async with state.crypto_semaphore:
            receipt_sig = await anyio.to_thread.run_sync(
                lambda: state.sign_receipt(receipt_frame)
            )

        # Final commit guard: re-check policy epoch after receipt signing completes so a
        # cutover finishing while receipt signing was in flight cannot yield a stale 200.
        final_policy, final_epoch = await state.get_policy_snapshot()
        _assert_policy_epoch_unchanged(
            current_policy=final_policy,
            current_epoch=final_epoch,
            snapshot_epoch=snapshot_epoch,
            kem_name=kem_name,
        )

        return {
            "status": "accepted",
            "submission_id": submission_id,
            "challenge_id": consumed.challenge_id,
            "kem_name": kem_name,
            "aead_name": aead_name,
            "active_policy": snapshot_policy.value,
            "policy_epoch": snapshot_epoch,
            "envelope_sha3_256_hex": envelope_hash.hex(),
            "received_at": received_at,
            "client_signed": has_client_sig,
            "plaintext_bytes": plaintext_bytes,
            "envelope_bytes": len(envelope),
            "kem_ct_bytes": kem_ct_len,
            "receipt_sig_b64u": b64u_encode(receipt_sig),
        }

    @app.post("/api/v1/admin/policy")
    async def update_policy(request: Request) -> dict[str, Any]:
        if not state.allow_policy_toggle:
            raise HTTPException(
                status_code=403,
                detail={
                    "error": "policy_toggle_disabled",
                    "detail": (
                        "Policy toggle is disabled by default. Opt in locally with "
                        "DEMO_ALLOW_POLICY_TOGGLE=1."
                    ),
                },
            )

        _enforce_same_origin(request, state.allowed_hosts)
        _check_json_content_type(request)

        if not await state.check_admin_rate_limit():
            raise HTTPException(
                status_code=429,
                detail={"error": "rate_limit_exceeded", "detail": "Admin rate limit exceeded."},
            )

        token_values = request.headers.getlist("x-demo-admin-token")
        provided_token = token_values[0] if len(token_values) == 1 else None
        if not state.verify_admin_token(provided_token):
            raise HTTPException(
                status_code=403,
                detail={"error": "invalid_admin_token", "detail": "Missing or invalid session admin token."},
            )

        body = await _read_json_object_bounded(request, DEFAULT_MAX_SMALL_JSON_BYTES)
        if set(body.keys()) != {"policy"} or not isinstance(body.get("policy"), str):
            raise HTTPException(
                status_code=400,
                detail={
                    "error": "invalid_request",
                    "detail": "Body must be {\"policy\": \"cryptrec_category3_plus\" | \"hybrid_required\"}.",
                },
            )

        target_policy = POLICY_MAP.get(body["policy"])
        if target_policy is None:
            raise HTTPException(
                status_code=400,
                detail={
                    "error": "invalid_policy",
                    "detail": "Supported policies: cryptrec_category3_plus, hybrid_required.",
                },
            )

        active_policy, policy_epoch = await state.set_policy(target_policy)
        return {
            "active_policy": active_policy.value,
            "policy_epoch": policy_epoch,
        }

    return app


app = create_app(emit_admin_token_notice=True)


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("PORT", "8000"))
    uvicorn.run(
        app,
        host="127.0.0.1",
        port=port,
        reload=False,
        workers=1,
        proxy_headers=False,
    )
