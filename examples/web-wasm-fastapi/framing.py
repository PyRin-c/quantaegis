"""Canonical binary framing, Base64url validation, and AAD construction.

Shared wire contract between the Python FastAPI backend (``app.py``) and the
browser / Node.js ESM module (``static/framing.mjs``). Every variable-length
field is prefixed with an unsigned 32-bit big-endian byte length so no
delimiter collision or field-boundary ambiguity is possible.
"""

from __future__ import annotations

import base64
import re
import struct
from collections.abc import Sequence

# Domain separation contexts for MLDSA65-Ed25519-SHA512 (UTF-8, <= 255 bytes).
CTX_KEYBUNDLE: bytes = b"quantaegis-demo-keybundle-v1"
CTX_SUBMIT: bytes = b"quantaegis-demo-submit-v1"
CTX_RECEIPT: bytes = b"quantaegis-demo-receipt-v1"

SERVICE_ID: str = "quantaegis-secure-drop-demo"
KEYBUNDLE_PURPOSE: str = "pqc-secure-drop-key-bundle"

XWING_EK_LEN: int = 1216
XWING_CT_LEN: int = 1120
MLKEM768_EK_LEN: int = 1184
MLKEM768_CT_LEN: int = 1088
SHA3_256_LEN: int = 32
CHALLENGE_RAW_LEN: int = 16
CHALLENGE_B64U_LEN: int = 22

ALLOWED_KEM_CT_LENS: dict[str, int] = {
    "X-Wing": XWING_CT_LEN,
    "ML-KEM-768": MLKEM768_CT_LEN,
}
ALLOWED_AEAD_NAME: str = "AES-256-GCM"

_B64U_RE = re.compile(r"^[A-Za-z0-9_-]*$")
_UUID4_LOWER_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
_ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def b64u_encode(data: bytes) -> str:
    """Encode raw bytes as unpadded canonical Base64url (RFC 4648 Section 5)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode_strict(text: str, *, expected_len: int | None = None, max_len: int | None = None) -> bytes:
    """Strictly decode canonical unpadded Base64url, rejecting padding or non-canonical bits."""
    if not isinstance(text, str):
        raise ValueError("base64url input must be a string")
    if len(text) % 4 == 1 or not _B64U_RE.fullmatch(text):
        raise ValueError("invalid base64url encoding")
    pad_len = (-len(text)) % 4
    padded = text + ("=" * pad_len)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:  # noqa: BLE001
        raise ValueError("invalid base64url payload") from exc
    if b64u_encode(raw) != text:
        raise ValueError("non-canonical base64url encoding")
    if expected_len is not None and len(raw) != expected_len:
        raise ValueError("unexpected decoded byte length")
    if max_len is not None and len(raw) > max_len:
        raise ValueError("decoded byte length exceeds maximum")
    return raw


def is_valid_lowercase_uuid4(value: str) -> bool:
    """Return True iff ``value`` is a canonical lowercase UUIDv4 string."""
    return isinstance(value, str) and bool(_UUID4_LOWER_RE.fullmatch(value))


def is_valid_challenge_id(value: str) -> bool:
    """Return True iff ``value`` is a canonical 128-bit Base64url challenge ID."""
    if not isinstance(value, str) or len(value) != CHALLENGE_B64U_LEN:
        return False
    try:
        b64u_decode_strict(value, expected_len=CHALLENGE_RAW_LEN)
    except ValueError:
        return False
    return True


def is_valid_iso_utc(value: str) -> bool:
    """Return True iff ``value`` matches ``YYYY-MM-DDTHH:MM:SSZ``."""
    return isinstance(value, str) and bool(_ISO_UTC_RE.fullmatch(value))


def encode_frame(tag: str, fields: Sequence[bytes | str]) -> bytes:
    """Encode ``tag`` and ``fields`` using u32 big-endian length prefixes.

    Layout::

        u32_be(len(tag_utf8)) || tag_utf8
        || u32_be(len(fields))
        || for f in fields: u32_be(len(f_bytes)) || f_bytes
    """
    tag_bytes = tag.encode("utf-8")
    if len(tag_bytes) > 0xFFFFFFFF:
        raise ValueError("tag too long")
    parts: list[bytes] = [
        struct.pack(">I", len(tag_bytes)),
        tag_bytes,
        struct.pack(">I", len(fields)),
    ]
    for field in fields:
        if isinstance(field, str):
            raw = field.encode("utf-8")
        elif isinstance(field, (bytes, bytearray, memoryview)):
            raw = bytes(field)
        else:
            raise TypeError("frame field must be str or bytes-like")
        if len(raw) > 0xFFFFFFFF:
            raise ValueError("frame field too long")
        parts.append(struct.pack(">I", len(raw)))
        parts.append(raw)
    return b"".join(parts)


def encode_keybundle_frame(
    *,
    service: str,
    purpose: str,
    bundle_id: str,
    issued_at: str,
    expires_at: str,
    raw_ek_xwing: bytes,
    raw_ek_768: bytes,
) -> bytes:
    """Encode the canonical Key Bundle payload signed with ``CTX_KEYBUNDLE``."""
    if len(raw_ek_xwing) != XWING_EK_LEN:
        raise ValueError(f"raw_ek_xwing must be {XWING_EK_LEN} bytes")
    if len(raw_ek_768) != MLKEM768_EK_LEN:
        raise ValueError(f"raw_ek_768 must be {MLKEM768_EK_LEN} bytes")
    return encode_frame(
        "keybundle-v1",
        (
            service,
            purpose,
            bundle_id,
            issued_at,
            expires_at,
            "X-Wing",
            raw_ek_xwing,
            "ML-KEM-768",
            raw_ek_768,
        ),
    )


def encode_submit_frame(
    *,
    challenge_id: str,
    submission_id: str,
    envelope_sha3_256: bytes,
) -> bytes:
    """Encode the canonical submission payload signed with ``CTX_SUBMIT``."""
    if len(envelope_sha3_256) != SHA3_256_LEN:
        raise ValueError("envelope_sha3_256 must be 32 bytes")
    return encode_frame(
        "submit-v1",
        (
            challenge_id,
            submission_id,
            envelope_sha3_256,
        ),
    )


def encode_receipt_frame(
    *,
    submission_id: str,
    challenge_id: str,
    kem_name: str,
    aead_name: str,
    active_policy: str,
    policy_epoch: int,
    envelope_sha3_256: bytes,
    received_at: str,
    client_signed: bool,
) -> bytes:
    """Encode the canonical receipt payload signed with ``CTX_RECEIPT``."""
    if not isinstance(policy_epoch, int) or isinstance(policy_epoch, bool) or policy_epoch < 0:
        raise ValueError("policy_epoch must be a non-negative integer")
    if len(envelope_sha3_256) != SHA3_256_LEN:
        raise ValueError("envelope_sha3_256 must be 32 bytes")
    return encode_frame(
        "receipt-v1",
        (
            submission_id,
            challenge_id,
            kem_name,
            aead_name,
            active_policy,
            str(policy_epoch),
            envelope_sha3_256,
            received_at,
            "true" if client_signed else "false",
        ),
    )


def build_caller_aad(*, challenge_id: str, submission_id: str, kem_name: str) -> bytes:
    """Build the canonical ASCII caller AAD bound into the QAEN v1 envelope."""
    if not is_valid_challenge_id(challenge_id):
        raise ValueError("invalid challenge_id")
    if not is_valid_lowercase_uuid4(submission_id):
        raise ValueError("invalid submission_id")
    if kem_name not in ALLOWED_KEM_CT_LENS:
        raise ValueError("unsupported kem_name")
    return f"quantaegis-demo-v1|ch={challenge_id}|sub={submission_id}|kem={kem_name}".encode("ascii")
