"""RFC 9964 pure ML-DSA-65 service-to-service backchannel JWT, zero-downtime key
rotation, and BFF 4 KB cookie boundary example.

Architecture & Standards:
- Pure ML-DSA-65 ONLY per RFC 9964 §§3-6 (composite schemes such as
  MLDSA65-Ed25519 and custom JOSE ``alg`` values are intentionally excluded):
  * ``alg``: ``"ML-DSA-65"``
  * Public JWK: ``kty="AKP"``, ``alg="ML-DSA-65"``, ``pub`` (raw 1,952 B
    unpadded Base64url); ``priv`` MUST NOT appear in public keys.
  * Private JWK: adds ``priv`` (32-byte FIPS 204 seed, unpadded Base64url;
    expanded 4,032-byte secret keys are NOT used in RFC 9964 JWKs).
  * Pure ML-DSA signing/verification with empty context ``ctx = b""`` and raw
    3,309-byte signatures.
  * AKP JWK Thumbprint (RFC 7638 + RFC 9964 §6): SHA-256 over canonical JSON
    ``{"alg":...,"kty":"AKP","pub":...}``.
  * Incoming JWS signing input is always the raw ASCII ``protected64.payload64``
    wire bytes — never re-serialized JSON.
- Clear two-layer separation (RFC 9964 Appendix A.1 / RFC 8725 §3 / RFC 7797):
  * Layer 1 (``verify_jws_compact``): pure RFC 9964 ML-DSA-65 JWS signature
    verification. Accepts RFC 9964 Appendix A.1 Figure 4 verbatim.
  * Layer 2 (``BackchannelJwtVerifier``): strict backchannel JWT verifier with
    explicit typing (``typ="quantaegis-backchannel+jwt"``), duplicate JSON key
    rejection, ``NaN``/``Infinity`` rejection, ``b64``/``crit``/``jku``/``jwk``/
    ``x5u`` rejection, pre-lookup string checks on ``iss``/``kid``, fixed local
    trust table lookup yielding a single key, and post-signature claim checks.
    Intentionally rejects RFC 9964 Appendix A.1 Figure 4.
- BFF 4 KB cookie boundary:
  * ML-DSA-65 JWTs are strictly for server-to-server backchannel requests and
    are NEVER sent to browsers.
  * Browsers receive only an opaque 32-byte CSPRNG session ID (43-char unpadded
    Base64url) inside ``__Host-session=<id>; Secure; HttpOnly; Path=/; SameSite=Lax``
    (98-byte field value; 110-byte ``Set-Cookie: `` line excluding CRLF; ``Domain``
    omitted). TLS, session rotation/revocation, and CSRF protection remain BFF
    responsibilities.

Memory-hygiene & operational notes:
- QuantAegis zeroizes native Rust secret buffers on exit, but Python ``bytes``
  and ``str`` objects (32-byte seeds, expanded ``sk``, private JWKs) are
  immutable and owned by the Python allocator, so this library cannot zeroize
  them. Keep secret lifetimes short.
- ``jti`` prevents token replay ONLY if the verifier tracks consumed ``jti``
  values (e.g., in a bounded TTL store); stateless verification alone does not
  stop replay within the token's lifetime.
- ``SecurityPolicy.HYBRID_REQUIRED`` rejects pure ``ML-DSA-65`` with
  ``PolicyViolationError``; use ``SecurityPolicy.CRYPTREC_CATEGORY3_PLUS`` (the
  default) when wrapping pure ML-DSA-65 keys in ``AgileSignature``.
"""

from __future__ import annotations

import base64
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
from pathlib import Path
import re
import secrets
import time
from typing import Any, Final, NoReturn, TypeGuard

from quantaegis import (
    AgileSignature,
    MlDsa44,
    MlDsa65,
    SecurityPolicy,
    VerificationError,
)

# ---------------------------------------------------------------------------
# Protocol & cryptographic constants
# ---------------------------------------------------------------------------

ALG_ML_DSA_65: Final[str] = "ML-DSA-65"
ALG_ML_DSA_44: Final[str] = "ML-DSA-44"
ALG_EDDSA: Final[str] = "EdDSA"
JWK_KTY_AKP: Final[str] = "AKP"
BACKCHANNEL_JWT_TYP: Final[str] = "quantaegis-backchannel+jwt"
ML_DSA_PURE_CTX: Final[bytes] = b""

# Strict wire/size bounds
DEFAULT_MAX_TOKEN_BYTES: Final[int] = 12_288
DEFAULT_MAX_JWK_JSON_BYTES: Final[int] = 16_384
DEFAULT_CLOCK_SKEW_SECONDS: Final[int] = 30
DEFAULT_MAX_LIFETIME_SECONDS: Final[int] = 300
RFC6265_COOKIE_LIMIT_BYTES: Final[int] = 4_096

# RFC 8037 Ed25519 raw signature length (used solely for same-fixture wire-size comparison)
ED25519_SIG_LEN: Final[int] = 64

# Browser opaque session cookie constants
OPAQUE_SESSION_RAW_BYTES: Final[int] = 32
OPAQUE_SESSION_B64URL_CHARS: Final[int] = 43
HOST_SESSION_COOKIE_PREFIX: Final[str] = "__Host-session="
HOST_SESSION_COOKIE_ATTRS: Final[str] = "; Secure; HttpOnly; Path=/; SameSite=Lax"
EXPECTED_COOKIE_VALUE_BYTES: Final[int] = 98
EXPECTED_SET_COOKIE_LINE_BYTES: Final[int] = 110

# RFC 7797 / RFC 7515 / RFC 8725 forbidden JOSE protected header parameters
FORBIDDEN_HEADER_PARAMS: Final[frozenset[str]] = frozenset(
    {
        "b64",
        "crit",
        "jku",
        "jwk",
        "x5u",
        "x5c",
        "x5t",
        "x5t#S256",
    }
)

_B64URL_RE: Final[re.Pattern[str]] = re.compile(r"\A[A-Za-z0-9_-]*\Z")
FIXTURE_RFC9964_FIG4: Final[Path] = (
    Path(__file__).resolve().parent / "fixtures" / "rfc9964_fig4_mldsa65.json"
)


# ---------------------------------------------------------------------------
# Structured exception hierarchy
# ---------------------------------------------------------------------------


class PqcJwtError(ValueError):
    """Base error for RFC 9964 JWS, strict backchannel JWT, and BFF guards."""

    def __init__(self, message: str, *, code: str) -> None:
        super().__init__(message)
        self.code = code


class MalformedTokenError(PqcJwtError):
    """Raised on structural, encoding, size, or strict JSON parsing violations."""


class MalformedJwkError(PqcJwtError):
    """Raised when an RFC 9964 AKP JWK is malformed or violates parameter rules."""


class HeaderValidationError(PqcJwtError):
    """Raised when protected JWS/JWT header parameters violate strict policy."""


class IssuerValidationError(PqcJwtError):
    """Raised when ``iss`` is missing, non-string, or not locally trusted."""


class UnknownKeyError(PqcJwtError):
    """Raised when ``kid`` is unknown or retired for a trusted issuer.

    Distinct from ``TokenExpiredError`` so callers and operators can
    distinguish key retirement (Stage 3 rotation) from token expiration.
    """


class SignatureVerificationError(PqcJwtError):
    """Raised when pure ML-DSA-65 signature verification fails."""


class ClaimValidationError(PqcJwtError):
    """Raised when post-signature JWT claims fail type, subject, audience, or time checks."""


class TokenExpiredError(ClaimValidationError):
    """Raised when a cryptographically valid JWT has passed ``exp + clock_skew``."""


class CookieBoundaryError(PqcJwtError):
    """Raised when a JWT or oversized token violates the BFF 4 KB cookie boundary."""


# ---------------------------------------------------------------------------
# Strict unpadded Base64url & strict JSON object parsing
# ---------------------------------------------------------------------------


def b64url_encode(data: bytes) -> str:
    """Encode bytes as unpadded Base64url ASCII (RFC 7515 §2)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode_strict(
    segment: str,
    *,
    label: str = "segment",
    allow_empty: bool = False,
    error_cls: type[PqcJwtError] = MalformedTokenError,
) -> bytes:
    """Decode strict unpadded Base64url and reject padding or non-canonical bits."""
    if type(segment) is not str:
        raise error_cls(f"{label} must be a str", code="invalid_base64url")
    if not segment:
        if allow_empty:
            return b""
        raise error_cls(f"{label} must not be empty", code="invalid_base64url")
    if not segment.isascii() or not _B64URL_RE.fullmatch(segment):
        raise error_cls(
            f"{label} contains non-Base64url characters or padding",
            code="invalid_base64url",
        )
    if len(segment) % 4 == 1:
        raise error_cls(f"{label} has invalid Base64url length", code="invalid_base64url")

    padded = segment + ("=" * (-len(segment) % 4))
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise error_cls(f"{label} Base64url decode failed", code="invalid_base64url") from exc

    # Reject non-canonical trailing bits (RFC 4648 §3.5).
    if b64url_encode(decoded) != segment:
        raise error_cls(
            f"{label} is not canonical unpadded Base64url",
            code="non_canonical_base64url",
        )
    return decoded


def parse_strict_json_object(
    raw: bytes | str,
    *,
    label: str,
    max_bytes: int,
    error_cls: type[PqcJwtError] = MalformedTokenError,
) -> dict[str, Any]:
    """Parse a UTF-8 JSON object while rejecting duplicate keys and NaN/Infinity."""
    if isinstance(raw, bytes):
        if len(raw) > max_bytes:
            raise error_cls(
                f"{label} exceeds maximum size of {max_bytes} bytes",
                code="oversized_input",
            )
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise error_cls(f"{label} is not valid UTF-8", code="invalid_utf8") from exc
    elif type(raw) is str:
        encoded = raw.encode("utf-8")
        if len(encoded) > max_bytes:
            raise error_cls(
                f"{label} exceeds maximum size of {max_bytes} bytes",
                code="oversized_input",
            )
        text = raw
    else:
        raise error_cls(f"{label} must be bytes or str", code="invalid_json")

    def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if key in obj:
                raise error_cls(
                    f"Duplicate JSON member {key!r} in {label}",
                    code="duplicate_json_key",
                )
            obj[key] = value
        return obj

    def _reject_constant(token: str) -> NoReturn:
        raise error_cls(
            f"Non-standard JSON constant {token!r} is forbidden in {label}",
            code="invalid_json_constant",
        )

    def _parse_finite_float(token: str) -> float:
        value = float(token)
        if not math.isfinite(value):
            raise error_cls(
                f"Non-finite JSON number {token!r} is forbidden in {label}",
                code="invalid_json_number",
            )
        return value

    try:
        parsed: Any = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
            parse_float=_parse_finite_float,
        )
    except PqcJwtError:
        raise
    except Exception as exc:
        raise error_cls(f"{label} is not valid JSON", code="invalid_json") from exc

    if type(parsed) is not dict:
        raise error_cls(f"{label} must be a JSON object", code="json_not_object")
    return parsed


def _is_strict_int(value: Any) -> TypeGuard[int]:
    """Return True only for exact ``int`` values (excluding ``bool``)."""
    return type(value) is int


def _is_nonempty_str(value: Any) -> TypeGuard[str]:
    """Return True only for non-empty exact ``str`` values."""
    return type(value) is str and len(value) > 0


# ---------------------------------------------------------------------------
# RFC 9964 §§3-6 AKP JWK & Thumbprint
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AkpPublicJwk:
    """Validated RFC 9964 public AKP JWK for pure ML-DSA-65."""

    alg: str
    pub: bytes
    kid: str

    def to_dict(self) -> dict[str, str]:
        """Serialize as a public AKP JWK dict (never contains ``priv``)."""
        return {
            "kty": JWK_KTY_AKP,
            "alg": self.alg,
            "pub": b64url_encode(self.pub),
            "kid": self.kid,
        }


@dataclass(frozen=True)
class AkpKeyPair:
    """ML-DSA-65 keypair derived from an RFC 9964 32-byte seed.

    WARNING: ``seed`` (32 B) and ``sk`` (4,032 B expanded) are both full
    private-key material. Python ``bytes`` objects are immutable and cannot be
    zeroized by QuantAegis.
    """

    seed: bytes
    pk: bytes
    sk: bytes
    kid: str

    def public_jwk(self) -> AkpPublicJwk:
        """Return the public-only RFC 9964 AKP JWK."""
        return AkpPublicJwk(alg=ALG_ML_DSA_65, pub=self.pk, kid=self.kid)

    def to_public_jwk_dict(self) -> dict[str, str]:
        """Serialize the public key as an RFC 9964 AKP JWK dict."""
        return self.public_jwk().to_dict()

    def to_private_jwk_dict(self) -> dict[str, str]:
        """Serialize the private key with its 32-byte seed (RFC 9964 §4)."""
        return {
            "kty": JWK_KTY_AKP,
            "alg": ALG_ML_DSA_65,
            "pub": b64url_encode(self.pk),
            "priv": b64url_encode(self.seed),
            "kid": self.kid,
        }


def compute_akp_thumbprint(pub: bytes, *, alg: str = ALG_ML_DSA_65) -> str:
    """Compute the RFC 7638 / RFC 9964 §6 AKP JWK Thumbprint (SHA-256).

    Required members in lexicographic order: ``alg``, ``kty``, ``pub``.
    """
    if alg != ALG_ML_DSA_65:
        raise MalformedJwkError(
            f"Only pure {ALG_ML_DSA_65} is supported for AKP thumbprints",
            code="unsupported_jwk_alg",
        )
    if len(pub) != MlDsa65.PK_LEN:
        raise MalformedJwkError(
            f"ML-DSA-65 public key must be {MlDsa65.PK_LEN} bytes, got {len(pub)}",
            code="invalid_jwk_pub_len",
        )
    canonical = json.dumps(
        {
            "alg": alg,
            "kty": JWK_KTY_AKP,
            "pub": b64url_encode(pub),
        },
        separators=(",", ":"),
        sort_keys=True,
        ensure_ascii=True,
    ).encode("utf-8")
    return b64url_encode(hashlib.sha256(canonical).digest())


def generate_ml_dsa_65_keypair(
    *,
    kid: str | None = None,
    seed: bytes | None = None,
) -> AkpKeyPair:
    """Generate a pure ML-DSA-65 keypair from a 32-byte OS CSPRNG seed."""
    if seed is None:
        seed_bytes = secrets.token_bytes(MlDsa65.SEED_LEN)
    else:
        if type(seed) is not bytes or len(seed) != MlDsa65.SEED_LEN:
            raise MalformedJwkError(
                f"ML-DSA-65 seed must be exactly {MlDsa65.SEED_LEN} bytes",
                code="invalid_jwk_priv_len",
            )
        seed_bytes = seed
    pk, sk = MlDsa65.from_seed(seed_bytes)
    resolved_kid = compute_akp_thumbprint(pk) if kid is None else kid
    if not _is_nonempty_str(resolved_kid):
        raise MalformedJwkError("kid must be a non-empty string", code="invalid_jwk_kid")
    return AkpKeyPair(seed=seed_bytes, pk=pk, sk=sk, kid=resolved_kid)


def _coerce_jwk_object(
    jwk_input: str | bytes | Mapping[str, Any],
    *,
    max_bytes: int = DEFAULT_MAX_JWK_JSON_BYTES,
) -> dict[str, Any]:
    if isinstance(jwk_input, (str, bytes)):
        return parse_strict_json_object(
            jwk_input,
            label="JWK",
            max_bytes=max_bytes,
            error_cls=MalformedJwkError,
        )
    if isinstance(jwk_input, Mapping):
        return dict(jwk_input)
    raise MalformedJwkError("JWK must be JSON text/bytes or a mapping", code="invalid_jwk")


def parse_public_jwk(
    jwk_input: str | bytes | Mapping[str, Any],
    *,
    require_kid: bool = True,
    max_bytes: int = DEFAULT_MAX_JWK_JSON_BYTES,
) -> AkpPublicJwk:
    """Parse and strictly validate a public RFC 9964 ML-DSA-65 AKP JWK."""
    obj = _coerce_jwk_object(jwk_input, max_bytes=max_bytes)

    # RFC 9964 §3: "The priv parameter contains private information and MUST NOT
    # be present in public keys."
    if "priv" in obj:
        raise MalformedJwkError(
            "Public AKP JWK MUST NOT contain 'priv' parameter (RFC 9964 §3)",
            code="public_jwk_contains_priv",
        )

    kty = obj.get("kty")
    if kty != JWK_KTY_AKP:
        raise MalformedJwkError(
            f"Expected kty={JWK_KTY_AKP!r}, got {kty!r}",
            code="invalid_jwk_kty",
        )

    alg = obj.get("alg")
    if alg != ALG_ML_DSA_65:
        raise MalformedJwkError(
            f"Expected alg={ALG_ML_DSA_65!r}, got {alg!r}",
            code="unsupported_jwk_alg",
        )

    pub_b64 = obj.get("pub")
    if not _is_nonempty_str(pub_b64):
        raise MalformedJwkError("JWK 'pub' must be a non-empty string", code="invalid_jwk_pub")
    pub = b64url_decode_strict(pub_b64, label="JWK pub", error_cls=MalformedJwkError)
    if len(pub) != MlDsa65.PK_LEN:
        raise MalformedJwkError(
            f"ML-DSA-65 'pub' must decode to {MlDsa65.PK_LEN} bytes, got {len(pub)}",
            code="invalid_jwk_pub_len",
        )

    raw_kid = obj.get("kid")
    if raw_kid is None:
        if require_kid:
            raise MalformedJwkError("Public JWK must include 'kid'", code="missing_jwk_kid")
        kid = compute_akp_thumbprint(pub)
    else:
        if not _is_nonempty_str(raw_kid):
            raise MalformedJwkError("JWK 'kid' must be a non-empty string", code="invalid_jwk_kid")
        kid = raw_kid

    return AkpPublicJwk(alg=ALG_ML_DSA_65, pub=pub, kid=kid)


def parse_private_jwk(
    jwk_input: str | bytes | Mapping[str, Any],
    *,
    max_bytes: int = DEFAULT_MAX_JWK_JSON_BYTES,
) -> AkpKeyPair:
    """Parse and validate a private RFC 9964 ML-DSA-65 AKP JWK (32-byte seed)."""
    obj = _coerce_jwk_object(jwk_input, max_bytes=max_bytes)

    kty = obj.get("kty")
    if kty != JWK_KTY_AKP:
        raise MalformedJwkError(
            f"Expected kty={JWK_KTY_AKP!r}, got {kty!r}",
            code="invalid_jwk_kty",
        )

    alg = obj.get("alg")
    if alg != ALG_ML_DSA_65:
        raise MalformedJwkError(
            f"Expected alg={ALG_ML_DSA_65!r}, got {alg!r}",
            code="unsupported_jwk_alg",
        )

    priv_b64 = obj.get("priv")
    if not _is_nonempty_str(priv_b64):
        raise MalformedJwkError(
            "Private AKP JWK must include a non-empty 'priv' seed",
            code="missing_jwk_priv",
        )
    seed = b64url_decode_strict(priv_b64, label="JWK priv", error_cls=MalformedJwkError)
    if len(seed) != MlDsa65.SEED_LEN:
        raise MalformedJwkError(
            f"RFC 9964 §4 ML-DSA-65 'priv' must be a 32-byte seed, got {len(seed)} bytes",
            code="invalid_jwk_priv_len",
        )

    pub_b64 = obj.get("pub")
    if not _is_nonempty_str(pub_b64):
        raise MalformedJwkError("Private AKP JWK must include 'pub'", code="invalid_jwk_pub")
    pub = b64url_decode_strict(pub_b64, label="JWK pub", error_cls=MalformedJwkError)
    if len(pub) != MlDsa65.PK_LEN:
        raise MalformedJwkError(
            f"ML-DSA-65 'pub' must decode to {MlDsa65.PK_LEN} bytes, got {len(pub)}",
            code="invalid_jwk_pub_len",
        )

    derived_pk, sk = MlDsa65.from_seed(seed)
    if not hmac.compare_digest(derived_pk, pub):
        raise MalformedJwkError(
            "JWK 'pub' does not match the public key derived from 'priv' seed",
            code="jwk_pub_priv_mismatch",
        )

    raw_kid = obj.get("kid")
    if raw_kid is None:
        kid = compute_akp_thumbprint(derived_pk)
    else:
        if not _is_nonempty_str(raw_kid):
            raise MalformedJwkError("JWK 'kid' must be a non-empty string", code="invalid_jwk_kid")
        kid = raw_kid

    return AkpKeyPair(seed=seed, pk=derived_pk, sk=sk, kid=kid)


# ---------------------------------------------------------------------------
# Single-key pure ML-DSA-65 verification helper
# ---------------------------------------------------------------------------


def verify_pure_mldsa65_single_key(
    public_key: bytes,
    signing_input: bytes,
    signature: bytes,
    *,
    use_agile_keyring: bool = False,
    policy: SecurityPolicy = SecurityPolicy.CRYPTREC_CATEGORY3_PLUS,
) -> None:
    """Verify a raw pure ML-DSA-65 signature (empty ``ctx = b""``) against ONE key.

    Enforces ``policy`` consistently on BOTH verification paths (direct
    ``MlDsa65.verify`` and single-key ``AgileSignature.verify_with_keyring``).
    In particular, ``SecurityPolicy.HYBRID_REQUIRED`` raises
    ``PolicyViolationError`` on both paths because RFC 9964 pure ML-DSA-65 is
    not a hybrid scheme.
    """
    if len(public_key) != MlDsa65.PK_LEN:
        raise SignatureVerificationError(
            f"Invalid ML-DSA-65 public key length: {len(public_key)}",
            code="invalid_key_length",
        )
    if len(signature) != MlDsa65.SIG_LEN:
        raise SignatureVerificationError(
            f"Invalid ML-DSA-65 signature length: {len(signature)} (expected {MlDsa65.SIG_LEN})",
            code="invalid_signature_length",
        )

    # Enforce QuantAegis SecurityPolicy consistently across both direct and
    # AgileSignature verification paths (raises PolicyViolationError under
    # SecurityPolicy.HYBRID_REQUIRED).
    vk_wire = AgileSignature.verifying_from_raw("ml-dsa-65", public_key, policy=policy)

    if use_agile_keyring:
        sig_wire = AgileSignature.signature_from_raw("ml-dsa-65", signature, policy=policy)
        try:
            AgileSignature.verify_with_keyring(
                [vk_wire],
                signing_input,
                sig_wire,
                ctx=ML_DSA_PURE_CTX,
                policy=policy,
            )
        except VerificationError as exc:
            raise SignatureVerificationError(
                "ML-DSA-65 signature verification failed",
                code="invalid_signature",
            ) from exc
    else:
        try:
            MlDsa65.verify(public_key, signing_input, signature, ctx=ML_DSA_PURE_CTX)
        except VerificationError as exc:
            raise SignatureVerificationError(
                "ML-DSA-65 signature verification failed",
                code="invalid_signature",
            ) from exc


# ---------------------------------------------------------------------------
# Layer 1: Pure RFC 9964 ML-DSA-65 Compact JWS
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class VerifiedJws:
    """Result of Layer 1 pure RFC 9964 ML-DSA-65 JWS signature verification."""

    header: dict[str, Any]
    payload: bytes
    signing_input: bytes
    signature: bytes


def _split_compact_jws(token: str, *, max_token_bytes: int) -> tuple[str, str, str, bytes]:
    if type(token) is not str:
        raise MalformedTokenError("Compact JWS/JWT must be a str", code="invalid_token_type")
    if not token.isascii():
        raise MalformedTokenError("Compact JWS/JWT must be ASCII only", code="non_ascii_token")
    if len(token) > max_token_bytes:
        raise MalformedTokenError(
            f"Token length {len(token)} exceeds maximum allowed {max_token_bytes} ASCII bytes",
            code="oversized_input",
        )
    parts = token.split(".")
    if len(parts) != 3:
        raise MalformedTokenError(
            f"Compact JWS/JWT must have exactly 3 segments, got {len(parts)}",
            code="invalid_segment_count",
        )
    protected64, payload64, sig64 = parts
    signing_input = f"{protected64}.{payload64}".encode("ascii")
    return protected64, payload64, sig64, signing_input


def _reject_forbidden_headers(header: Mapping[str, Any]) -> None:
    for param in ("b64", "crit", "jku", "jwk", "x5u", "x5c", "x5t", "x5t#S256"):
        if param in header:
            if param == "b64":
                raise HeaderValidationError(
                    "RFC 7797 'b64' unencoded payload option is forbidden",
                    code="forbidden_header_b64",
                )
            if param == "crit":
                raise HeaderValidationError(
                    "JWS 'crit' critical header extensions are forbidden",
                    code="forbidden_header_crit",
                )
            raise HeaderValidationError(
                f"In-token key reference header {param!r} is forbidden",
                code=f"forbidden_header_{param}",
            )


def sign_jws_compact(
    signing_key: bytes,
    payload: bytes,
    *,
    header: Mapping[str, Any],
) -> str:
    """Sign raw payload bytes into a compact RFC 9964 ML-DSA-65 JWS."""
    if header.get("alg") != ALG_ML_DSA_65:
        raise HeaderValidationError(
            f"Only alg={ALG_ML_DSA_65!r} is supported",
            code="unsupported_alg",
        )
    _reject_forbidden_headers(header)
    header_json = json.dumps(
        header, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")
    protected64 = b64url_encode(header_json)
    payload64 = b64url_encode(payload)
    signing_input = f"{protected64}.{payload64}".encode("ascii")
    sig = MlDsa65.sign(signing_key, signing_input, ctx=ML_DSA_PURE_CTX)
    return f"{protected64}.{payload64}.{b64url_encode(sig)}"


def verify_jws_compact(
    token: str,
    public_jwk: AkpPublicJwk,
    *,
    max_token_bytes: int = DEFAULT_MAX_TOKEN_BYTES,
    use_agile_keyring: bool = False,
    policy: SecurityPolicy = SecurityPolicy.CRYPTREC_CATEGORY3_PLUS,
) -> VerifiedJws:
    """Layer 1: Verify a compact RFC 9964 ML-DSA-65 JWS against a single public JWK.

    Verifies the raw ASCII ``protected64.payload64`` bytes directly without
    re-serializing header or payload. Does NOT enforce JWT ``typ`` or JWT claims,
    so non-JWT JWS vectors like RFC 9964 Appendix A.1 Figure 4 verify cleanly here
    while being rejected by Layer 2 (``BackchannelJwtVerifier``).
    """
    protected64, payload64, sig64, signing_input = _split_compact_jws(
        token, max_token_bytes=max_token_bytes
    )

    header_bytes = b64url_decode_strict(protected64, label="protected header")
    header = parse_strict_json_object(
        header_bytes,
        label="protected header",
        max_bytes=max_token_bytes,
    )
    _reject_forbidden_headers(header)

    alg = header.get("alg")
    if alg != ALG_ML_DSA_65 or public_jwk.alg != ALG_ML_DSA_65:
        raise HeaderValidationError(
            f"Algorithm mismatch or unsupported alg: header={alg!r}, jwk={public_jwk.alg!r}",
            code="unsupported_alg",
        )

    if "kid" in header:
        kid = header["kid"]
        if not _is_nonempty_str(kid):
            raise HeaderValidationError("Header 'kid' must be a non-empty string", code="invalid_kid")
        if kid != public_jwk.kid:
            raise UnknownKeyError(
                f"Header kid {kid!r} does not match expected key {public_jwk.kid!r}",
                code="unknown_or_retired_kid",
            )

    payload = b64url_decode_strict(payload64, label="JWS payload", allow_empty=True)
    signature = b64url_decode_strict(sig64, label="JWS signature")

    verify_pure_mldsa65_single_key(
        public_jwk.pub,
        signing_input,
        signature,
        use_agile_keyring=use_agile_keyring,
        policy=policy,
    )
    return VerifiedJws(
        header=header,
        payload=payload,
        signing_input=signing_input,
        signature=signature,
    )


# ---------------------------------------------------------------------------
# Layer 2: Fixed Local Trust Table & Strict Backchannel JWT Issuer/Verifier
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TrustedIssuer:
    """Fixed local trust entry for one backchannel JWT issuer."""

    issuer: str
    allowed_subjects: frozenset[str]
    keys: Mapping[str, AkpPublicJwk]
    allowed_alg: str = ALG_ML_DSA_65

    def __post_init__(self) -> None:
        if not _is_nonempty_str(self.issuer):
            raise ValueError("issuer must be a non-empty string")
        if self.allowed_alg != ALG_ML_DSA_65:
            raise ValueError(f"Only pure {ALG_ML_DSA_65!r} is permitted in TrustedIssuer")
        if not self.allowed_subjects or any(
            not _is_nonempty_str(sub) for sub in self.allowed_subjects
        ):
            raise ValueError("allowed_subjects must contain non-empty strings")
        for kid, jwk in self.keys.items():
            if not _is_nonempty_str(kid):
                raise ValueError("Trust-table kid must be a non-empty string")
            if jwk.alg != self.allowed_alg:
                raise ValueError(f"Key {kid!r} alg {jwk.alg!r} does not match {self.allowed_alg!r}")
            if jwk.kid != kid:
                raise ValueError(f"Key map entry {kid!r} does not match jwk.kid {jwk.kid!r}")


class LocalTrustTable:
    """Fixed local trust store indexed exclusively by validated ``(iss, kid)``.

    Never performs remote JWKS fetches or trusts in-token key headers.
    Supports 3-stage zero-downtime key rotation:
      1. ``add_public_key`` (pre-distribute new public key while old key signs)
      2. Issuer switches signing to new key (both keys verify in-flight tokens)
      3. ``remove_public_key`` after ``max_lifetime + clock_skew + cache_ttl``
    """

    def __init__(self) -> None:
        self._issuers: dict[str, dict[str, AkpPublicJwk]] = {}
        self._allowed_subjects: dict[str, frozenset[str]] = {}
        self._allowed_alg: dict[str, str] = {}

    def register_issuer(
        self,
        issuer: str,
        *,
        allowed_subjects: Iterable[str],
        public_keys: Sequence[AkpPublicJwk],
        allowed_alg: str = ALG_ML_DSA_65,
    ) -> None:
        """Register a locally trusted issuer with its initial public AKP JWKs."""
        key_map: dict[str, AkpPublicJwk] = {}
        for jwk in public_keys:
            if jwk.kid in key_map:
                raise ValueError(f"Duplicate kid {jwk.kid!r} for issuer {issuer!r}")
            key_map[jwk.kid] = jwk
        # Validate invariants via TrustedIssuer.
        validated = TrustedIssuer(
            issuer=issuer,
            allowed_subjects=frozenset(allowed_subjects),
            keys=key_map,
            allowed_alg=allowed_alg,
        )
        self._issuers[validated.issuer] = dict(validated.keys)
        self._allowed_subjects[validated.issuer] = validated.allowed_subjects
        self._allowed_alg[validated.issuer] = validated.allowed_alg

    def add_public_key(self, issuer: str, public_jwk: AkpPublicJwk) -> None:
        """Stage 1 rotation: pre-distribute a new public key for a trusted issuer."""
        if issuer not in self._issuers:
            raise IssuerValidationError(f"Unknown issuer {issuer!r}", code="unknown_issuer")
        if public_jwk.alg != self._allowed_alg[issuer]:
            raise MalformedJwkError(
                f"Key alg {public_jwk.alg!r} is not allowed for issuer {issuer!r}",
                code="unsupported_jwk_alg",
            )
        if public_jwk.kid in self._issuers[issuer]:
            raise ValueError(f"kid {public_jwk.kid!r} is already registered for issuer {issuer!r}")
        self._issuers[issuer][public_jwk.kid] = public_jwk

    def remove_public_key(self, issuer: str, kid: str) -> None:
        """Stage 3 rotation: retire an old public key from the trust table."""
        if issuer not in self._issuers:
            raise IssuerValidationError(f"Unknown issuer {issuer!r}", code="unknown_issuer")
        if kid not in self._issuers[issuer]:
            raise UnknownKeyError(
                f"kid {kid!r} not present for issuer {issuer!r}",
                code="unknown_or_retired_kid",
            )
        del self._issuers[issuer][kid]

    def active_kids(self, issuer: str) -> tuple[str, ...]:
        """Return currently trusted ``kid`` values for an issuer."""
        if issuer not in self._issuers:
            raise IssuerValidationError(f"Unknown issuer {issuer!r}", code="unknown_issuer")
        return tuple(self._issuers[issuer].keys())

    def lookup(self, issuer: str, kid: str) -> tuple[TrustedIssuer, AkpPublicJwk]:
        """Resolve a single trusted key by validated ``(issuer, kid)`` strings."""
        if not _is_nonempty_str(issuer):
            raise IssuerValidationError("iss must be a non-empty string", code="invalid_iss_type")
        if not _is_nonempty_str(kid):
            raise HeaderValidationError("kid must be a non-empty string", code="invalid_kid_type")

        keys = self._issuers.get(issuer)
        if keys is None:
            raise IssuerValidationError(
                f"Issuer {issuer!r} is not in the local trust table",
                code="unknown_issuer",
            )
        jwk = keys.get(kid)
        if jwk is None:
            raise UnknownKeyError(
                f"Key id {kid!r} is unknown or retired for issuer {issuer!r}",
                code="unknown_or_retired_kid",
            )
        trusted = TrustedIssuer(
            issuer=issuer,
            allowed_subjects=self._allowed_subjects[issuer],
            keys=keys,
            allowed_alg=self._allowed_alg[issuer],
        )
        return trusted, jwk


@dataclass(frozen=True)
class VerifiedBackchannelJwt:
    """Verified claims and key metadata returned by Layer 2 strict verification."""

    issuer: str
    subject: str
    audience: str
    jti: str
    iat: int
    exp: int
    kid: str
    alg: str
    claims: Mapping[str, Any]


def issue_backchannel_jwt(
    keypair: AkpKeyPair,
    *,
    issuer: str,
    subject: str,
    audience: str,
    now: int | None = None,
    ttl_seconds: int = 120,
    jti: str | None = None,
    extra_claims: Mapping[str, Any] | None = None,
) -> str:
    """Issue a strictly typed RFC 9964 pure ML-DSA-65 backchannel JWT."""
    if not _is_nonempty_str(issuer):
        raise ValueError("issuer must be a non-empty string")
    if not _is_nonempty_str(subject):
        raise ValueError("subject must be a non-empty string")
    if not _is_nonempty_str(audience):
        raise ValueError("audience must be a non-empty string")
    if not _is_strict_int(ttl_seconds) or ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be a positive int")

    issued_at = int(time.time()) if now is None else now
    if not _is_strict_int(issued_at):
        raise ValueError("now must be an int Unix timestamp")

    token_jti = b64url_encode(secrets.token_bytes(16)) if jti is None else jti
    if not _is_nonempty_str(token_jti):
        raise ValueError("jti must be a non-empty string")

    claims: dict[str, Any] = {
        "iss": issuer,
        "sub": subject,
        "aud": audience,
        "iat": issued_at,
        "exp": issued_at + ttl_seconds,
        "jti": token_jti,
    }
    if extra_claims is not None:
        for k, v in extra_claims.items():
            if k in claims:
                raise ValueError(f"extra_claims must not override reserved claim {k!r}")
            claims[k] = v

    header = {
        "alg": ALG_ML_DSA_65,
        "typ": BACKCHANNEL_JWT_TYP,
        "kid": keypair.kid,
    }
    payload_bytes = json.dumps(
        claims, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")
    return sign_jws_compact(keypair.sk, payload_bytes, header=header)


class BackchannelJwtVerifier:
    """Layer 2: Strict RFC 9964 + RFC 8725 backchannel JWT verifier.

    Enforces:
    1. Compact 3-segment ASCII token within ``max_token_bytes``.
    2. Strict unpadded Base64url decoding (exact re-encoding match).
    3. Strict UTF-8 JSON object parsing rejecting duplicate keys and
       ``NaN``/``Infinity`` in both header and claims.
    4. Exact ``typ == "quantaegis-backchannel+jwt"`` and ``alg == "ML-DSA-65"``,
       rejection of ``b64``, ``crit``, ``jku``, ``jwk``, ``x5u``, ``x5c``,
       ``x5t``, ``x5t#S256``.
    5. Strict ``type(iss) is str`` and ``type(kid) is str`` checks BEFORE any
       dictionary lookup into the fixed local trust table.
    6. Three-way ``alg`` consistency (header == JWK == local policy == ML-DSA-65)
       and single-key pure ML-DSA-65 verification over raw ASCII
       ``protected64.payload64`` bytes with empty ``ctx = b""``.
    7. Post-signature validation of ``iss``-``sub`` authorization, ``aud``,
       ``jti`` presence/type, ``iat``/``exp``/``nbf`` types, clock skew, and
       maximum token lifetime.
    """

    def __init__(
        self,
        trust_table: LocalTrustTable,
        *,
        expected_audience: str,
        clock_skew_seconds: int = DEFAULT_CLOCK_SKEW_SECONDS,
        max_lifetime_seconds: int = DEFAULT_MAX_LIFETIME_SECONDS,
        max_token_bytes: int = DEFAULT_MAX_TOKEN_BYTES,
        use_agile_keyring: bool = False,
        policy: SecurityPolicy = SecurityPolicy.CRYPTREC_CATEGORY3_PLUS,
    ) -> None:
        if not _is_nonempty_str(expected_audience):
            raise ValueError("expected_audience must be a non-empty string")
        if not _is_strict_int(clock_skew_seconds) or clock_skew_seconds < 0:
            raise ValueError("clock_skew_seconds must be a non-negative int")
        if not _is_strict_int(max_lifetime_seconds) or max_lifetime_seconds <= 0:
            raise ValueError("max_lifetime_seconds must be a positive int")
        if not _is_strict_int(max_token_bytes) or max_token_bytes <= 0:
            raise ValueError("max_token_bytes must be a positive int")
        self.trust_table = trust_table
        self.expected_audience = expected_audience
        self.clock_skew_seconds = clock_skew_seconds
        self.max_lifetime_seconds = max_lifetime_seconds
        self.max_token_bytes = max_token_bytes
        self.use_agile_keyring = use_agile_keyring
        self.policy = policy

    def verify(self, token: str, *, now: int | None = None) -> VerifiedBackchannelJwt:
        """Strictly verify a backchannel JWT and return its validated claims."""
        # 1. Size, ASCII, and 3-segment structure check (before decoding/parsing).
        protected64, payload64, sig64, signing_input = _split_compact_jws(
            token, max_token_bytes=self.max_token_bytes
        )

        # 2. Strict protected header decode, JSON parse, and header checks FIRST
        #    (before touching payload/sig so RFC 7797 b64=false, crit, wrong typ,
        #    or wrong alg fail immediately with explicit header errors).
        header_bytes = b64url_decode_strict(protected64, label="JWT header")
        header = parse_strict_json_object(
            header_bytes,
            label="JWT header",
            max_bytes=self.max_token_bytes,
        )
        _reject_forbidden_headers(header)

        typ = header.get("typ")
        if typ != BACKCHANNEL_JWT_TYP:
            raise HeaderValidationError(
                f"Expected typ={BACKCHANNEL_JWT_TYP!r}, got {typ!r}",
                code="invalid_typ",
            )

        alg = header.get("alg")
        if alg != ALG_ML_DSA_65:
            raise HeaderValidationError(
                f"Expected alg={ALG_ML_DSA_65!r}, got {alg!r}",
                code="unsupported_alg",
            )

        # 3. Strictly check kid is a non-empty string BEFORE any dict lookup.
        kid = header.get("kid")
        if not _is_nonempty_str(kid):
            raise HeaderValidationError(
                "Header 'kid' must be a non-empty string",
                code="invalid_kid_type",
            )

        # 4. Strict payload & signature decode + strict claims JSON parse.
        payload_bytes = b64url_decode_strict(payload64, label="JWT payload")
        claims = parse_strict_json_object(
            payload_bytes,
            label="JWT claims",
            max_bytes=self.max_token_bytes,
        )
        signature = b64url_decode_strict(sig64, label="JWT signature")

        # 5. Strictly check iss is a non-empty string BEFORE any dict lookup.
        iss = claims.get("iss")
        if not _is_nonempty_str(iss):
            raise IssuerValidationError(
                "Claim 'iss' must be a non-empty string",
                code="invalid_iss_type",
            )

        # 6. Fixed local trust-table lookup -> single unique key.
        trusted_issuer, public_jwk = self.trust_table.lookup(iss, kid)

        if not (alg == public_jwk.alg == trusted_issuer.allowed_alg == ALG_ML_DSA_65):
            raise HeaderValidationError(
                "Algorithm mismatch across header, JWK, and local policy",
                code="alg_mismatch",
            )

        # 7. Verify raw ASCII signing input against the single resolved key.
        verify_pure_mldsa65_single_key(
            public_jwk.pub,
            signing_input,
            signature,
            use_agile_keyring=self.use_agile_keyring,
            policy=self.policy,
        )

        # 8. Post-signature claim verification ONLY after signature passes.
        sub = claims.get("sub")
        if not _is_nonempty_str(sub):
            raise ClaimValidationError("Claim 'sub' must be a non-empty string", code="invalid_sub")
        if sub not in trusted_issuer.allowed_subjects:
            raise ClaimValidationError(
                f"Subject {sub!r} is not authorized for issuer {iss!r}",
                code="unauthorized_sub",
            )

        aud = claims.get("aud")
        if type(aud) is str:
            aud_ok = aud == self.expected_audience
        elif type(aud) is list and len(aud) > 0 and all(type(item) is str for item in aud):
            aud_ok = self.expected_audience in aud
        else:
            raise ClaimValidationError(
                "Claim 'aud' must be a string or non-empty list of strings",
                code="invalid_aud_type",
            )
        if not aud_ok:
            raise ClaimValidationError(
                f"Audience mismatch (expected {self.expected_audience!r})",
                code="aud_mismatch",
            )

        jti = claims.get("jti")
        if not _is_nonempty_str(jti):
            raise ClaimValidationError("Claim 'jti' must be a non-empty string", code="invalid_jti")

        iat = claims.get("iat")
        exp = claims.get("exp")
        if not _is_strict_int(iat):
            raise ClaimValidationError("Claim 'iat' must be an int", code="invalid_iat_type")
        if not _is_strict_int(exp):
            raise ClaimValidationError("Claim 'exp' must be an int", code="invalid_exp_type")

        nbf: int | None = None
        if "nbf" in claims:
            raw_nbf = claims["nbf"]
            if not _is_strict_int(raw_nbf):
                raise ClaimValidationError("Claim 'nbf' must be an int", code="invalid_nbf_type")
            nbf = raw_nbf

        if exp <= iat:
            raise ClaimValidationError("Claim 'exp' must be greater than 'iat'", code="invalid_lifetime")
        if exp - iat > self.max_lifetime_seconds:
            raise ClaimValidationError(
                f"Token lifetime {exp - iat}s exceeds max {self.max_lifetime_seconds}s",
                code="lifetime_exceeded",
            )

        current_time = int(time.time()) if now is None else now
        if not _is_strict_int(current_time):
            raise ValueError("now must be an int Unix timestamp")

        if iat > current_time + self.clock_skew_seconds:
            raise ClaimValidationError(
                "Token 'iat' is too far in the future",
                code="iat_in_future",
            )
        if nbf is not None and current_time + self.clock_skew_seconds < nbf:
            raise ClaimValidationError(
                "Token is not yet valid ('nbf')",
                code="token_not_yet_valid",
            )
        if current_time >= exp + self.clock_skew_seconds:
            raise TokenExpiredError(
                f"Token expired at exp={exp} (now={current_time}, skew={self.clock_skew_seconds}s)",
                code="token_expired",
            )

        return VerifiedBackchannelJwt(
            issuer=iss,
            subject=sub,
            audience=self.expected_audience,
            jti=jti,
            iat=iat,
            exp=exp,
            kid=kid,
            alg=ALG_ML_DSA_65,
            claims=dict(claims),
        )


# ---------------------------------------------------------------------------
# BFF 4 KB cookie boundary & same-fixture ASCII byte-length comparison
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BrowserSessionCookie:
    """Opaque browser session cookie emitted by the BFF (never contains a JWT)."""

    session_id: str
    session_id_hash_hex: str
    set_cookie_value: str
    set_cookie_header_line: str

    @property
    def set_cookie_value_bytes(self) -> int:
        return len(self.set_cookie_value.encode("ascii"))

    @property
    def set_cookie_header_line_bytes(self) -> int:
        return len(self.set_cookie_header_line.encode("ascii"))


def format_host_session_cookie_value(token_value: str) -> str:
    """Format a ``__Host-session`` Set-Cookie field value (``Domain`` omitted)."""
    return f"{HOST_SESSION_COOKIE_PREFIX}{token_value}{HOST_SESSION_COOKIE_ATTRS}"


def issue_browser_session_cookie(*, raw_secret: bytes | None = None) -> BrowserSessionCookie:
    """Issue a 32-byte CSPRNG opaque session cookie for browser <-> BFF traffic.

    Returns:
      * 43-char unpadded Base64url opaque session ID
      * ``Set-Cookie`` field value:
        ``__Host-session=<43-char-id>; Secure; HttpOnly; Path=/; SameSite=Lax``
        (98 ASCII bytes; ``Domain`` intentionally omitted per RFC 6265bis)
      * ``Set-Cookie: <field-value>`` header line (110 ASCII bytes excluding CRLF)
    """
    if raw_secret is None:
        secret_bytes = secrets.token_bytes(OPAQUE_SESSION_RAW_BYTES)
    else:
        if type(raw_secret) is not bytes or len(raw_secret) != OPAQUE_SESSION_RAW_BYTES:
            raise CookieBoundaryError(
                f"Opaque session secret must be exactly {OPAQUE_SESSION_RAW_BYTES} bytes",
                code="invalid_session_secret_len",
            )
        secret_bytes = raw_secret

    session_id = b64url_encode(secret_bytes)
    field_value = format_host_session_cookie_value(session_id)
    header_line = f"Set-Cookie: {field_value}"

    if len(session_id) != OPAQUE_SESSION_B64URL_CHARS:
        raise AssertionError(f"Unexpected session ID length: {len(session_id)}")
    if len(field_value.encode("ascii")) != EXPECTED_COOKIE_VALUE_BYTES:
        raise AssertionError(
            f"Unexpected Set-Cookie field value length: {len(field_value.encode('ascii'))}"
        )
    if len(header_line.encode("ascii")) != EXPECTED_SET_COOKIE_LINE_BYTES:
        raise AssertionError(
            f"Unexpected Set-Cookie header line length: {len(header_line.encode('ascii'))}"
        )

    return BrowserSessionCookie(
        session_id=session_id,
        session_id_hash_hex=hashlib.sha256(secret_bytes).hexdigest(),
        set_cookie_value=field_value,
        set_cookie_header_line=header_line,
    )


def assert_browser_cookie_safe(set_cookie_value: str) -> None:
    """Enforce that browser cookies stay under 4,096 B and never carry a JWT."""
    if not set_cookie_value.isascii():
        raise CookieBoundaryError("Set-Cookie value must be ASCII", code="non_ascii_cookie")
    raw_len = len(set_cookie_value.encode("ascii"))
    if raw_len > RFC6265_COOKIE_LIMIT_BYTES:
        raise CookieBoundaryError(
            f"Set-Cookie field value ({raw_len} B) exceeds RFC 6265 §6.1 4,096-byte baseline",
            code="cookie_exceeds_4kb",
        )
    first_pair = set_cookie_value.split(";", 1)[0]
    if "=" in first_pair:
        cookie_val = first_pair.split("=", 1)[1]
        if cookie_val.count(".") == 2:
            raise CookieBoundaryError(
                "Backchannel JWTs must never be placed into browser cookies; use an opaque BFF session ID",
                code="jwt_in_browser_cookie_forbidden",
            )


class BffSessionGateway:
    """Minimal BFF boundary translating browser opaque cookies to backchannel JWTs.

    The browser only ever holds an opaque 32-byte random ``__Host-session``
    cookie (98 B field value). The BFF stores only the SHA-256 digest of the
    session token mapped to the authenticated principal and mints a short-lived
    pure ML-DSA-65 JWT strictly on server-to-server calls.

    TLS termination, session rotation on login/privilege change, server-side
    revocation, and CSRF mitigation are BFF responsibilities outside this
    minimal token-boundary helper.
    """

    def __init__(self, issuer: str, signing_key: AkpKeyPair) -> None:
        self.issuer = issuer
        self.signing_key = signing_key
        self._sessions: dict[str, str] = {}

    def login_browser(self, subject: str) -> BrowserSessionCookie:
        """Create an opaque browser session cookie bound to ``subject``."""
        if not _is_nonempty_str(subject):
            raise ValueError("subject must be a non-empty string")
        cookie = issue_browser_session_cookie()
        assert_browser_cookie_safe(cookie.set_cookie_value)
        self._sessions[cookie.session_id_hash_hex] = subject
        return cookie

    def mint_backchannel_jwt_for_cookie(
        self,
        session_id: str,
        *,
        target_audience: str,
        now: int | None = None,
        ttl_seconds: int = 120,
    ) -> str:
        """Exchange a valid opaque browser session ID for a backchannel JWT."""
        raw_secret = b64url_decode_strict(
            session_id,
            label="browser session_id",
            error_cls=CookieBoundaryError,
        )
        if len(raw_secret) != OPAQUE_SESSION_RAW_BYTES:
            raise CookieBoundaryError("Invalid session_id length", code="invalid_session_id")
        digest_hex = hashlib.sha256(raw_secret).hexdigest()
        subject = self._sessions.get(digest_hex)
        if subject is None:
            raise CookieBoundaryError("Unknown or revoked browser session", code="unknown_session")
        return issue_backchannel_jwt(
            self.signing_key,
            issuer=self.issuer,
            subject=subject,
            audience=target_audience,
            now=now,
            ttl_seconds=ttl_seconds,
        )


@dataclass(frozen=True)
class SizeBenchmarkEntry:
    """ASCII byte-length measurement for one token/cookie format on a shared fixture."""

    label: str
    alg: str
    raw_signature_bytes: int
    token_ascii_bytes: int
    set_cookie_value_ascii_bytes: int
    set_cookie_line_ascii_bytes: int
    authorization_line_ascii_bytes: int | None
    exceeds_4096_cookie_limit: bool


def measure_same_fixture_sizes() -> tuple[SizeBenchmarkEntry, ...]:
    """Compare ASCII byte lengths on a fixed 6-claim backchannel JWT fixture.

    Fixture claims (6 short claims, identical across Ed25519 / ML-DSA-44 / ML-DSA-65):
      ``iss``, ``sub``, ``aud``, ``iat``, ``exp``, ``jti``.
    """
    fixed_claims: dict[str, Any] = {
        "iss": "https://bff.internal.example",
        "sub": "svc-checkout",
        "aud": "svc-ledger",
        "iat": 1_780_000_000,
        "exp": 1_780_000_120,
        "jti": "0196f8a0-7d2b-7c4a-9b1e-000000000001",
    }
    payload_bytes = json.dumps(fixed_claims, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )
    payload64 = b64url_encode(payload_bytes)

    # Fixed 43-char AKP thumbprint-length kid across all algorithms for apples-to-apples sizing.
    fixed_kid = "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM"

    def _entry_for_jwt(label: str, alg: str, raw_sig: bytes) -> SizeBenchmarkEntry:
        header = {"alg": alg, "typ": BACKCHANNEL_JWT_TYP, "kid": fixed_kid}
        protected64 = b64url_encode(
            json.dumps(header, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        )
        jwt_str = f"{protected64}.{payload64}.{b64url_encode(raw_sig)}"
        jwt_bytes = len(jwt_str.encode("ascii"))
        cookie_val = format_host_session_cookie_value(jwt_str)
        cookie_val_bytes = len(cookie_val.encode("ascii"))
        cookie_line_bytes = len(f"Set-Cookie: {cookie_val}".encode("ascii"))
        auth_line_bytes = len(f"Authorization: Bearer {jwt_str}".encode("ascii"))
        return SizeBenchmarkEntry(
            label=label,
            alg=alg,
            raw_signature_bytes=len(raw_sig),
            token_ascii_bytes=jwt_bytes,
            set_cookie_value_ascii_bytes=cookie_val_bytes,
            set_cookie_line_ascii_bytes=cookie_line_bytes,
            authorization_line_ascii_bytes=auth_line_bytes,
            exceeds_4096_cookie_limit=cookie_val_bytes > RFC6265_COOKIE_LIMIT_BYTES,
        )

    # 1. Ed25519 wire-size reference (RFC 8037 64-byte raw signature).
    ed25519_sig = bytes(ED25519_SIG_LEN)
    ed25519_entry = _entry_for_jwt("Ed25519 JWT (size ref)", ALG_EDDSA, ed25519_sig)

    # 2. ML-DSA-44 real signature (FIPS 204 2,420-byte raw signature).
    _, sk44 = MlDsa44.from_seed(bytes([0x44]) * MlDsa44.SEED_LEN)
    hdr44 = b64url_encode(
        json.dumps(
            {"alg": ALG_ML_DSA_44, "typ": BACKCHANNEL_JWT_TYP, "kid": fixed_kid},
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
    )
    sig44 = MlDsa44.sign(sk44, f"{hdr44}.{payload64}".encode("ascii"), ctx=ML_DSA_PURE_CTX)
    mldsa44_entry = _entry_for_jwt("ML-DSA-44 JWT", ALG_ML_DSA_44, sig44)

    # 3. ML-DSA-65 real signature (FIPS 204 3,309-byte raw signature).
    _, sk65 = MlDsa65.from_seed(bytes([0x65]) * MlDsa65.SEED_LEN)
    hdr65 = b64url_encode(
        json.dumps(
            {"alg": ALG_ML_DSA_65, "typ": BACKCHANNEL_JWT_TYP, "kid": fixed_kid},
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
    )
    sig65 = MlDsa65.sign(sk65, f"{hdr65}.{payload64}".encode("ascii"), ctx=ML_DSA_PURE_CTX)
    mldsa65_entry = _entry_for_jwt("ML-DSA-65 JWT", ALG_ML_DSA_65, sig65)

    # 4. BFF opaque browser session cookie (32-byte CSPRNG -> 43-char Base64url).
    opaque_cookie = issue_browser_session_cookie(raw_secret=bytes([0xAA]) * OPAQUE_SESSION_RAW_BYTES)
    opaque_entry = SizeBenchmarkEntry(
        label="BFF opaque __Host-session",
        alg="opaque-32B",
        raw_signature_bytes=0,
        token_ascii_bytes=len(opaque_cookie.session_id.encode("ascii")),
        set_cookie_value_ascii_bytes=opaque_cookie.set_cookie_value_bytes,
        set_cookie_line_ascii_bytes=opaque_cookie.set_cookie_header_line_bytes,
        authorization_line_ascii_bytes=None,
        exceeds_4096_cookie_limit=opaque_cookie.set_cookie_value_bytes > RFC6265_COOKIE_LIMIT_BYTES,
    )

    return (ed25519_entry, mldsa44_entry, mldsa65_entry, opaque_entry)


# ---------------------------------------------------------------------------
# RFC 9964 Appendix A.1 Figure 4 loader
# ---------------------------------------------------------------------------


def load_rfc9964_figure4(path: Path = FIXTURE_RFC9964_FIG4) -> dict[str, Any]:
    """Load the verbatim RFC 9964 Appendix A.1 Figure 4 ML-DSA-65 fixture."""
    return parse_strict_json_object(
        path.read_bytes(),
        label="RFC 9964 Figure 4 fixture",
        max_bytes=65_536,
    )


# ---------------------------------------------------------------------------
# End-to-end runnable CLI walkthrough
# ---------------------------------------------------------------------------


def main() -> int:
    """Run the RFC 9964 Figure 4, strict backchannel JWT, rotation, and BFF demo."""
    print("=== QuantAegis RFC 9964 Pure ML-DSA-65 Backchannel JWT Demo ===")

    # 1. Layer 1 vs Layer 2 on RFC 9964 Appendix A.1 Figure 4
    fig4 = load_rfc9964_figure4()
    fig4_priv = parse_private_jwk(fig4["jwk"])
    fig4_pub = fig4_priv.public_jwk()
    computed_tp = compute_akp_thumbprint(fig4_pub.pub)
    assert computed_tp == fig4_pub.kid == fig4["jwk"]["kid"]

    verified_jws = verify_jws_compact(fig4["jws"], fig4_pub)
    print(
        f"[Layer 1 JWS] RFC 9964 Appendix A.1 Figure 4 PASS | kid={fig4_pub.kid} | "
        f"payload={verified_jws.payload.decode('utf-8')!r}"
    )

    # Confirm Figure 4 is intentionally rejected by Layer 2 strict JWT verifier
    fig4_trust = LocalTrustTable()
    fig4_trust.register_issuer(
        "https://rfc9964.example",
        allowed_subjects={"frodo"},
        public_keys=[fig4_pub],
    )
    strict_check = BackchannelJwtVerifier(fig4_trust, expected_audience="svc-ledger")
    try:
        strict_check.verify(fig4["jws"])
        raise AssertionError("RFC 9964 Figure 4 must be rejected by strict JWT verifier")
    except PqcJwtError as exc:
        print(
            f"[Layer 2 JWT] RFC 9964 Figure 4 intentionally rejected: "
            f"{type(exc).__name__} ({exc.code})"
        )

    # 2. BFF boundary + 3-stage zero-downtime key rotation
    issuer = "https://bff.internal.example"
    audience = "svc-ledger"
    t0 = 1_780_000_000
    k1 = generate_ml_dsa_65_keypair()
    k2 = generate_ml_dsa_65_keypair()

    trust = LocalTrustTable()
    trust.register_issuer(issuer, allowed_subjects={"svc-checkout"}, public_keys=[k1.public_jwk()])
    verifier = BackchannelJwtVerifier(
        trust,
        expected_audience=audience,
        clock_skew_seconds=30,
        max_lifetime_seconds=300,
    )

    bff = BffSessionGateway(issuer, k1)
    cookie = bff.login_browser("svc-checkout")
    print(
        f"[BFF Cookie ] Opaque session cookie: value={cookie.set_cookie_value_bytes} B, "
        f"Set-Cookie line={cookie.set_cookie_header_line_bytes} B (<= 4,096 B)"
    )

    tok_v1 = bff.mint_backchannel_jwt_for_cookie(
        cookie.session_id, target_audience=audience, now=t0, ttl_seconds=120
    )
    res_v1 = verifier.verify(tok_v1, now=t0 + 10)
    print(f"[Stage 0    ] Active key k1 verified | kid={res_v1.kid[:16]}... | sub={res_v1.subject}")

    # Stage 1: pre-distribute k2 public key while k1 still signs
    trust.add_public_key(issuer, k2.public_jwk())
    verifier.verify(tok_v1, now=t0 + 20)
    print(f"[Stage 1    ] Pre-distributed k2 ({k2.kid[:16]}...); k1 token still accepted")

    # Stage 2: switch issuer signing key to k2 while k1 remains trusted for in-flight tokens
    t_cutover = t0 + 30
    bff.signing_key = k2
    tok_v2 = bff.mint_backchannel_jwt_for_cookie(
        cookie.session_id, target_audience=audience, now=t_cutover, ttl_seconds=120
    )
    verifier.verify(tok_v1, now=t_cutover + 10)
    verifier.verify(tok_v2, now=t_cutover + 10)
    print("[Stage 2    ] Cut over signing to k2; both in-flight k1 and new k2 tokens accepted")

    # Stage 3: wait max_lifetime + clock_skew + cache_ttl before retiring k1
    cache_ttl_seconds = 60
    t_retire = (
        t_cutover
        + verifier.max_lifetime_seconds
        + verifier.clock_skew_seconds
        + cache_ttl_seconds
    )
    tok_v2_fresh = bff.mint_backchannel_jwt_for_cookie(
        cookie.session_id, target_audience=audience, now=t_retire - 10, ttl_seconds=120
    )
    try:
        verifier.verify(tok_v1, now=t_retire)
        raise AssertionError("Old k1 token must be expired before retirement")
    except TokenExpiredError as exc:
        print(
            f"[Stage 3a   ] At t_retire (before retiring k1): old k1 token rejected as "
            f"{type(exc).__name__} ({exc.code})"
        )

    trust.remove_public_key(issuer, k1.kid)
    verifier.verify(tok_v2_fresh, now=t_retire)
    try:
        verifier.verify(tok_v1, now=t_retire)
        raise AssertionError("Retired k1 token must be rejected as unknown_or_retired_kid")
    except UnknownKeyError as exc:
        print(
            f"[Stage 3b   ] At same t_retire (after retiring k1): identical old k1 token rejected as "
            f"{type(exc).__name__} ({exc.code}); fresh k2 token accepted"
        )

    # 3. Same-fixture ASCII byte length comparison
    print("\n=== Same-Fixture ASCII Byte Length Comparison (6 short claims) ===")
    print(
        f"{'Format':<28} {'Sig B':>6} {'Token B':>8} {'Cookie Val B':>13} "
        f"{'Auth Line B':>12} {'Fits 4KB?':>10}"
    )
    for row in measure_same_fixture_sizes():
        auth_col = "-" if row.authorization_line_ascii_bytes is None else str(
            row.authorization_line_ascii_bytes
        )
        fits = "NO (>4KB)" if row.exceeds_4096_cookie_limit else "YES"
        print(
            f"{row.label:<28} {row.raw_signature_bytes:>6} {row.token_ascii_bytes:>8} "
            f"{row.set_cookie_value_ascii_bytes:>13} {auth_col:>12} {fits:>10}"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
