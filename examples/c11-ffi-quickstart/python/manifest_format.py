"""Canonical binary manifest format (`QAMG` v1) shared between Python and C11.

Wire layout (big-endian unsigned 32-bit length prefixes, zero trailing bytes):
    magic            : 4 bytes  = b"QAMG"
    format_version   : 1 byte   = 0x01
    product_len      : 4 bytes  = uint32 BE (1 <= product_len <= 128)
    product          : product_len bytes (UTF-8, no control/NUL bytes)
    version_len      : 4 bytes  = uint32 BE (1 <= version_len <= 64)
    version          : version_len bytes (UTF-8, no control/NUL bytes)
    payload_sha3_256 : 32 bytes = SHA3-256 digest of the candidate payload file
"""

from __future__ import annotations

import struct

MANIFEST_MAGIC = b"QAMG"
MANIFEST_FORMAT_VERSION = 0x01
MANIFEST_MAX_PRODUCT_LEN = 128
MANIFEST_MAX_VERSION_LEN = 64
MANIFEST_MAX_BYTES = 512
PAYLOAD_MAX_BYTES = 1024 * 1024  # 1 MiB cap for one-shot quantaegis_sha3_256
SHA3_256_DIGEST_LEN = 32
DEFAULT_MANIFEST_CTX = b"quantaegis-example-manifest-v1"


def _validate_field(name: str, value: str, max_len: int) -> bytes:
    raw = value.encode("utf-8")
    if not (1 <= len(raw) <= max_len):
        raise ValueError(f"{name} UTF-8 byte length must be in [1, {max_len}], got {len(raw)}")
    if any(b < 0x20 or b == 0x7F for b in raw):
        raise ValueError(f"{name} must not contain control or NUL bytes")
    return raw


def encode_manifest(product: str, version: str, payload_sha3_256: bytes) -> bytes:
    """Encodes a canonical `QAMG` v1 binary manifest."""
    if not isinstance(payload_sha3_256, bytes) or len(payload_sha3_256) != SHA3_256_DIGEST_LEN:
        raise ValueError(f"payload_sha3_256 must be exactly {SHA3_256_DIGEST_LEN} bytes")
    product_bytes = _validate_field("product", product, MANIFEST_MAX_PRODUCT_LEN)
    version_bytes = _validate_field("version", version, MANIFEST_MAX_VERSION_LEN)
    manifest = (
        MANIFEST_MAGIC
        + bytes([MANIFEST_FORMAT_VERSION])
        + struct.pack(">I", len(product_bytes))
        + product_bytes
        + struct.pack(">I", len(version_bytes))
        + version_bytes
        + payload_sha3_256
    )
    if len(manifest) > MANIFEST_MAX_BYTES:
        raise ValueError(f"manifest length {len(manifest)} exceeds cap {MANIFEST_MAX_BYTES}")
    return manifest


def decode_manifest(data: bytes) -> tuple[str, str, bytes]:
    """Strictly decodes a canonical `QAMG` v1 binary manifest, rejecting trailing bytes."""
    min_len = 4 + 1 + 4 + 4 + SHA3_256_DIGEST_LEN
    if len(data) < min_len or len(data) > MANIFEST_MAX_BYTES:
        raise ValueError(f"manifest length {len(data)} out of range [{min_len}, {MANIFEST_MAX_BYTES}]")
    if data[:4] != MANIFEST_MAGIC:
        raise ValueError("invalid manifest magic")
    if data[4] != MANIFEST_FORMAT_VERSION:
        raise ValueError(f"unsupported manifest format version: {data[4]}")

    pos = 5
    (product_len,) = struct.unpack_from(">I", data, pos)
    pos += 4
    if not (1 <= product_len <= MANIFEST_MAX_PRODUCT_LEN) or pos + product_len > len(data):
        raise ValueError("invalid or truncated product field")
    product_bytes = data[pos : pos + product_len]
    if any(b < 0x20 or b == 0x7F for b in product_bytes):
        raise ValueError("disallowed control/NUL byte in product")
    pos += product_len

    if pos + 4 > len(data):
        raise ValueError("truncated version length")
    (version_len,) = struct.unpack_from(">I", data, pos)
    pos += 4
    if not (1 <= version_len <= MANIFEST_MAX_VERSION_LEN) or pos + version_len > len(data):
        raise ValueError("invalid or truncated version field")
    version_bytes = data[pos : pos + version_len]
    if any(b < 0x20 or b == 0x7F for b in version_bytes):
        raise ValueError("disallowed control/NUL byte in version")
    pos += version_len

    remaining = len(data) - pos
    if remaining < SHA3_256_DIGEST_LEN:
        raise ValueError("truncated payload_sha3_256 digest")
    if remaining > SHA3_256_DIGEST_LEN:
        raise ValueError(f"unexpected trailing bytes ({remaining - SHA3_256_DIGEST_LEN} extra)")

    return (
        product_bytes.decode("utf-8"),
        version_bytes.decode("utf-8"),
        data[pos : pos + SHA3_256_DIGEST_LEN],
    )
