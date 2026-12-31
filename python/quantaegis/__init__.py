"""QuantAegis — Pure-Rust Post-Quantum Cryptography Toolkit & Migration SDK for Python.

Provides:
- FIPS 202: ``sha3_256``, ``sha3_512``, ``shake128``, ``shake256``
- FIPS 203: ``MlKem512``, ``MlKem768``, ``MlKem1024``
- FIPS 204: ``MlDsa44``, ``MlDsa65``, ``MlDsa87``, streaming External-mu ``MlDsaMuHasher``
- FIPS 205: ``SlhDsaShake128s``, ``SlhDsaShake128f``, ``SlhDsaShake192s``,
  ``SlhDsaShake192f``, ``SlhDsaShake256s``, ``SlhDsaShake256f``
- Hybrid Schemes: ``XWing`` (ML-KEM-768 + X25519), ``MlDsa65Ed25519`` (ML-DSA-65 + Ed25519)
- Migration SDK: ``SecurityPolicy``, ``Envelope``, ``AgileKem``, ``AgileSignature``
  (cross-family keyring verification), RFC 9935/9881/9909 PEM & DER codecs
- Structured Exception Hierarchy rooted at ``QuantAegisError(ValueError)``

NOTE: pre-1.0.0 software — an independent third-party cryptographic audit has not yet been
completed; please take this into account when using this package. The maturity stage is tracked
in one place, SECURITY.md:
https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#maturity--production-readiness-status
"""

from collections.abc import Iterable, Iterator
from enum import Enum

from ._native import (
    AgileKem,
    AgileSignature,
    CmsAuthEnvelopedData,
    DecryptionError,
    Envelope,
    EnvelopeStreamOpener,
    EnvelopeStreamSealer,
    HpkeBase,
    InvalidCiphertextError,
    InvalidKeyError,
    KemKeyring,
    MlDsa44,
    MlDsa65,
    MlDsa65Ed25519,
    MlDsa87,
    MlDsaMuHasher,
    MlKem512,
    MlKem768,
    MlKem1024,
    PolicyViolationError,
    QuantAegisError,
    SerializationError,
    SignatureKeyring,
    SlhDsaShake128f,
    SlhDsaShake128s,
    SlhDsaShake192f,
    SlhDsaShake192s,
    SlhDsaShake256f,
    SlhDsaShake256s,
    UnsupportedAlgorithmError,
    VerificationError,
    XWing,
    __version__,
    ml_dsa_private_from_pkcs8_der,
    ml_dsa_private_from_pkcs8_pem,
    ml_dsa_public_from_spki_der,
    ml_dsa_public_from_spki_pem,
    ml_dsa_public_to_spki_der,
    ml_dsa_public_to_spki_pem,
    ml_dsa_seed_to_pkcs8_der,
    ml_dsa_seed_to_pkcs8_pem,
    ml_kem_private_from_pkcs8_der,
    ml_kem_private_from_pkcs8_pem,
    ml_kem_public_from_spki_der,
    ml_kem_public_from_spki_pem,
    ml_kem_public_to_spki_der,
    ml_kem_public_to_spki_pem,
    ml_kem_seed_to_pkcs8_der,
    ml_kem_seed_to_pkcs8_pem,
    sha3_256,
    sha3_512,
    shake128,
    shake256,
    slh_dsa_private_from_pkcs8_der,
    slh_dsa_private_from_pkcs8_pem,
    slh_dsa_private_to_pkcs8_der,
    slh_dsa_private_to_pkcs8_pem,
    slh_dsa_public_from_spki_der,
    slh_dsa_public_from_spki_pem,
    slh_dsa_public_to_spki_der,
    slh_dsa_public_to_spki_pem,
)


class SecurityPolicy(str, Enum):
    """Built-in compliance policies enforced by QuantAegis SDK APIs.

    Subclasses ``str`` so enum members can be passed interchangeably with policy strings.
    """

    PERMISSIVE = "permissive"
    NIST_POST_2030 = "nist_post_2030"
    CRYPTREC_CATEGORY3_PLUS = "cryptrec_category3_plus"
    HYBRID_REQUIRED = "hybrid_required"


def seal_stream_iter(
    public_key: bytes,
    chunks: Iterable[bytes],
    *,
    aad: bytes | None = None,
    aead: str = "aes-256-gcm",
    policy: str = "cryptrec_category3_plus",
    kid_mode: str = "omit",
    kid: bytes | None = None,
    require_kid: bool = False,
    max_total_plaintext_len: int = 4_294_967_296,
    max_aad_len: int = 1_048_576,
) -> Iterator[bytes]:
    """Incrementally encrypts an iterable of plaintext byte chunks into a QAEN v2 stream.

    Yields the ``H || C[32]`` prefix first, followed by zero or more non-final 1 MiB records,
    and finally the mandatory ``final = 1`` record. Always wipes secret state on completion or
    early exit.
    """
    with EnvelopeStreamSealer(
        public_key,
        aad=aad,
        aead=aead,
        policy=policy,
        kid_mode=kid_mode,
        kid=kid,
        require_kid=require_kid,
        max_total_plaintext_len=max_total_plaintext_len,
        max_aad_len=max_aad_len,
    ) as sealer:
        yield sealer.prefix
        for chunk in chunks:
            out = sealer.push(chunk)
            if out:
                yield out
        yield sealer.finish()


def open_stream_iter(
    secret_key_or_keyring: bytes | KemKeyring,
    chunks: Iterable[bytes],
    *,
    aad: bytes | None = None,
    policy: str = "cryptrec_category3_plus",
    allowed_aead: str | None = None,
    require_kid: bool = False,
    max_total_plaintext_len: int = 4_294_967_296,
    max_aad_len: int = 1_048_576,
) -> Iterator[bytes]:
    """Incrementally decrypts an iterable of QAEN v2 streaming ciphertext byte chunks.

    Accepts either a single ``QASK`` wire ``bytes`` key or an indexed :class:`KemKeyring`.

    **Provisional output warning**: each yielded plaintext chunk has passed per-record AEAD
    authentication, but stream completeness (presence of the ``final = 1`` record and absence of
    trailing bytes) is only confirmed when this iterator finishes without raising. Stage output
    provisionally and commit atomically only after full consumption.
    """
    prefix_buf = bytearray()
    expected_prefix_len: int | None = None
    opener: EnvelopeStreamOpener | None = None
    try:
        for chunk in chunks:
            if not chunk:
                continue
            if opener is None:
                if expected_prefix_len is None:
                    need_hdr = max(0, 11 - len(prefix_buf))
                    prefix_buf.extend(chunk[:need_hdr])
                    chunk = chunk[need_hdr:]
                    expected_prefix_len = EnvelopeStreamOpener.prefix_len(bytes(prefix_buf))
                    if expected_prefix_len is None:
                        continue
                need = expected_prefix_len - len(prefix_buf)
                prefix_buf.extend(chunk[:need])
                chunk = chunk[need:]
                if len(prefix_buf) < expected_prefix_len:
                    continue
                prefix_bytes = bytes(prefix_buf)
                if isinstance(secret_key_or_keyring, KemKeyring):
                    opener = EnvelopeStreamOpener.from_keyring(
                        secret_key_or_keyring,
                        prefix_bytes,
                        aad=aad,
                        policy=policy,
                        allowed_aead=allowed_aead,
                        require_kid=require_kid,
                        max_total_plaintext_len=max_total_plaintext_len,
                        max_aad_len=max_aad_len,
                    )
                else:
                    opener = EnvelopeStreamOpener(
                        secret_key_or_keyring,
                        prefix_bytes,
                        aad=aad,
                        policy=policy,
                        allowed_aead=allowed_aead,
                        require_kid=require_kid,
                        max_total_plaintext_len=max_total_plaintext_len,
                        max_aad_len=max_aad_len,
                    )
                if not chunk:
                    continue
            out = opener.push(chunk)
            if out:
                yield out
        if opener is None:
            raise DecryptionError("truncated QAEN v2 stream: incomplete header prefix")
        opener.finish()
    finally:
        if opener is not None:
            opener.close()


__all__ = [
    "AgileKem",
    "AgileSignature",
    "CmsAuthEnvelopedData",
    "DecryptionError",
    "Envelope",
    "EnvelopeStreamOpener",
    "EnvelopeStreamSealer",
    "HpkeBase",
    "InvalidCiphertextError",
    "InvalidKeyError",
    "KemKeyring",
    "MlDsa44",
    "MlDsa65",
    "MlDsa65Ed25519",
    "MlDsa87",
    "MlDsaMuHasher",
    "MlKem512",
    "MlKem768",
    "MlKem1024",
    "PolicyViolationError",
    "QuantAegisError",
    "SecurityPolicy",
    "SerializationError",
    "SignatureKeyring",
    "SlhDsaShake128f",
    "SlhDsaShake128s",
    "SlhDsaShake192f",
    "SlhDsaShake192s",
    "SlhDsaShake256f",
    "SlhDsaShake256s",
    "UnsupportedAlgorithmError",
    "VerificationError",
    "XWing",
    "__version__",
    "ml_dsa_private_from_pkcs8_der",
    "ml_dsa_private_from_pkcs8_pem",
    "ml_dsa_public_from_spki_der",
    "ml_dsa_public_from_spki_pem",
    "ml_dsa_public_to_spki_der",
    "ml_dsa_public_to_spki_pem",
    "ml_dsa_seed_to_pkcs8_der",
    "ml_dsa_seed_to_pkcs8_pem",
    "ml_kem_private_from_pkcs8_der",
    "ml_kem_private_from_pkcs8_pem",
    "ml_kem_public_from_spki_der",
    "ml_kem_public_from_spki_pem",
    "ml_kem_public_to_spki_der",
    "ml_kem_public_to_spki_pem",
    "ml_kem_seed_to_pkcs8_der",
    "ml_kem_seed_to_pkcs8_pem",
    "open_stream_iter",
    "seal_stream_iter",
    "sha3_256",
    "sha3_512",
    "shake128",
    "shake256",
    "slh_dsa_private_from_pkcs8_der",
    "slh_dsa_private_from_pkcs8_pem",
    "slh_dsa_private_to_pkcs8_der",
    "slh_dsa_private_to_pkcs8_pem",
    "slh_dsa_public_from_spki_der",
    "slh_dsa_public_from_spki_pem",
    "slh_dsa_public_to_spki_der",
    "slh_dsa_public_to_spki_pem",
]
