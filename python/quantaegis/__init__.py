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

from enum import Enum

from ._native import (
    AgileKem,
    AgileSignature,
    DecryptionError,
    Envelope,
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


__all__ = [
    "AgileKem",
    "AgileSignature",
    "DecryptionError",
    "Envelope",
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
