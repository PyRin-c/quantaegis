"""Pure-Rust NIST Post-Quantum Cryptography & Commercial Migration SDK bindings.

Provides:
- FIPS 202: ``sha3_256``, ``sha3_512``, ``shake128``, ``shake256``
- FIPS 203: ``MlKem512``, ``MlKem768``, ``MlKem1024``
- FIPS 204: ``MlDsa44``, ``MlDsa65``, ``MlDsa87``
- FIPS 205: ``SlhDsaShake128s``, ``SlhDsaShake128f``, ``SlhDsaShake192s``,
  ``SlhDsaShake192f``, ``SlhDsaShake256s``, ``SlhDsaShake256f``
- Hybrid Schemes: ``XWing`` (ML-KEM-768 + X25519), ``MlDsa65Ed25519`` (ML-DSA-65 + Ed25519)
- Migration SDK: ``Envelope`` (crypto-agile KEM+AEAD + compliance policies + keyring rotation),
  RFC 9935 ML-KEM PEM, RFC 9881 ML-DSA PEM, and RFC 9909 SLH-DSA PEM codecs.

WARNING: Stage 3 (pre-audit), not yet externally audited for production use.
"""

from ._native import (
    Envelope,
    MlDsa44,
    MlDsa65,
    MlDsa65Ed25519,
    MlDsa87,
    MlKem512,
    MlKem768,
    MlKem1024,
    QuantAegisError,
    SlhDsaShake128f,
    SlhDsaShake128s,
    SlhDsaShake192f,
    SlhDsaShake192s,
    SlhDsaShake256f,
    SlhDsaShake256s,
    XWing,
    __version__,
    ml_dsa_private_from_pkcs8_pem,
    ml_dsa_public_from_spki_pem,
    ml_dsa_public_to_spki_pem,
    ml_dsa_seed_to_pkcs8_pem,
    ml_kem_private_from_pkcs8_pem,
    ml_kem_public_from_spki_pem,
    ml_kem_public_to_spki_pem,
    ml_kem_seed_to_pkcs8_pem,
    sha3_256,
    sha3_512,
    shake128,
    shake256,
    slh_dsa_private_from_pkcs8_pem,
    slh_dsa_private_to_pkcs8_pem,
    slh_dsa_public_from_spki_pem,
    slh_dsa_public_to_spki_pem,
)

__all__ = [
    "Envelope",
    "MlDsa44",
    "MlDsa65",
    "MlDsa65Ed25519",
    "MlDsa87",
    "MlKem512",
    "MlKem768",
    "MlKem1024",
    "QuantAegisError",
    "SlhDsaShake128f",
    "SlhDsaShake128s",
    "SlhDsaShake192f",
    "SlhDsaShake192s",
    "SlhDsaShake256f",
    "SlhDsaShake256s",
    "XWing",
    "__version__",
    "ml_dsa_private_from_pkcs8_pem",
    "ml_dsa_public_from_spki_pem",
    "ml_dsa_public_to_spki_pem",
    "ml_dsa_seed_to_pkcs8_pem",
    "ml_kem_private_from_pkcs8_pem",
    "ml_kem_public_from_spki_pem",
    "ml_kem_public_to_spki_pem",
    "ml_kem_seed_to_pkcs8_pem",
    "sha3_256",
    "sha3_512",
    "shake128",
    "shake256",
    "slh_dsa_private_from_pkcs8_pem",
    "slh_dsa_private_to_pkcs8_pem",
    "slh_dsa_public_from_spki_pem",
    "slh_dsa_public_to_spki_pem",
]
