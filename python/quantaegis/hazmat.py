"""Hazardous deterministic internal cryptographic interfaces for QuantAegis.

WARNING — HAZARDOUS MATERIALS:
Every function in this module accepts caller-supplied randomness (seeds / coins) instead of
drawing fresh entropy from the OS CSPRNG. They exist strictly for known-answer testing (KAT),
NIST ACVP / Wycheproof validation, and deterministic key re-derivation from securely stored seeds.

Misusing these interfaces breaks cryptographic security:
- Every seed/randomness input (``d``, ``z``, ``m``, ``sk``, ``eseed``) MUST originate from a CSPRNG
  and MUST be kept secret.
- Reusing encapsulation randomness (``m`` or ``eseed``) reproduces identical ciphertexts and
  shared secrets, completely breaking IND-CCA2 confidentiality.

Use the top-level ``quantaegis`` classes (``MlKem512``, ``MlKem768``, ``MlKem1024``, ``XWing``)
in production code.
"""

from ._native import (
    _HazmatMlKem512 as MlKem512,
    _HazmatMlKem768 as MlKem768,
    _HazmatMlKem1024 as MlKem1024,
    _HazmatXWing as XWing,
)

__all__ = [
    "MlKem512",
    "MlKem768",
    "MlKem1024",
    "XWing",
]
