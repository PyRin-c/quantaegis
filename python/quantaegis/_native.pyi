"""PEP 484 type stubs for the native Rust extension module ``pqc._native``."""

from collections.abc import Sequence
from typing import Final, Literal

__version__: Final[str]

PolicyName = Literal[
    "permissive",
    "nist_post_2030",
    "cryptrec_category3_plus",
    "hybrid_required",
]
KemName = Literal["ml-kem-512", "ml-kem-768", "ml-kem-1024", "x-wing"]
SigName = Literal["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"]
SlhDsaName = Literal[
    "slh-dsa-shake-128s",
    "slh-dsa-shake-128f",
    "slh-dsa-shake-192s",
    "slh-dsa-shake-192f",
    "slh-dsa-shake-256s",
    "slh-dsa-shake-256f",
]
AeadName = Literal["aes-256-gcm", "chacha20-poly1305"]

class QuantAegisError(ValueError):
    """Raised when a PQC key, ciphertext, signature, parameter, policy, or RNG operation fails."""

def sha3_256(data: bytes) -> bytes: ...
def sha3_512(data: bytes) -> bytes: ...
def shake128(data: bytes, output_len: int) -> bytes: ...
def shake256(data: bytes, output_len: int) -> bytes: ...

def ml_kem_public_to_spki_pem(algorithm: KemName, raw_ek: bytes) -> str: ...
def ml_kem_public_from_spki_pem(
    pem: str, *, policy: PolicyName = "cryptrec_category3_plus"
) -> tuple[str, bytes]: ...
def ml_kem_seed_to_pkcs8_pem(algorithm: KemName, seed: bytes) -> str: ...
def ml_kem_private_from_pkcs8_pem(
    pem: str, *, policy: PolicyName = "cryptrec_category3_plus"
) -> tuple[str, bytes]: ...

def ml_dsa_public_to_spki_pem(algorithm: SigName, raw_pk: bytes) -> str: ...
def ml_dsa_public_from_spki_pem(
    pem: str, *, policy: PolicyName = "cryptrec_category3_plus"
) -> tuple[str, bytes]: ...
def ml_dsa_seed_to_pkcs8_pem(algorithm: SigName, seed: bytes) -> str: ...
def ml_dsa_private_from_pkcs8_pem(
    pem: str, *, policy: PolicyName = "cryptrec_category3_plus"
) -> tuple[str, bytes]: ...

def slh_dsa_public_to_spki_pem(algorithm: SlhDsaName, raw_pk: bytes) -> str: ...
def slh_dsa_public_from_spki_pem(
    pem: str, *, policy: PolicyName = "cryptrec_category3_plus"
) -> tuple[str, bytes]: ...
def slh_dsa_private_to_pkcs8_pem(algorithm: SlhDsaName, raw_sk: bytes) -> str: ...
def slh_dsa_private_from_pkcs8_pem(
    pem: str, *, policy: PolicyName = "cryptrec_category3_plus"
) -> tuple[str, bytes]: ...

class MlKem512:
    EK_LEN: Final[int]
    DK_LEN: Final[int]
    CT_LEN: Final[int]
    SHARED_SECRET_LEN: Final[int]
    SEED_LEN: Final[int]

    @staticmethod
    def keygen() -> tuple[bytes, bytes]: ...
    @staticmethod
    def encaps(ek: bytes) -> tuple[bytes, bytes]: ...
    @staticmethod
    def decaps(dk: bytes, ct: bytes) -> bytes: ...
    @staticmethod
    def validate_ek(ek: bytes) -> None: ...
    @staticmethod
    def validate_dk(dk: bytes) -> None: ...
    @staticmethod
    def keygen_derand(d: bytes, z: bytes) -> tuple[bytes, bytes]: ...
    @staticmethod
    def encaps_derand(ek: bytes, m: bytes) -> tuple[bytes, bytes]: ...

class MlKem768:
    EK_LEN: Final[int]
    DK_LEN: Final[int]
    CT_LEN: Final[int]
    SHARED_SECRET_LEN: Final[int]
    SEED_LEN: Final[int]

    @staticmethod
    def keygen() -> tuple[bytes, bytes]: ...
    @staticmethod
    def encaps(ek: bytes) -> tuple[bytes, bytes]: ...
    @staticmethod
    def decaps(dk: bytes, ct: bytes) -> bytes: ...
    @staticmethod
    def validate_ek(ek: bytes) -> None: ...
    @staticmethod
    def validate_dk(dk: bytes) -> None: ...
    @staticmethod
    def keygen_derand(d: bytes, z: bytes) -> tuple[bytes, bytes]: ...
    @staticmethod
    def encaps_derand(ek: bytes, m: bytes) -> tuple[bytes, bytes]: ...

class MlKem1024:
    EK_LEN: Final[int]
    DK_LEN: Final[int]
    CT_LEN: Final[int]
    SHARED_SECRET_LEN: Final[int]
    SEED_LEN: Final[int]

    @staticmethod
    def keygen() -> tuple[bytes, bytes]: ...
    @staticmethod
    def encaps(ek: bytes) -> tuple[bytes, bytes]: ...
    @staticmethod
    def decaps(dk: bytes, ct: bytes) -> bytes: ...
    @staticmethod
    def validate_ek(ek: bytes) -> None: ...
    @staticmethod
    def validate_dk(dk: bytes) -> None: ...
    @staticmethod
    def keygen_derand(d: bytes, z: bytes) -> tuple[bytes, bytes]: ...
    @staticmethod
    def encaps_derand(ek: bytes, m: bytes) -> tuple[bytes, bytes]: ...

class XWing:
    EK_LEN: Final[int]
    DK_LEN: Final[int]
    CT_LEN: Final[int]
    SHARED_SECRET_LEN: Final[int]
    ENCAPS_SEED_LEN: Final[int]

    @staticmethod
    def keygen() -> tuple[bytes, bytes]: ...
    @staticmethod
    def encaps(ek: bytes) -> tuple[bytes, bytes]: ...
    @staticmethod
    def decaps(dk: bytes, ct: bytes) -> bytes: ...
    @staticmethod
    def validate_ek(ek: bytes) -> None: ...
    @staticmethod
    def keygen_derand(sk: bytes) -> tuple[bytes, bytes]: ...
    @staticmethod
    def encaps_derand(ek: bytes, eseed: bytes) -> tuple[bytes, bytes]: ...

class MlDsa44:
    PK_LEN: Final[int]
    SK_LEN: Final[int]
    SIG_LEN: Final[int]
    SEED_LEN: Final[int]
    MAX_CTX_LEN: Final[int]

    @staticmethod
    def keygen() -> tuple[bytes, bytes]: ...
    @staticmethod
    def from_seed(seed: bytes) -> tuple[bytes, bytes]: ...
    @staticmethod
    def sign(sk: bytes, msg: bytes, *, ctx: bytes | None = None) -> bytes: ...
    @staticmethod
    def sign_deterministic(sk: bytes, msg: bytes, *, ctx: bytes | None = None) -> bytes: ...
    @staticmethod
    def verify(pk: bytes, msg: bytes, sig: bytes, *, ctx: bytes | None = None) -> None: ...

class MlDsa65:
    PK_LEN: Final[int]
    SK_LEN: Final[int]
    SIG_LEN: Final[int]
    SEED_LEN: Final[int]
    MAX_CTX_LEN: Final[int]

    @staticmethod
    def keygen() -> tuple[bytes, bytes]: ...
    @staticmethod
    def from_seed(seed: bytes) -> tuple[bytes, bytes]: ...
    @staticmethod
    def sign(sk: bytes, msg: bytes, *, ctx: bytes | None = None) -> bytes: ...
    @staticmethod
    def sign_deterministic(sk: bytes, msg: bytes, *, ctx: bytes | None = None) -> bytes: ...
    @staticmethod
    def verify(pk: bytes, msg: bytes, sig: bytes, *, ctx: bytes | None = None) -> None: ...

class MlDsa87:
    PK_LEN: Final[int]
    SK_LEN: Final[int]
    SIG_LEN: Final[int]
    SEED_LEN: Final[int]
    MAX_CTX_LEN: Final[int]

    @staticmethod
    def keygen() -> tuple[bytes, bytes]: ...
    @staticmethod
    def from_seed(seed: bytes) -> tuple[bytes, bytes]: ...
    @staticmethod
    def sign(sk: bytes, msg: bytes, *, ctx: bytes | None = None) -> bytes: ...
    @staticmethod
    def sign_deterministic(sk: bytes, msg: bytes, *, ctx: bytes | None = None) -> bytes: ...
    @staticmethod
    def verify(pk: bytes, msg: bytes, sig: bytes, *, ctx: bytes | None = None) -> None: ...

class MlDsa65Ed25519:
    PK_LEN: Final[int]
    SK_LEN: Final[int]
    SIG_LEN: Final[int]
    MAX_CTX_LEN: Final[int]

    @staticmethod
    def keygen() -> tuple[bytes, bytes]: ...
    @staticmethod
    def from_seed(seed: bytes) -> tuple[bytes, bytes]: ...
    @staticmethod
    def sign(sk: bytes, msg: bytes, *, ctx: bytes | None = None) -> bytes: ...
    @staticmethod
    def sign_deterministic(sk: bytes, msg: bytes, *, ctx: bytes | None = None) -> bytes: ...
    @staticmethod
    def verify(pk: bytes, msg: bytes, sig: bytes, *, ctx: bytes | None = None) -> None: ...

class SlhDsaShake128s:
    PK_LEN: Final[int]
    SK_LEN: Final[int]
    SIG_LEN: Final[int]
    MAX_CTX_LEN: Final[int]

    @staticmethod
    def keygen() -> tuple[bytes, bytes]: ...
    @staticmethod
    def sign(sk: bytes, msg: bytes, *, ctx: bytes | None = None) -> bytes: ...
    @staticmethod
    def sign_deterministic(sk: bytes, msg: bytes, *, ctx: bytes | None = None) -> bytes: ...
    @staticmethod
    def verify(pk: bytes, msg: bytes, sig: bytes, *, ctx: bytes | None = None) -> None: ...

class SlhDsaShake128f:
    PK_LEN: Final[int]
    SK_LEN: Final[int]
    SIG_LEN: Final[int]
    MAX_CTX_LEN: Final[int]

    @staticmethod
    def keygen() -> tuple[bytes, bytes]: ...
    @staticmethod
    def sign(sk: bytes, msg: bytes, *, ctx: bytes | None = None) -> bytes: ...
    @staticmethod
    def sign_deterministic(sk: bytes, msg: bytes, *, ctx: bytes | None = None) -> bytes: ...
    @staticmethod
    def verify(pk: bytes, msg: bytes, sig: bytes, *, ctx: bytes | None = None) -> None: ...

class SlhDsaShake192s:
    PK_LEN: Final[int]
    SK_LEN: Final[int]
    SIG_LEN: Final[int]
    MAX_CTX_LEN: Final[int]

    @staticmethod
    def keygen() -> tuple[bytes, bytes]: ...
    @staticmethod
    def sign(sk: bytes, msg: bytes, *, ctx: bytes | None = None) -> bytes: ...
    @staticmethod
    def sign_deterministic(sk: bytes, msg: bytes, *, ctx: bytes | None = None) -> bytes: ...
    @staticmethod
    def verify(pk: bytes, msg: bytes, sig: bytes, *, ctx: bytes | None = None) -> None: ...

class SlhDsaShake192f:
    PK_LEN: Final[int]
    SK_LEN: Final[int]
    SIG_LEN: Final[int]
    MAX_CTX_LEN: Final[int]

    @staticmethod
    def keygen() -> tuple[bytes, bytes]: ...
    @staticmethod
    def sign(sk: bytes, msg: bytes, *, ctx: bytes | None = None) -> bytes: ...
    @staticmethod
    def sign_deterministic(sk: bytes, msg: bytes, *, ctx: bytes | None = None) -> bytes: ...
    @staticmethod
    def verify(pk: bytes, msg: bytes, sig: bytes, *, ctx: bytes | None = None) -> None: ...

class SlhDsaShake256s:
    PK_LEN: Final[int]
    SK_LEN: Final[int]
    SIG_LEN: Final[int]
    MAX_CTX_LEN: Final[int]

    @staticmethod
    def keygen() -> tuple[bytes, bytes]: ...
    @staticmethod
    def sign(sk: bytes, msg: bytes, *, ctx: bytes | None = None) -> bytes: ...
    @staticmethod
    def sign_deterministic(sk: bytes, msg: bytes, *, ctx: bytes | None = None) -> bytes: ...
    @staticmethod
    def verify(pk: bytes, msg: bytes, sig: bytes, *, ctx: bytes | None = None) -> None: ...

class SlhDsaShake256f:
    PK_LEN: Final[int]
    SK_LEN: Final[int]
    SIG_LEN: Final[int]
    MAX_CTX_LEN: Final[int]

    @staticmethod
    def keygen() -> tuple[bytes, bytes]: ...
    @staticmethod
    def sign(sk: bytes, msg: bytes, *, ctx: bytes | None = None) -> bytes: ...
    @staticmethod
    def sign_deterministic(sk: bytes, msg: bytes, *, ctx: bytes | None = None) -> bytes: ...
    @staticmethod
    def verify(pk: bytes, msg: bytes, sig: bytes, *, ctx: bytes | None = None) -> None: ...

class Envelope:
    @staticmethod
    def generate_keypair(
        algorithm: KemName = "x-wing",
        policy: PolicyName = "cryptrec_category3_plus",
    ) -> tuple[bytes, bytes]: ...
    @staticmethod
    def seal(
        public_key: bytes,
        plaintext: bytes,
        *,
        aad: bytes | None = None,
        aead: AeadName = "aes-256-gcm",
        policy: PolicyName = "cryptrec_category3_plus",
    ) -> bytes: ...
    @staticmethod
    def open(
        secret_key: bytes,
        envelope: bytes,
        *,
        aad: bytes | None = None,
        policy: PolicyName = "cryptrec_category3_plus",
    ) -> bytes: ...
    @staticmethod
    def open_with_keyring(
        secret_keys: Sequence[bytes],
        envelope: bytes,
        *,
        aad: bytes | None = None,
        policy: PolicyName = "cryptrec_category3_plus",
    ) -> bytes: ...
    @staticmethod
    def inspect(envelope: bytes) -> tuple[str, str, int]: ...
