from dataclasses import dataclass
from os import urandom

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from quantaegis import DecryptionError, Envelope, SecurityPolicy

OAEP = padding.OAEP(
    mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None
)
HYBRID_ONLY = SecurityPolicy.HYBRID_REQUIRED


@dataclass(frozen=True)
class LegacyOrder:
    wrapped_key: bytes
    nonce: bytes
    ciphertext: bytes


def make_legacy_order(
    plaintext: bytes, aad: bytes, legacy_public: rsa.RSAPublicKey
) -> LegacyOrder:
    # Fixture for the example's old format and parameters.
    data_key = AESGCM.generate_key(bit_length=256)
    nonce = urandom(12)
    return LegacyOrder(
        legacy_public.encrypt(data_key, OAEP),
        nonce,
        AESGCM(data_key).encrypt(nonce, plaintext, aad),
    )


def read_order(
    record: LegacyOrder | bytes,
    aad: bytes,
    legacy_key: rsa.RSAPrivateKey,
    new_secret: bytes,
) -> bytes:
    # The application knows the stored format before it chooses a reader.
    if isinstance(record, LegacyOrder):
        data_key = legacy_key.decrypt(record.wrapped_key, OAEP)
        return AESGCM(data_key).decrypt(record.nonce, record.ciphertext, aad)
    return Envelope.open(new_secret, record, aad=aad, policy=HYBRID_ONLY)


def migrate_order(
    record: LegacyOrder | bytes,
    aad: bytes,
    legacy_key: rsa.RSAPrivateKey,
    new_public: bytes,
    new_secret: bytes,
) -> bytes:
    plaintext = read_order(record, aad, legacy_key, new_secret)
    if isinstance(record, bytes):
        return record  # A previously migrated envelope passed authentication.
    replacement = Envelope.seal(new_public, plaintext, aad=aad, policy=HYBRID_ONLY)
    if Envelope.open(new_secret, replacement, aad=aad, policy=HYBRID_ONLY) != plaintext:
        raise ValueError("Replacement contents differ")
    return replacement


def main() -> None:
    legacy_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    old_aad = b"order=42"
    old_record = make_legacy_order(b"ship on Friday", old_aad, legacy_key.public_key())

    # Deploy both readers, then switch new writes to X-Wing.
    new_public, new_secret = Envelope.generate_keypair("x-wing", policy=HYBRID_ONLY)
    new_aad = b"order=43"
    new_record = Envelope.seal(
        new_public, b"ship on Monday", aad=new_aad, policy=HYBRID_ONLY
    )
    assert read_order(old_record, old_aad, legacy_key, new_secret) == b"ship on Friday"
    assert read_order(new_record, new_aad, legacy_key, new_secret) == b"ship on Monday"

    try:
        migrate_order(old_record, b"order=99", legacy_key, new_public, new_secret)
    except InvalidTag:
        print("Rejected the legacy record with a different order ID")
    else:
        raise AssertionError("Expected the legacy reader to reject the wrong AAD")

    replacement = migrate_order(old_record, old_aad, legacy_key, new_public, new_secret)
    assert Envelope.inspect(replacement)[:2] == ("X-Wing", "AES-256-GCM")
    assert read_order(replacement, old_aad, legacy_key, new_secret) == b"ship on Friday"
    assert migrate_order(replacement, old_aad, legacy_key, new_public, new_secret) == (
        replacement
    )
    try:
        migrate_order(replacement, b"order=99", legacy_key, new_public, new_secret)
    except DecryptionError:
        print("Rejected the migrated record with a different order ID")
    else:
        raise AssertionError("Expected the envelope reader to reject the wrong AAD")
    print("Migrated the RSA-protected record to X-Wing")


if __name__ == "__main__":
    main()
