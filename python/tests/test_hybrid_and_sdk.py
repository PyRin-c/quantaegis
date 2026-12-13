"""Tests for CFRG X-Wing hybrid KEM, Envelope SDK, compliance policies, and RFC 9935 PEM."""

import hashlib
import pytest

import quantaegis
from quantaegis import hazmat
from quantaegis import (
    DecryptionError,
    Envelope,
    MlKem768,
    PolicyViolationError,
    XWing,
    ml_kem_private_from_pkcs8_pem,
    ml_kem_public_from_spki_pem,
    ml_kem_public_to_spki_pem,
    ml_kem_seed_to_pkcs8_pem,
)


def test_xwing_roundtrip_and_go_cross_verified_kat() -> None:
    assert XWing.EK_LEN == 1216
    assert XWing.DK_LEN == 32
    assert XWing.CT_LEN == 1120
    assert XWing.SHARED_SECRET_LEN == 32
    assert hazmat.XWing.ENCAPS_SEED_LEN == 64
    assert not hasattr(XWing, "keygen_derand")
    assert not hasattr(XWing, "encaps_derand")

    ek, dk = XWing.keygen()
    assert len(ek) == 1216
    assert len(dk) == 32
    XWing.validate_ek(ek)

    ct, ss1 = XWing.encaps(ek)
    ss2 = XWing.decaps(dk, ct)
    assert ss1 == ss2

    # Deterministic KAT cross-verified against Go 1.27.4 stdlib (crypto/mlkem + crypto/ecdh + crypto/sha3)
    ek_det, dk_det = hazmat.XWing.keygen_derand(b"\x7f" * 32)
    ct_det, ss_det = hazmat.XWing.encaps_derand(ek_det, b"\x3e" * 64)
    assert (
        hashlib.sha3_256(ek_det).hexdigest()
        == "6601edc8a6d170d6f4871c5aa5a4eaf9a49ce6b1c46bc8912d5d8beccbf7eeee"
    )
    assert (
        hashlib.sha3_256(ct_det).hexdigest()
        == "d9c8a42a28854ef7a4f7e3b3f4dbbed20582859c4f2c868135197a1af456fe47"
    )
    assert (
        ss_det.hex()
        == "619ad73cda73270d9444e15f2f1b433aad8c08f18507a7511ce64406226a3f09"
    )
    assert XWing.decaps(dk_det, ct_det) == ss_det


def test_envelope_encryption_policies_and_zero_downtime_keyring_rotation() -> None:
    # CRYPTREC Category 3+ rejects ML-KEM-512
    with pytest.raises(PolicyViolationError):
        Envelope.generate_keypair("ml-kem-512", policy="cryptrec_category3_plus")

    # HybridRequired rejects pure ML-KEM-768
    with pytest.raises(PolicyViolationError):
        Envelope.generate_keypair("ml-kem-768", policy="hybrid_required")

    # Generate an existing ML-KEM-768 keypair and a new X-Wing hybrid keypair
    old_pk, old_sk = Envelope.generate_keypair("ml-kem-768", policy="cryptrec_category3_plus")
    new_pk, new_sk = Envelope.generate_keypair("x-wing", policy="hybrid_required")

    env_old = Envelope.seal(
        old_pk, b"legacy-record", aad=b"table=users", aead="aes-256-gcm"
    )
    env_new = Envelope.seal(
        new_pk,
        b"hybrid-record",
        aad=b"table=users",
        aead="chacha20-poly1305",
        policy="hybrid_required",
    )

    assert Envelope.inspect(env_old) == ("ML-KEM-768", "AES-256-GCM", 1088)
    assert Envelope.inspect(env_new) == ("X-Wing", "ChaCha20-Poly1305", 1120)

    # Single-key open + AAD authentication check
    assert Envelope.open(new_sk, env_new, aad=b"table=users", policy="hybrid_required") == b"hybrid-record"
    with pytest.raises(DecryptionError):
        Envelope.open(new_sk, env_new, aad=b"table=wrong", policy="hybrid_required")

    # Zero-downtime keyring rotation decrypts both old and new envelopes under CRYPTREC policy
    keyring = [new_sk, old_sk]
    assert Envelope.open_with_keyring(keyring, env_old, aad=b"table=users") == b"legacy-record"
    assert Envelope.open_with_keyring(keyring, env_new, aad=b"table=users") == b"hybrid-record"

    # Tightening policy to hybrid_required blocks old pure-ML-KEM-768 envelopes
    with pytest.raises(PolicyViolationError):
        Envelope.open_with_keyring(
            keyring, env_old, aad=b"table=users", policy="hybrid_required"
        )


def test_rfc9935_spki_and_pkcs8_pem_roundtrip() -> None:
    ek, _dk = MlKem768.keygen()
    spki_pem = ml_kem_public_to_spki_pem("ml-kem-768", ek)
    assert spki_pem.startswith("-----BEGIN PUBLIC KEY-----\n")

    alg_name, decoded_ek = ml_kem_public_from_spki_pem(spki_pem)
    assert alg_name == "ML-KEM-768"
    assert decoded_ek == ek

    seed = b"\x42" * 64
    pkcs8_pem = ml_kem_seed_to_pkcs8_pem("ml-kem-768", seed)
    assert pkcs8_pem.startswith("-----BEGIN PRIVATE KEY-----\n")
    sk_alg, expanded_dk = ml_kem_private_from_pkcs8_pem(pkcs8_pem)
    assert sk_alg == "ML-KEM-768"
    assert len(expanded_dk) == MlKem768.DK_LEN

    # Verify decoded seed key works with derived ML-KEM-768 public key
    ek_from_seed, _ = hazmat.MlKem768.keygen_derand(seed[:32], seed[32:])
    ct, ss_enc = MlKem768.encaps(ek_from_seed)
    assert MlKem768.decaps(expanded_dk, ct) == ss_enc
    assert quantaegis.__version__.startswith("0.3.0")
