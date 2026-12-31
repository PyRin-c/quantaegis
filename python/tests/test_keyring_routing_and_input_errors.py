"""Regression tests for mixed-algorithm keyring routing, exception classes raised for
wrong-length keys / signatures / ciphertexts, and the SHAKE output-length limit.
"""

import base64
import hashlib

import pytest

from quantaegis import (
    AgileKem,
    AgileSignature,
    DecryptionError,
    Envelope,
    InvalidCiphertextError,
    InvalidKeyError,
    MlDsa44,
    MlDsa65,
    MlDsa65Ed25519,
    MlDsa87,
    MlKem512,
    MlKem768,
    MlKem1024,
    PolicyViolationError,
    QuantAegisError,
    SecurityPolicy,
    SerializationError,
    SlhDsaShake128f,
    UnsupportedAlgorithmError,
    VerificationError,
    XWing,
    ml_dsa_private_from_pkcs8_der,
    ml_dsa_private_from_pkcs8_pem,
    ml_dsa_public_to_spki_der,
    ml_dsa_public_to_spki_pem,
    ml_dsa_seed_to_pkcs8_der,
    ml_dsa_seed_to_pkcs8_pem,
    ml_kem_private_from_pkcs8_der,
    ml_kem_private_from_pkcs8_pem,
    ml_kem_public_to_spki_der,
    ml_kem_public_to_spki_pem,
    ml_kem_seed_to_pkcs8_der,
    ml_kem_seed_to_pkcs8_pem,
    shake128,
    shake256,
    slh_dsa_private_from_pkcs8_der,
    slh_dsa_private_from_pkcs8_pem,
    slh_dsa_private_to_pkcs8_der,
    slh_dsa_private_to_pkcs8_pem,
    slh_dsa_public_to_spki_der,
    slh_dsa_public_to_spki_pem,
)

HYBRID = SecurityPolicy.HYBRID_REQUIRED
CRYPTREC = SecurityPolicy.CRYPTREC_CATEGORY3_PLUS
AAD = b"table=users"
MAX_XOF_OUTPUT = 16 * 1024 * 1024


def _reframe(wire: bytes, raw: bytes) -> bytes:
    """Re-frames an agile signature / verifying key wire blob around a different raw payload."""
    return wire[:7] + len(raw).to_bytes(4, "big") + raw


# --- Mixed-algorithm keyrings ------------------------------------------------------------


def test_rotation_keeps_both_wire_keys_of_the_same_algorithm() -> None:
    _, new_sk = Envelope.generate_keypair("x-wing", policy=HYBRID)
    old_pk, old_sk = Envelope.generate_keypair("x-wing", policy=HYBRID)
    env = Envelope.seal(old_pk, b"archived", aad=AAD, policy=HYBRID)
    for ring in ([new_sk, old_sk], [old_sk, new_sk]):
        assert Envelope.open_with_keyring(ring, env, aad=AAD, policy=HYBRID) == b"archived"
    with pytest.raises(DecryptionError):
        Envelope.open_with_keyring([new_sk], env, aad=AAD, policy=HYBRID)

    old_vk, signing = AgileSignature.generate_keypair("ml-dsa-65", CRYPTREC)
    new_vk, _ = AgileSignature.generate_keypair("ml-dsa-65", CRYPTREC)
    sig = AgileSignature.sign(signing, b"release", ctx=b"rotation", policy=CRYPTREC)
    for ring in ([new_vk, old_vk], [old_vk, new_vk]):
        assert AgileSignature.verify_with_keyring(
            ring, b"release", sig, ctx=b"rotation", policy=CRYPTREC
        ) == "ML-DSA-65"
    with pytest.raises(VerificationError):
        AgileSignature.verify_with_keyring([new_vk], b"release", sig, ctx=b"rotation", policy=CRYPTREC)


def test_envelope_keyring_validates_keys_past_the_attempt_limit() -> None:
    pk, key = Envelope.generate_keypair("ml-kem-768", policy=CRYPTREC)
    _, other = Envelope.generate_keypair("ml-kem-768", policy=CRYPTREC)
    _, unrelated = Envelope.generate_keypair("x-wing", policy=HYBRID)
    env = Envelope.seal(pk, b"rotation", aad=AAD, policy=CRYPTREC)
    ring = [unrelated] + [other] * 63 + [key]
    assert Envelope.open_with_keyring(ring, env, aad=AAD, policy=CRYPTREC) == b"rotation"
    with pytest.raises(DecryptionError):
        Envelope.open_with_keyring([other] * 64 + [key], env, aad=AAD, policy=CRYPTREC)
    # A valid wire header with a truncated payload must still fail before any decryption.
    with pytest.raises(InvalidKeyError):
        Envelope.open_with_keyring([key] * 64 + [key[:-1]], env, aad=AAD, policy=CRYPTREC)


def test_signature_keyring_checks_the_tail_and_counts_only_matching_keys() -> None:
    vk, sk = AgileSignature.generate_keypair("ml-dsa-65", CRYPTREC)
    other, _ = AgileSignature.generate_keypair("ml-dsa-65", CRYPTREC)
    unrelated, _ = AgileSignature.generate_keypair("ml-dsa-87", CRYPTREC)
    sig = AgileSignature.sign(sk, b"data", ctx=AAD, policy=CRYPTREC)
    ring = [unrelated] + [other] * 63 + [vk]
    assert AgileSignature.verify_with_keyring(
        ring, b"data", sig, ctx=AAD, policy=CRYPTREC
    ) == "ML-DSA-65"
    for keys in ([], [other] * 64 + [vk]):
        with pytest.raises(VerificationError):
            AgileSignature.verify_with_keyring(keys, b"data", sig, ctx=AAD, policy=CRYPTREC)
    with pytest.raises(InvalidKeyError):
        AgileSignature.verify_with_keyring(
            [vk] * 64 + [vk[:-1]], b"data", sig, ctx=AAD, policy=CRYPTREC
        )


def test_envelope_keyring_ignores_legacy_keys_of_other_algorithms() -> None:
    legacy_pk, legacy_sk = Envelope.generate_keypair("ml-kem-768", policy=CRYPTREC)
    new_pk, new_sk = Envelope.generate_keypair("x-wing", policy=HYBRID)
    env_new = Envelope.seal(new_pk, b"hybrid-record", aad=AAD, policy=HYBRID)
    env_legacy = Envelope.seal(legacy_pk, b"legacy-record", aad=AAD, policy=CRYPTREC)

    for ring in ([legacy_sk, new_sk], [new_sk, legacy_sk]):
        # A legacy ML-KEM-768 key no longer blocks X-Wing decryption under HybridRequired.
        assert (
            Envelope.open_with_keyring(ring, env_new, aad=AAD, policy=HYBRID)
            == b"hybrid-record"
        )
        # Data sealed with the policy-forbidden algorithm is still rejected.
        with pytest.raises(PolicyViolationError):
            Envelope.open_with_keyring(ring, env_legacy, aad=AAD, policy=HYBRID)

    # The same ring decrypts both envelopes under a policy that allows both algorithms.
    ring = [legacy_sk, new_sk]
    assert Envelope.open_with_keyring(ring, env_legacy, aad=AAD, policy=CRYPTREC) == b"legacy-record"
    assert Envelope.open_with_keyring(ring, env_new, aad=AAD, policy=CRYPTREC) == b"hybrid-record"

    # No key of the envelope's algorithm in the ring.
    with pytest.raises(DecryptionError):
        Envelope.open_with_keyring([legacy_sk], env_new, aad=AAD, policy=HYBRID)

    # A key whose wire header cannot be read still raises, even next to a usable key.
    with pytest.raises(InvalidKeyError):
        Envelope.open_with_keyring([new_sk, b"QASK"], env_new, aad=AAD, policy=HYBRID)
    with pytest.raises(InvalidKeyError):
        Envelope.open_with_keyring([b"not-a-key", new_sk], env_new, aad=AAD, policy=HYBRID)
    # A key of the matching algorithm with a malformed body still raises.
    with pytest.raises(InvalidKeyError):
        Envelope.open_with_keyring([new_sk[:-1]], env_new, aad=AAD, policy=HYBRID)
    # A key of another algorithm is not examined beyond its 7-byte wire header.
    for damaged in (legacy_sk[:-1], legacy_sk[:7]):
        assert (
            Envelope.open_with_keyring([damaged, new_sk], env_new, aad=AAD, policy=HYBRID)
            == b"hybrid-record"
        )

    # Ring elements must be `bytes`. The keys are borrowed, not copied, so a bad element or a
    # bad later argument fails without leaving key copies behind in the native layer.
    for bad_ring in ([new_sk, "oops"], [new_sk, bytearray(new_sk)], [new_sk, None]):
        with pytest.raises(TypeError):
            Envelope.open_with_keyring(bad_ring, env_new, aad=AAD, policy=HYBRID)
    with pytest.raises(TypeError):
        Envelope.open_with_keyring([new_sk], "not-bytes", aad=AAD, policy=HYBRID)
    with pytest.raises(TypeError):
        Envelope.open_with_keyring([new_sk], env_new, aad="not-bytes", policy=HYBRID)
    # Any sequence of `bytes` is accepted.
    assert (
        Envelope.open_with_keyring((legacy_sk, new_sk), env_new, aad=AAD, policy=HYBRID)
        == b"hybrid-record"
    )


def test_signature_keyring_ignores_legacy_keys_of_other_algorithms() -> None:
    legacy_vk, legacy_sk = AgileSignature.generate_keypair("ml-dsa-65", CRYPTREC)
    new_vk, new_sk = AgileSignature.generate_keypair("mldsa65-ed25519-sha512", HYBRID)
    msg, ctx = b"release manifest", b"keyring-v2"
    sig_new = AgileSignature.sign(new_sk, msg, ctx=ctx, policy=HYBRID)
    sig_legacy = AgileSignature.sign(legacy_sk, msg, ctx=ctx, policy=CRYPTREC)

    for ring in ([legacy_vk, new_vk], [new_vk, legacy_vk]):
        # A legacy ML-DSA-65 key no longer blocks composite verification under HybridRequired.
        assert (
            AgileSignature.verify_with_keyring(ring, msg, sig_new, ctx=ctx, policy=HYBRID)
            == "MLDSA65-Ed25519-SHA512"
        )
        # Signatures using the policy-forbidden algorithm are still rejected.
        with pytest.raises(PolicyViolationError):
            AgileSignature.verify_with_keyring(ring, msg, sig_legacy, ctx=ctx, policy=HYBRID)

    ring = [legacy_vk, new_vk]
    assert (
        AgileSignature.verify_with_keyring(ring, msg, sig_legacy, ctx=ctx, policy=CRYPTREC)
        == "ML-DSA-65"
    )

    # No key of the signature's algorithm in the ring.
    with pytest.raises(VerificationError):
        AgileSignature.verify_with_keyring([legacy_vk], msg, sig_new, ctx=ctx, policy=HYBRID)

    # A key whose wire header cannot be read still raises, even next to a usable key.
    with pytest.raises(InvalidKeyError):
        AgileSignature.verify_with_keyring(
            [new_vk, b"QAVK"], msg, sig_new, ctx=ctx, policy=HYBRID
        )
    # A verifying-key frame declares its length, so a truncated key of another algorithm is a
    # malformed frame and raises too.
    with pytest.raises(InvalidKeyError):
        AgileSignature.verify_with_keyring(
            [legacy_vk[:-1], new_vk], msg, sig_new, ctx=ctx, policy=HYBRID
        )
    # A well-framed key of another algorithm is skipped whatever its key material is.
    assert (
        AgileSignature.verify_with_keyring(
            [_reframe(legacy_vk, b"\x00" * 16), new_vk], msg, sig_new, ctx=ctx, policy=HYBRID
        )
        == "MLDSA65-Ed25519-SHA512"
    )

    # An over-long context is an argument error, exactly as in `verify`. It is not reported
    # as a failed verification.
    for call in (
        lambda: AgileSignature.verify(new_vk, msg, sig_new, ctx=b"c" * 256, policy=HYBRID),
        lambda: AgileSignature.verify_with_keyring(
            [new_vk], msg, sig_new, ctx=b"c" * 256, policy=HYBRID
        ),
    ):
        with pytest.raises(QuantAegisError) as excinfo:
            call()
        assert excinfo.type is QuantAegisError
    with pytest.raises(VerificationError):
        AgileSignature.verify_with_keyring([new_vk], msg, sig_new, ctx=b"c" * 255, policy=HYBRID)


# --- Wrong-length inputs raise the documented exception subclass ------------------------


@pytest.mark.parametrize("kem", [MlKem512, MlKem768, MlKem1024, XWing])
def test_kem_wrong_length_ciphertext_vs_key(kem) -> None:
    ek, dk = kem.keygen()
    ct, ss = kem.encaps(ek)
    assert kem.decaps(dk, ct) == ss

    # Wrong-length ciphertext with a valid key.
    for bad_ct in (ct[:-1], ct + b"\x00", b""):
        with pytest.raises(InvalidCiphertextError):
            kem.decaps(dk, bad_ct)

    # Wrong-length key with a valid ciphertext must not be reported as a ciphertext error.
    for bad_dk in (dk[:-1], dk + b"\x00"):
        with pytest.raises(InvalidKeyError):
            kem.decaps(bad_dk, ct)
    with pytest.raises(InvalidKeyError):
        kem.decaps(dk[:-1], ct[:-1])

    for bad_ek in (ek[:-1], ek + b"\x00"):
        with pytest.raises(InvalidKeyError):
            kem.encaps(bad_ek)
        with pytest.raises(InvalidKeyError):
            kem.validate_ek(bad_ek)
    if kem is not XWing:
        with pytest.raises(InvalidKeyError):
            kem.validate_dk(dk[:-1])


def test_kem_derand_argument_lengths() -> None:
    from quantaegis import hazmat

    ek, _ = MlKem768.keygen()
    # Top-level safe KEM classes must not expose caller-randomness derand methods.
    for safe_cls in (MlKem512, MlKem768, MlKem1024, XWing):
        assert not hasattr(safe_cls, "keygen_derand")
        assert not hasattr(safe_cls, "encaps_derand")

    # d / z form the ML-KEM key seed; the X-Wing `sk` is the decapsulation key itself.
    with pytest.raises(InvalidKeyError):
        hazmat.MlKem768.keygen_derand(b"\x00" * 31, b"\x00" * 32)
    with pytest.raises(InvalidKeyError):
        hazmat.MlKem768.keygen_derand(b"\x00" * 32, b"\x00" * 33)
    with pytest.raises(InvalidKeyError):
        hazmat.XWing.keygen_derand(b"\x00" * 31)
    with pytest.raises(InvalidKeyError):
        hazmat.MlKem768.encaps_derand(ek[:-1], b"\x00" * 32)

    # Encapsulation randomness is neither a key nor a ciphertext.
    with pytest.raises(QuantAegisError) as excinfo:
        hazmat.MlKem768.encaps_derand(ek, b"\x00" * 31)
    assert excinfo.type is QuantAegisError
    xwing_ek, _ = XWing.keygen()
    with pytest.raises(QuantAegisError) as excinfo:
        hazmat.XWing.encaps_derand(xwing_ek, b"\x00" * 63)
    assert excinfo.type is QuantAegisError


@pytest.mark.parametrize("dsa", [MlDsa44, MlDsa65, MlDsa87, MlDsa65Ed25519, SlhDsaShake128f])
def test_signature_wrong_length_signature_vs_key(dsa) -> None:
    pk, sk = dsa.keygen()
    msg = b"payload"
    sig = dsa.sign(sk, msg)
    dsa.verify(pk, msg, sig)

    for bad_sig in (sig[:-1], sig + b"\x00", b""):
        with pytest.raises(VerificationError):
            dsa.verify(pk, msg, bad_sig)

    with pytest.raises(InvalidKeyError):
        dsa.verify(pk[:-1], msg, sig)
    with pytest.raises(InvalidKeyError):
        dsa.sign(sk[:-1], msg)
    with pytest.raises(InvalidKeyError):
        dsa.sign_deterministic(sk + b"\x00", msg)

    # An over-long context is neither a key nor a signature problem.
    with pytest.raises(ValueError) as excinfo:
        dsa.verify(pk, msg, sig, ctx=b"\x00" * 256)
    assert not issubclass(excinfo.type, (VerificationError, InvalidKeyError))


@pytest.mark.parametrize("dsa", [MlDsa44, MlDsa65, MlDsa87])
def test_ml_dsa_external_mu_and_seed_lengths(dsa) -> None:
    pk, sk = dsa.keygen()
    hasher = dsa.mu_hasher(pk)
    hasher.update(b"payload")
    mu = hasher.finalize()
    sig = dsa.sign_mu(sk, mu)
    dsa.verify_mu(pk, mu, sig)

    with pytest.raises(VerificationError):
        dsa.verify_mu(pk, mu, sig[:-1])
    with pytest.raises(InvalidKeyError):
        dsa.verify_mu(pk[:-1], mu, sig)
    with pytest.raises(InvalidKeyError):
        dsa.sign_mu(sk[:-1], mu)
    with pytest.raises(InvalidKeyError):
        dsa.sign_mu_deterministic(sk[:-1], mu)
    with pytest.raises(InvalidKeyError):
        dsa.mu_hasher(pk[:-1])
    with pytest.raises(InvalidKeyError):
        dsa.mu_hasher_from_sk(sk[:-1])
    with pytest.raises(InvalidKeyError):
        dsa.from_seed(b"\x00" * 31)

    with pytest.raises(ValueError) as excinfo:
        dsa.mu_hasher(pk, ctx=b"\x00" * 256)
    assert not issubclass(excinfo.type, InvalidKeyError)

    with pytest.raises(InvalidKeyError):
        MlDsa65Ed25519.from_seed(b"\x00" * 63)


def test_agile_wrong_length_inputs() -> None:
    pk, sk = AgileKem.generate_keypair("x-wing", HYBRID)
    ct, ss = AgileKem.encaps(pk, policy=HYBRID)
    assert AgileKem.decaps(sk, ct, policy=HYBRID) == ss
    with pytest.raises(InvalidCiphertextError):
        AgileKem.decaps(sk, ct[:-1], policy=HYBRID)
    with pytest.raises(InvalidKeyError):
        AgileKem.decaps(sk[:-1], ct, policy=HYBRID)
    with pytest.raises(InvalidKeyError):
        AgileKem.encaps(pk[:-1], policy=HYBRID)
    with pytest.raises(InvalidKeyError):
        AgileKem.inspect_public_key(pk[:-1])
    with pytest.raises(InvalidKeyError):
        AgileKem.public_from_raw("x-wing", b"\x00" * 10, policy=HYBRID)
    with pytest.raises(InvalidKeyError):
        AgileKem.secret_from_raw("x-wing", b"\x00" * 31, policy=HYBRID)

    vk, ssk = AgileSignature.generate_keypair("ml-dsa-65", CRYPTREC)
    msg = b"artifact"
    sig = AgileSignature.sign(ssk, msg)
    # Truncated frame (declared length mismatch) and well-framed but wrong-length signature.
    for bad_sig in (sig[:-1], _reframe(sig, sig[11:-1])):
        with pytest.raises(VerificationError):
            AgileSignature.verify(vk, msg, bad_sig)
        with pytest.raises(VerificationError):
            AgileSignature.inspect_signature(bad_sig)
        with pytest.raises(VerificationError):
            AgileSignature.verify_with_keyring([vk], msg, bad_sig)
    for bad_vk in (vk[:-1], _reframe(vk, vk[11:-1])):
        with pytest.raises(InvalidKeyError):
            AgileSignature.verify(bad_vk, msg, sig)
        with pytest.raises(InvalidKeyError):
            AgileSignature.inspect_verifying_key(bad_vk)
        with pytest.raises(InvalidKeyError):
            AgileSignature.verify_with_keyring([bad_vk], msg, sig)
    with pytest.raises(InvalidKeyError):
        AgileSignature.sign(ssk[:-1], msg)


def test_envelope_wrong_length_inputs() -> None:
    pk, sk = Envelope.generate_keypair("x-wing", HYBRID)
    env = Envelope.seal(pk, b"data", aad=AAD, policy=HYBRID)
    with pytest.raises(InvalidKeyError):
        Envelope.seal(pk[:-1], b"data", policy=HYBRID)
    with pytest.raises(InvalidKeyError):
        Envelope.open(sk[:-1], env, aad=AAD, policy=HYBRID)

    # Header declaring a KEM ciphertext length that does not match the algorithm.
    bad = bytearray(env)
    ct_len = int.from_bytes(bad[8:10], "big")
    bad[8:10] = (ct_len - 1).to_bytes(2, "big")
    with pytest.raises(DecryptionError):
        Envelope.open(sk, bytes(bad), aad=AAD, policy=HYBRID)
    with pytest.raises(DecryptionError):
        Envelope.open_with_keyring([sk], bytes(bad), aad=AAD, policy=HYBRID)


def test_codec_wrong_length_keys_and_seeds() -> None:
    with pytest.raises(InvalidKeyError):
        ml_kem_seed_to_pkcs8_pem("ml-kem-768", b"\x00" * 63)
    with pytest.raises(InvalidKeyError):
        ml_kem_seed_to_pkcs8_der("ml-kem-768", b"\x00" * 65)
    with pytest.raises(InvalidKeyError):
        ml_dsa_seed_to_pkcs8_pem("ml-dsa-65", b"\x00" * 31)
    with pytest.raises(InvalidKeyError):
        ml_dsa_seed_to_pkcs8_der("ml-dsa-65", b"\x00" * 33)

    # Passing an expanded private key from keygen() fails with actionable seed guidance.
    _, kem_dk = MlKem768.keygen()
    with pytest.raises(InvalidKeyError, match=r"expanded ML-KEM-768 decapsulation key"):
        ml_kem_seed_to_pkcs8_pem("ml-kem-768", kem_dk)
    with pytest.raises(InvalidKeyError, match=r"expanded ML-KEM-768 decapsulation key"):
        ml_kem_seed_to_pkcs8_der("ml-kem-768", kem_dk)
    _, dsa_sk = MlDsa65.keygen()
    with pytest.raises(InvalidKeyError, match=r"expanded ML-DSA-65 signing key"):
        ml_dsa_seed_to_pkcs8_pem("ml-dsa-65", dsa_sk)
    with pytest.raises(InvalidKeyError, match=r"expanded ML-DSA-65 signing key"):
        ml_dsa_seed_to_pkcs8_der("ml-dsa-65", dsa_sk)
    with pytest.raises(InvalidKeyError):
        ml_kem_public_to_spki_pem("ml-kem-768", b"\x00" * 10)
    with pytest.raises(InvalidKeyError):
        ml_kem_public_to_spki_der("ml-kem-768", b"\x00" * 10)
    with pytest.raises(InvalidKeyError):
        ml_dsa_public_to_spki_pem("ml-dsa-65", b"\x00" * 10)
    with pytest.raises(InvalidKeyError):
        ml_dsa_public_to_spki_der("ml-dsa-65", b"\x00" * 10)
    with pytest.raises(InvalidKeyError):
        slh_dsa_public_to_spki_pem("slh-dsa-shake-128f", b"\x00" * 10)
    with pytest.raises(InvalidKeyError):
        slh_dsa_public_to_spki_der("slh-dsa-shake-128f", b"\x00" * 10)
    with pytest.raises(InvalidKeyError):
        slh_dsa_private_to_pkcs8_pem("slh-dsa-shake-128f", b"\x00" * 10)
    with pytest.raises(InvalidKeyError):
        slh_dsa_private_to_pkcs8_der("slh-dsa-shake-128f", b"\x00" * 10)

    # Private-key PEM encoders still return `str` and round-trip.
    pem = ml_kem_seed_to_pkcs8_pem("ml-kem-768", b"\x42" * 64)
    assert isinstance(pem, str)
    assert ml_kem_private_from_pkcs8_pem(pem)[0] == "ML-KEM-768"
    assert isinstance(ml_dsa_seed_to_pkcs8_pem("ml-dsa-65", b"\x33" * 32), str)
    _, slh_sk = SlhDsaShake128f.keygen()
    slh_pem = slh_dsa_private_to_pkcs8_pem("slh-dsa-shake-128f", slh_sk)
    assert isinstance(slh_pem, str)
    assert slh_dsa_private_from_pkcs8_pem(slh_pem, policy=SecurityPolicy.PERMISSIVE) == (
        "SLH-DSA-SHAKE-128f",
        slh_sk,
    )


def test_codec_unsupported_family_raises_before_length_check() -> None:
    xwing_ek, xwing_dk = XWing.keygen()
    mldsa_pk, mldsa_sk = MlDsa65.keygen()
    slh_pk, slh_sk = SlhDsaShake128f.keygen()
    comp_pk, comp_sk = MlDsa65Ed25519.keygen()

    # Every RFC 9935 / 9881 / 9909 encoder must validate that the algorithm belongs to the
    # RFC's supported family before checking raw key or seed lengths, raising
    # `UnsupportedAlgorithmError` (never `InvalidKeyError`) regardless of payload length.
    cases = [
        # RFC 9935 (ML-KEM-512 / 768 / 1024 only)
        (ml_kem_public_to_spki_pem, ("x-wing", "xwing", "rsa-2048"), (xwing_ek, b"bad", b"")),
        (ml_kem_public_to_spki_der, ("x-wing", "xwing", "rsa-2048"), (xwing_ek, b"bad", b"")),
        (ml_kem_seed_to_pkcs8_pem, ("x-wing", "xwing", "rsa-2048"), (xwing_dk, b"A" * 32, b"bad", b"")),
        (ml_kem_seed_to_pkcs8_der, ("x-wing", "xwing", "rsa-2048"), (xwing_dk, b"A" * 32, b"bad", b"")),
        # RFC 9881 (ML-DSA-44 / 65 / 87 only)
        (
            ml_dsa_public_to_spki_pem,
            ("slh-dsa-shake-128f", "mldsa65-ed25519-sha512", "ecdsa-p256"),
            (slh_pk, comp_pk, b"bad", b""),
        ),
        (
            ml_dsa_public_to_spki_der,
            ("slh-dsa-shake-128f", "mldsa65-ed25519-sha512", "ecdsa-p256"),
            (slh_pk, comp_pk, b"bad", b""),
        ),
        (
            ml_dsa_seed_to_pkcs8_pem,
            ("slh-dsa-shake-128f", "mldsa65-ed25519-sha512", "ecdsa-p256"),
            (slh_sk, comp_sk, b"A" * 32, b"bad", b""),
        ),
        (
            ml_dsa_seed_to_pkcs8_der,
            ("slh-dsa-shake-128f", "mldsa65-ed25519-sha512", "ecdsa-p256"),
            (slh_sk, comp_sk, b"A" * 32, b"bad", b""),
        ),
        # RFC 9909 (SLH-DSA-SHAKE-* only)
        (
            slh_dsa_public_to_spki_pem,
            ("ml-dsa-65", "mldsa65-ed25519-sha512", "ecdsa-p256"),
            (mldsa_pk, comp_pk, b"bad", b""),
        ),
        (
            slh_dsa_public_to_spki_der,
            ("ml-dsa-65", "mldsa65-ed25519-sha512", "ecdsa-p256"),
            (mldsa_pk, comp_pk, b"bad", b""),
        ),
        (
            slh_dsa_private_to_pkcs8_pem,
            ("ml-dsa-65", "mldsa65-ed25519-sha512", "ecdsa-p256"),
            (mldsa_sk, comp_sk, b"bad", b""),
        ),
        (
            slh_dsa_private_to_pkcs8_der,
            ("ml-dsa-65", "mldsa65-ed25519-sha512", "ecdsa-p256"),
            (mldsa_sk, comp_sk, b"bad", b""),
        ),
    ]

    for fn, algorithms, payloads in cases:
        for alg in algorithms:
            for payload in payloads:
                with pytest.raises(UnsupportedAlgorithmError) as excinfo:
                    fn(alg, payload)
                assert excinfo.type is UnsupportedAlgorithmError


# --- RFC 5958 version 1 private keys that carry the public key ---------------------------


def _der(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    size = (n.bit_length() + 7) // 8
    return bytes([tag, 0x80 | size]) + n.to_bytes(size, "big") + body


def _with_version_only(pkcs8_v0: bytes, version: int) -> bytes:
    """Rebuilds a version-0 PKCS#8 key with a modified version and no `[1] publicKey` field."""
    header = 2 if pkcs8_v0[1] < 0x80 else 2 + (pkcs8_v0[1] & 0x7F)
    body = pkcs8_v0[header:]
    assert pkcs8_v0[0] == 0x30 and body[:3] == b"\x02\x01\x00"
    return _der(0x30, bytes([0x02, 0x01, version]) + body[3:])


def _with_public_key(pkcs8_v0: bytes, public_key: bytes, version: int = 1) -> bytes:
    """Rebuilds a version-0 PKCS#8 key as `OneAsymmetricKey` with a `[1] publicKey` field."""
    header = 2 if pkcs8_v0[1] < 0x80 else 2 + (pkcs8_v0[1] & 0x7F)
    body = pkcs8_v0[header:]
    assert pkcs8_v0[0] == 0x30 and body[:3] == b"\x02\x01\x00"
    return _der(0x30, bytes([0x02, 0x01, version]) + body[3:] + _der(0x81, b"\x00" + public_key))


def _pem(der: bytes) -> str:
    return (
        "-----BEGIN PRIVATE KEY-----\n"
        + base64.encodebytes(der).decode("ascii")
        + "-----END PRIVATE KEY-----\n"
    )


def test_pkcs8_version1_keys_with_public_key_are_imported() -> None:
    permissive = SecurityPolicy.PERMISSIVE

    from quantaegis import hazmat

    kem_seed = bytes(range(64))
    kem_ek, _ = hazmat.MlKem768.keygen_derand(kem_seed[:32], kem_seed[32:])
    kem_other_ek, _ = MlKem768.keygen()
    kem_v0 = ml_kem_seed_to_pkcs8_der("ml-kem-768", kem_seed)

    dsa_seed = bytes(range(32))
    dsa_pk, _ = MlDsa65.from_seed(dsa_seed)
    dsa_other_pk, _ = MlDsa65.keygen()
    dsa_v0 = ml_dsa_seed_to_pkcs8_der("ml-dsa-65", dsa_seed)

    slh_pk, slh_sk = SlhDsaShake128f.keygen()
    slh_other_pk, _ = SlhDsaShake128f.keygen()
    slh_v0 = slh_dsa_private_to_pkcs8_der("slh-dsa-shake-128f", slh_sk)

    for v0, pk, other_pk, from_der, from_pem in (
        (kem_v0, kem_ek, kem_other_ek, ml_kem_private_from_pkcs8_der, ml_kem_private_from_pkcs8_pem),
        (dsa_v0, dsa_pk, dsa_other_pk, ml_dsa_private_from_pkcs8_der, ml_dsa_private_from_pkcs8_pem),
        (slh_v0, slh_pk, slh_other_pk, slh_dsa_private_from_pkcs8_der, slh_dsa_private_from_pkcs8_pem),
    ):
        expected = from_der(v0, policy=permissive)
        v1 = _with_public_key(v0, pk)
        # The same private key is recovered with and without the public key, from DER and PEM.
        assert from_der(v1, policy=permissive) == expected
        assert from_pem(_pem(v0), policy=permissive) == expected
        assert from_pem(_pem(v1), policy=permissive) == expected

        # Rejected: a public key of another key pair, a public key under version 0,
        # strict RFC 5958 version 1 without publicKey, an unknown version, and trailing data.
        for bad in (
            _with_public_key(v0, other_pk),
            _with_public_key(v0, pk[:-1]),
            _with_public_key(v0, pk, version=0),
            _with_version_only(v0, version=1),
            _with_public_key(v0, pk, version=2),
            v1 + b"\x00",
        ):
            with pytest.raises(SerializationError):
                from_der(bad, policy=permissive)
        with pytest.raises(SerializationError):
            from_pem(_pem(_with_public_key(v0, other_pk)), policy=permissive)


# --- SHAKE output-length limit ----------------------------------------------------------


@pytest.mark.parametrize(
    ("xof", "reference"),
    [(shake128, hashlib.shake_128), (shake256, hashlib.shake_256)],
)
def test_shake_output_length_is_bounded(xof, reference) -> None:
    assert xof(b"x", 0) == b""
    for n in (262143, 262144, 262145, 524315):
        assert xof(b"x", n) == reference(b"x").digest(n)
    out = xof(b"x", MAX_XOF_OUTPUT)
    assert len(out) == MAX_XOF_OUTPUT
    assert out == reference(b"x").digest(MAX_XOF_OUTPUT)

    with pytest.raises(QuantAegisError):
        xof(b"x", MAX_XOF_OUTPUT + 1)
    # Huge requests raise a catchable exception instead of aborting the process
    # (OverflowError only where `int` does not fit the platform `usize`).
    with pytest.raises((ValueError, OverflowError)):
        xof(b"x", 1 << 45)
    with pytest.raises(OverflowError):
        xof(b"x", -1)

    # The interpreter is still alive and the function still works.
    assert xof(b"abc", 32) == reference(b"abc").digest(32)
