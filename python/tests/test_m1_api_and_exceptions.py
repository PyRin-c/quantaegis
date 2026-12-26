"""Tests for M1/P0 Python API completeness: structured exception hierarchy,
streaming ML-DSA External-mu (MlDsaMuHasher), SecurityPolicy Enum, AgileKem,
AgileSignature cross-family keyring verification, and RFC 9935/9881/9909 DER codecs.
"""

from concurrent.futures import ThreadPoolExecutor
import pytest

import quantaegis
from quantaegis import (
    AgileKem,
    AgileSignature,
    DecryptionError,
    Envelope,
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
    SecurityPolicy,
    SerializationError,
    SignatureKeyring,
    SlhDsaShake128f,
    UnsupportedAlgorithmError,
    VerificationError,
    XWing,
    ml_dsa_private_from_pkcs8_der,
    ml_dsa_public_from_spki_der,
    ml_dsa_public_to_spki_der,
    ml_dsa_seed_to_pkcs8_der,
    ml_kem_private_from_pkcs8_der,
    ml_kem_public_from_spki_der,
    ml_kem_public_to_spki_der,
    ml_kem_seed_to_pkcs8_der,
    slh_dsa_private_from_pkcs8_der,
    slh_dsa_private_to_pkcs8_der,
    slh_dsa_public_from_spki_der,
    slh_dsa_public_to_spki_der,
)


@pytest.mark.parametrize(
    ("algorithm", "kem", "policy"),
    [
        ("ml-kem-512", MlKem512, "permissive"),
        ("ml-kem-768", MlKem768, "cryptrec_category3_plus"),
        ("x-wing", XWing, "hybrid_required"),
    ],
)
def test_agile_kem_raw_roundtrip(algorithm, kem, policy) -> None:
    ek, dk = kem.keygen()
    public = AgileKem.public_from_raw(algorithm, ek, policy=policy)
    secret = AgileKem.secret_from_raw(algorithm, dk, policy=policy)
    assert AgileKem.public_to_raw(public, policy=policy) == ek
    assert AgileKem.secret_to_raw(secret, policy=policy) == dk
    ct, expected = kem.encaps(ek)
    assert AgileKem.decaps(secret, ct, policy=policy) == expected

    with pytest.raises(InvalidKeyError):
        AgileKem.public_to_raw(public[:-1], policy=policy)
    with pytest.raises(InvalidKeyError):
        AgileKem.secret_to_raw(secret[:-1], policy=policy)
    if kem is MlKem512:
        with pytest.raises(PolicyViolationError):
            AgileKem.public_to_raw(public)
        with pytest.raises(PolicyViolationError):
            AgileKem.secret_to_raw(secret)


@pytest.mark.parametrize(
    ("algorithm", "scheme", "policy"),
    [
        ("ml-dsa-65", MlDsa65, "cryptrec_category3_plus"),
        ("slh-dsa-shake-128f", SlhDsaShake128f, "permissive"),
        ("mldsa65-ed25519-sha512", MlDsa65Ed25519, "hybrid_required"),
    ],
)
def test_agile_signature_raw_roundtrip(algorithm, scheme, policy) -> None:
    msg, ctx = b"release manifest", b"raw-to-wire"
    pk, sk = scheme.keygen()
    sig = scheme.sign_deterministic(sk, msg, ctx=ctx)
    verifying = AgileSignature.verifying_from_raw(algorithm, pk, policy=policy)
    signing = AgileSignature.signing_from_raw(algorithm, sk, policy=policy)
    signature = AgileSignature.signature_from_raw(algorithm, sig, policy=policy)
    assert AgileSignature.verifying_to_raw(verifying, policy=policy) == pk
    assert AgileSignature.signing_to_raw(signing, policy=policy) == sk
    assert AgileSignature.signature_to_raw(signature, policy=policy) == sig
    AgileSignature.verify(verifying, msg, signature, ctx=ctx, policy=policy)
    assert AgileSignature.sign_deterministic(signing, msg, ctx=ctx, policy=policy) == signature

    with pytest.raises(InvalidKeyError):
        AgileSignature.verifying_from_raw(algorithm, pk[:-1], policy=policy)
    with pytest.raises(InvalidKeyError):
        AgileSignature.signing_from_raw(algorithm, sk[:-1], policy=policy)
    with pytest.raises(VerificationError):
        AgileSignature.signature_from_raw(algorithm, sig[:-1], policy=policy)
    with pytest.raises(VerificationError):
        AgileSignature.signature_to_raw(signature[:-1], policy=policy)
    if scheme is SlhDsaShake128f:
        with pytest.raises(PolicyViolationError):
            AgileSignature.verifying_to_raw(verifying)
        with pytest.raises(PolicyViolationError):
            AgileSignature.signing_to_raw(signing)
        with pytest.raises(PolicyViolationError):
            AgileSignature.signature_to_raw(signature)


def test_composite_seed_length_constant() -> None:
    assert MlDsa65Ed25519.SEED_LEN == MlDsa65Ed25519.SK_LEN == 64
    seed = bytes(MlDsa65Ed25519.SEED_LEN)
    pk, sk = MlDsa65Ed25519.from_seed(seed)
    assert len(pk) == MlDsa65Ed25519.PK_LEN and sk == seed
    with pytest.raises(InvalidKeyError):
        MlDsa65Ed25519.from_seed(seed[:-1])


@pytest.mark.parametrize("kem", [MlKem512, MlKem768, MlKem1024])
def test_borrowed_decapsulation_preserves_exception_order(kem) -> None:
    ek, dk = kem.keygen()
    ct, expected = kem.encaps(ek)
    assert kem.decaps(dk, ct) == expected
    bad_key = bytearray(dk)
    bad_key[-64] ^= 1
    for invalid in (dk[:-1], dk + b"\0", bytes(bad_key)):
        with pytest.raises(InvalidKeyError):
            kem.validate_dk(invalid)
        with pytest.raises(InvalidKeyError):
            kem.decaps(invalid, ct[:-1])
    for invalid in (ct[:-1], ct + b"\0"):
        with pytest.raises(InvalidCiphertextError):
            kem.decaps(dk, invalid)


def test_exception_hierarchy_and_exact_subclass_mapping() -> None:
    assert issubclass(QuantAegisError, ValueError)
    for exc_cls in (
        VerificationError,
        InvalidKeyError,
        InvalidCiphertextError,
        DecryptionError,
        PolicyViolationError,
        SerializationError,
        UnsupportedAlgorithmError,
    ):
        assert issubclass(exc_cls, QuantAegisError)
        assert issubclass(exc_cls, ValueError)

    # VerificationError on tampered ML-DSA signature
    pk, sk = MlDsa65.keygen()
    sig = MlDsa65.sign(sk, b"payload")
    bad_sig = bytearray(sig)
    bad_sig[0] ^= 0x01
    with pytest.raises(VerificationError):
        MlDsa65.verify(pk, b"payload", bytes(bad_sig))

    # InvalidKeyError on malformed ML-KEM-768 encapsulation key (coeff >= 3329)
    ek, _ = MlKem768.keygen()
    bad_ek = bytearray(ek)
    bad_ek[0] = 0xFF
    bad_ek[1] = 0x0F
    with pytest.raises(InvalidKeyError):
        MlKem768.encaps(bytes(bad_ek))

    # PolicyViolationError when ML-KEM-512 violates CRYPTREC Category 3+
    with pytest.raises(PolicyViolationError):
        AgileKem.generate_keypair("ml-kem-512", SecurityPolicy.CRYPTREC_CATEGORY3_PLUS)

    # DecryptionError on tampered AEAD envelope
    e_pk, e_sk = Envelope.generate_keypair("x-wing", SecurityPolicy.HYBRID_REQUIRED)
    env = Envelope.seal(e_pk, b"secret", policy=SecurityPolicy.HYBRID_REQUIRED)
    bad_env = bytearray(env)
    bad_env[-1] ^= 0xFF
    with pytest.raises(DecryptionError):
        Envelope.open(e_sk, bytes(bad_env), policy=SecurityPolicy.HYBRID_REQUIRED)

    # SerializationError on invalid DER / PEM
    with pytest.raises(SerializationError):
        ml_kem_public_from_spki_der(b"\x30\x00")
    with pytest.raises(SerializationError):
        ml_dsa_public_from_spki_der(b"not-valid-der")
    with pytest.raises(SerializationError):
        slh_dsa_public_from_spki_der(b"not-valid-der")

    # UnsupportedAlgorithmError on unknown algorithm or policy name
    with pytest.raises(UnsupportedAlgorithmError):
        AgileKem.generate_keypair("rsa-2048")
    with pytest.raises(UnsupportedAlgorithmError):
        AgileSignature.generate_keypair("ecdsa-p256")
    with pytest.raises(UnsupportedAlgorithmError):
        Envelope.generate_keypair("x-wing", "nonexistent_policy")


@pytest.mark.parametrize(
    ("dsa", "alg_name"),
    [
        (MlDsa44, "ml-dsa-44"),
        (MlDsa65, "ml-dsa-65"),
        (MlDsa87, "ml-dsa-87"),
    ],
)
def test_streaming_ml_dsa_mu_hasher_matches_oneshot(dsa, alg_name: str) -> None:
    assert dsa.MU_LEN == 64
    assert MlDsaMuHasher.MU_LEN == 64

    seed = bytes(range(32))
    pk, sk = dsa.from_seed(seed)
    msg = b"QuantAegis streaming External-mu message chunk test! " * 25
    ctx = b"streaming-v1"

    # Stream via class helper from sk and from pk with different chunk boundaries
    h_sk = dsa.mu_hasher_from_sk(sk, ctx=ctx)
    h_sk.update(msg[:7])
    h_sk.update(msg[7:211])
    h_sk.update(msg[211:])
    mu_sk = h_sk.finalize()
    assert len(mu_sk) == 64

    h_pk = MlDsaMuHasher.from_verifying_key(alg_name, pk, ctx=ctx)
    h_pk.update(msg[:500])
    h_pk.update(msg[500:])
    mu_pk = h_pk.finalize()
    assert mu_sk == mu_pk

    # Re-using a finalized hasher raises QuantAegisError cleanly
    with pytest.raises(QuantAegisError):
        h_pk.update(b"more")
    with pytest.raises(QuantAegisError):
        h_pk.finalize()

    # Deterministic External-mu signature is bit-identical to Pure ML-DSA
    sig_oneshot = dsa.sign_deterministic(sk, msg, ctx=ctx)
    sig_mu_det = dsa.sign_mu_deterministic(sk, mu_sk)
    assert sig_mu_det == sig_oneshot

    # Hedged External-mu sign + cross verification
    sig_mu_hedged = dsa.sign_mu(sk, mu_sk)
    dsa.verify_mu(pk, mu_pk, sig_mu_hedged)
    dsa.verify(pk, msg, sig_mu_hedged, ctx=ctx)
    dsa.verify_mu(pk, mu_pk, sig_oneshot)

    # Tampering mu fails with VerificationError
    bad_mu = bytearray(mu_pk)
    bad_mu[0] ^= 0x01
    with pytest.raises(VerificationError):
        dsa.verify_mu(pk, bytes(bad_mu), sig_oneshot)

    # Concurrent multi-threaded MuHasher safety
    def _worker(i: int) -> bytes:
        h = dsa.mu_hasher(pk, ctx=ctx)
        h.update(f"chunk-{i}-".encode())
        h.update(msg[:64])
        return h.finalize()

    with ThreadPoolExecutor(max_workers=4) as pool:
        digests = list(pool.map(_worker, range(8)))
    assert len(set(digests)) == 8


def test_agile_kem_and_policy_enum() -> None:
    pk_wire, sk_wire = AgileKem.generate_keypair("x-wing", SecurityPolicy.HYBRID_REQUIRED)
    assert AgileKem.inspect_public_key(pk_wire) == "X-Wing"

    ct, ss_enc = AgileKem.encaps(pk_wire, policy=SecurityPolicy.HYBRID_REQUIRED)
    ss_dec = AgileKem.decaps(sk_wire, ct, policy=SecurityPolicy.HYBRID_REQUIRED)
    assert ss_enc == ss_dec

    # Wrapping raw ML-KEM-768 keys into agile wire format
    raw_ek, raw_dk = MlKem768.keygen()
    wrapped_pk = AgileKem.public_from_raw(
        "ml-kem-768", raw_ek, policy=SecurityPolicy.NIST_POST_2030
    )
    wrapped_sk = AgileKem.secret_from_raw(
        "ml-kem-768", raw_dk, policy=SecurityPolicy.NIST_POST_2030
    )
    assert AgileKem.inspect_public_key(wrapped_pk) == "ML-KEM-768"
    ct2, ss2 = AgileKem.encaps(wrapped_pk, policy=SecurityPolicy.NIST_POST_2030)
    assert AgileKem.decaps(wrapped_sk, ct2, policy=SecurityPolicy.NIST_POST_2030) == ss2

    # HybridRequired rejects pure ML-KEM-768 agile key
    with pytest.raises(PolicyViolationError):
        AgileKem.encaps(wrapped_pk, policy=SecurityPolicy.HYBRID_REQUIRED)


def test_agile_signature_cross_family_keyring_rotation() -> None:
    vk_dsa, sk_dsa = AgileSignature.generate_keypair(
        "ml-dsa-65", SecurityPolicy.CRYPTREC_CATEGORY3_PLUS
    )
    vk_hyb, sk_hyb = AgileSignature.generate_keypair(
        "mldsa65-ed25519-sha512", SecurityPolicy.HYBRID_REQUIRED
    )
    vk_slh, sk_slh = AgileSignature.generate_keypair(
        "slh-dsa-shake-128f", SecurityPolicy.PERMISSIVE
    )

    assert AgileSignature.inspect_verifying_key(vk_dsa) == "ML-DSA-65"
    assert AgileSignature.inspect_verifying_key(vk_hyb) == "MLDSA65-Ed25519-SHA512"
    assert AgileSignature.inspect_verifying_key(vk_slh) == "SLH-DSA-SHAKE-128f"

    msg = b"zero-downtime cross-family signed artifact"
    ctx = b"release-keyring"

    sig_dsa = AgileSignature.sign(sk_dsa, msg, ctx=ctx)
    sig_hyb = AgileSignature.sign_deterministic(
        sk_hyb, msg, ctx=ctx, policy=SecurityPolicy.HYBRID_REQUIRED
    )
    sig_slh = AgileSignature.sign(sk_slh, msg, ctx=ctx, policy=SecurityPolicy.PERMISSIVE)

    assert AgileSignature.inspect_signature(sig_dsa) == "ML-DSA-65"
    assert AgileSignature.inspect_signature(sig_hyb) == "MLDSA65-Ed25519-SHA512"
    assert AgileSignature.inspect_signature(sig_slh) == "SLH-DSA-SHAKE-128f"

    AgileSignature.verify(vk_dsa, msg, sig_dsa, ctx=ctx)
    AgileSignature.verify(vk_hyb, msg, sig_hyb, ctx=ctx, policy=SecurityPolicy.HYBRID_REQUIRED)

    keyring = [vk_dsa, vk_hyb, vk_slh]
    assert (
        AgileSignature.verify_with_keyring(
            keyring, msg, sig_dsa, ctx=ctx, policy=SecurityPolicy.PERMISSIVE
        )
        == "ML-DSA-65"
    )
    assert (
        AgileSignature.verify_with_keyring(
            keyring, msg, sig_hyb, ctx=ctx, policy=SecurityPolicy.PERMISSIVE
        )
        == "MLDSA65-Ed25519-SHA512"
    )
    assert (
        AgileSignature.verify_with_keyring(
            keyring, msg, sig_slh, ctx=ctx, policy=SecurityPolicy.PERMISSIVE
        )
        == "SLH-DSA-SHAKE-128f"
    )

    # Under HybridRequired, pure ML-DSA-65 signature is rejected with PolicyViolationError
    with pytest.raises(PolicyViolationError):
        AgileSignature.verify_with_keyring(
            [vk_hyb], msg, sig_dsa, ctx=ctx, policy=SecurityPolicy.HYBRID_REQUIRED
        )

    # Wrong message fails with VerificationError
    with pytest.raises(VerificationError):
        AgileSignature.verify_with_keyring(
            keyring, b"tampered", sig_hyb, ctx=ctx, policy=SecurityPolicy.PERMISSIVE
        )


def test_rfc9935_rfc9881_rfc9909_der_codecs() -> None:
    from quantaegis import hazmat

    # RFC 9935 ML-KEM-768 SPKI & PKCS#8 DER
    d, z = bytes([0x11] * 32), bytes([0x22] * 32)
    ek, dk = hazmat.MlKem768.keygen_derand(d, z)
    spki_der = ml_kem_public_to_spki_der("ml-kem-768", ek)
    alg, decoded_ek = ml_kem_public_from_spki_der(
        spki_der, policy=SecurityPolicy.CRYPTREC_CATEGORY3_PLUS
    )
    assert alg == "ML-KEM-768"
    assert decoded_ek == ek

    pkcs8_der = ml_kem_seed_to_pkcs8_der("ml-kem-768", d + z)
    alg, decoded_dk = ml_kem_private_from_pkcs8_der(
        pkcs8_der, policy=SecurityPolicy.CRYPTREC_CATEGORY3_PLUS
    )
    assert alg == "ML-KEM-768"
    assert decoded_dk == dk

    # Policy rejection on ML-KEM-512 DER under CRYPTREC Category 3+
    ek512, _ = MlKem512.keygen()
    spki512_der = ml_kem_public_to_spki_der("ml-kem-512", ek512)
    with pytest.raises(PolicyViolationError):
        ml_kem_public_from_spki_der(spki512_der, policy=SecurityPolicy.CRYPTREC_CATEGORY3_PLUS)

    # RFC 9881 ML-DSA-65 SPKI & PKCS#8 DER
    dsa_seed = bytes([0x33] * 32)
    dsa_pk, dsa_sk = MlDsa65.from_seed(dsa_seed)
    dsa_spki_der = ml_dsa_public_to_spki_der("ml-dsa-65", dsa_pk)
    alg, dec_dsa_pk = ml_dsa_public_from_spki_der(dsa_spki_der)
    assert alg == "ML-DSA-65"
    assert dec_dsa_pk == dsa_pk

    dsa_pkcs8_der = ml_dsa_seed_to_pkcs8_der("ml-dsa-65", dsa_seed)
    alg, dec_dsa_sk = ml_dsa_private_from_pkcs8_der(dsa_pkcs8_der)
    assert alg == "ML-DSA-65"
    assert dec_dsa_sk == dsa_sk

    # RFC 9909 SLH-DSA-SHAKE-128f SPKI & PKCS#8 DER
    slh_pk, slh_sk = SlhDsaShake128f.keygen()
    slh_spki_der = slh_dsa_public_to_spki_der("slh-dsa-shake-128f", slh_pk)
    alg, dec_slh_pk = slh_dsa_public_from_spki_der(
        slh_spki_der, policy=SecurityPolicy.PERMISSIVE
    )
    assert alg == "SLH-DSA-SHAKE-128f"
    assert dec_slh_pk == slh_pk

    slh_pkcs8_der = slh_dsa_private_to_pkcs8_der("slh-dsa-shake-128f", slh_sk)
    alg, dec_slh_sk = slh_dsa_private_from_pkcs8_der(
        slh_pkcs8_der, policy=SecurityPolicy.PERMISSIVE
    )
    assert alg == "SLH-DSA-SHAKE-128f"
    assert dec_slh_sk == slh_sk

    # Verify __all__ exports match module attributes cleanly
    for symbol in quantaegis.__all__:
        assert hasattr(quantaegis, symbol)


def test_v020_policy_linked_defaults_and_error_separation() -> None:
    # A02: omitting algorithm follows policy.default_signature() / default_kem()
    vk_hyb, sk_hyb = AgileSignature.generate_keypair(policy=SecurityPolicy.HYBRID_REQUIRED)
    assert AgileSignature.inspect_verifying_key(vk_hyb) == "MLDSA65-Ed25519-SHA512"
    vk_def, sk_def = AgileSignature.generate_keypair()
    assert AgileSignature.inspect_verifying_key(vk_def) == "ML-DSA-65"
    with pytest.raises(PolicyViolationError):
        AgileSignature.generate_keypair("ml-dsa-65", policy=SecurityPolicy.HYBRID_REQUIRED)

    pk_env, sk_env = Envelope.generate_keypair(policy=SecurityPolicy.HYBRID_REQUIRED)
    assert AgileKem.inspect_public_key(pk_env) == "X-Wing"

    # E01: unknown wire IDs and unknown/unsupported OIDs raise UnsupportedAlgorithmError
    env = Envelope.seal(pk_env, b"hello", policy=SecurityPolicy.HYBRID_REQUIRED)
    bad_kem_env = bytearray(env)
    bad_kem_env[5] = 0xFF
    with pytest.raises(UnsupportedAlgorithmError):
        Envelope.inspect(bytes(bad_kem_env))
    with pytest.raises(UnsupportedAlgorithmError):
        Envelope.open(sk_env, bytes(bad_kem_env), policy=SecurityPolicy.HYBRID_REQUIRED)

    bad_ver_env = bytearray(env)
    bad_ver_env[4] = 0x02
    with pytest.raises(DecryptionError):
        Envelope.inspect(bytes(bad_ver_env))

    raw_xwing_ek, _ = XWing.keygen()
    with pytest.raises(UnsupportedAlgorithmError):
        ml_kem_public_to_spki_der("x-wing", raw_xwing_ek)

    # Unknown OID in SPKI DER raises UnsupportedAlgorithmError (not SerializationError)
    dsa_pk, _ = MlDsa65.keygen()
    dsa_spki = ml_dsa_public_to_spki_der("ml-dsa-65", dsa_pk)
    with pytest.raises(UnsupportedAlgorithmError):
        ml_kem_public_from_spki_der(dsa_spki)
    with pytest.raises(UnsupportedAlgorithmError):
        slh_dsa_public_from_spki_der(dsa_spki)

    # FN-2 / FN-4: unified policy validation order across single-key and keyring APIs
    sig_mldsa = AgileSignature.sign(sk_def, b"doc", policy=SecurityPolicy.CRYPTREC_CATEGORY3_PLUS)
    with pytest.raises(PolicyViolationError):
        AgileSignature.verify(vk_hyb, b"doc", sig_mldsa, policy=SecurityPolicy.HYBRID_REQUIRED)
    with pytest.raises(PolicyViolationError):
        AgileSignature.verify_with_keyring(
            [vk_hyb], b"doc", sig_mldsa, policy=SecurityPolicy.HYBRID_REQUIRED
        )

    pk_mlkem, sk_mlkem = Envelope.generate_keypair("ml-kem-768", SecurityPolicy.CRYPTREC_CATEGORY3_PLUS)
    env_mlkem = Envelope.seal(pk_mlkem, b"legacy", policy=SecurityPolicy.CRYPTREC_CATEGORY3_PLUS)
    with pytest.raises(PolicyViolationError):
        Envelope.open(sk_env, env_mlkem, policy=SecurityPolicy.HYBRID_REQUIRED)
    with pytest.raises(PolicyViolationError):
        Envelope.open(sk_mlkem, env, policy=SecurityPolicy.HYBRID_REQUIRED)


def test_v020_structured_keyrings_and_unknown_frame_tolerance() -> None:
    pk1, sk1 = Envelope.generate_keypair("x-wing", SecurityPolicy.HYBRID_REQUIRED)
    pk2, sk2 = Envelope.generate_keypair("x-wing", SecurityPolicy.HYBRID_REQUIRED)
    env2 = Envelope.seal(pk2, b"rotated-secret", aad=b"aad", policy=SecurityPolicy.HYBRID_REQUIRED)

    unknown_kem_key = b"QASK\x01\x09\x01" + b"\x42" * 40
    # Legacy list API rejects unknown algorithm by default, skips with ignore_unknown_algorithms=True
    with pytest.raises(UnsupportedAlgorithmError):
        Envelope.open_with_keyring(
            [unknown_kem_key, sk2], env2, aad=b"aad", policy=SecurityPolicy.HYBRID_REQUIRED
        )
    assert (
        Envelope.open_with_keyring(
            [unknown_kem_key, sk2],
            env2,
            aad=b"aad",
            policy=SecurityPolicy.HYBRID_REQUIRED,
            ignore_unknown_algorithms=True,
        )
        == b"rotated-secret"
    )

    ring = KemKeyring(max_attempts_per_algorithm=2)
    assert ring.max_attempts_per_algorithm == 2
    with pytest.raises(UnsupportedAlgorithmError):
        ring.add_wire_key(unknown_kem_key)
    assert ring.add_wire_key(unknown_kem_key, ignore_unknown_algorithm=True) is None
    with pytest.raises(InvalidKeyError):
        ring.add_wire_key(b"QASK\x01\x09\x01", ignore_unknown_algorithm=True)
    assert ring.add_wire_key(sk1) == "X-Wing"
    assert ring.add_wire_key(sk2) == "X-Wing"
    assert len(ring) == 2
    assert ring.len_for("x-wing") == 2
    pt, kem_name, aead_name, key_idx, attempts = ring.open_with_metadata(
        env2, aad=b"aad", policy=SecurityPolicy.HYBRID_REQUIRED
    )
    assert (pt, kem_name, aead_name, key_idx, attempts) == (
        b"rotated-secret",
        "X-Wing",
        "AES-256-GCM",
        1,
        2,
    )
    assert ring.open(env2, aad=b"aad", policy=SecurityPolicy.HYBRID_REQUIRED) == b"rotated-secret"

    tight_ring = KemKeyring(max_attempts_per_algorithm=1)
    tight_ring.add_wire_key(sk1)
    tight_ring.add_wire_key(sk2)
    with pytest.raises(DecryptionError):
        tight_ring.open(env2, aad=b"aad", policy=SecurityPolicy.HYBRID_REQUIRED)

    # SignatureKeyring + unknown QAVK frame tolerance
    vk1, _ = AgileSignature.generate_keypair(policy=SecurityPolicy.HYBRID_REQUIRED)
    vk2, ssk2 = AgileSignature.generate_keypair(policy=SecurityPolicy.HYBRID_REQUIRED)
    sig2 = AgileSignature.sign(ssk2, b"release", ctx=b"v2", policy=SecurityPolicy.HYBRID_REQUIRED)

    unknown_vk = b"QAVK\x01\x06\x01" + (16).to_bytes(4, "big") + b"\xaa" * 16
    with pytest.raises(UnsupportedAlgorithmError):
        AgileSignature.verify_with_keyring(
            [unknown_vk, vk2], b"release", sig2, ctx=b"v2", policy=SecurityPolicy.HYBRID_REQUIRED
        )
    assert (
        AgileSignature.verify_with_keyring(
            [unknown_vk, vk2],
            b"release",
            sig2,
            ctx=b"v2",
            policy=SecurityPolicy.HYBRID_REQUIRED,
            ignore_unknown_algorithms=True,
        )
        == "MLDSA65-Ed25519-SHA512"
    )

    sring = SignatureKeyring(max_attempts_per_algorithm=2)
    assert sring.max_attempts_per_algorithm == 2
    assert SignatureKeyring().max_attempts_per_algorithm == 64
    assert sring.add_wire_key(unknown_vk, ignore_unknown_algorithm=True) is None
    with pytest.raises(InvalidKeyError):
        sring.add_wire_key(unknown_vk[:-1], ignore_unknown_algorithm=True)
    assert sring.add_wire_key(vk1) == "MLDSA65-Ed25519-SHA512"
    assert sring.add_wire_key(vk2) == "MLDSA65-Ed25519-SHA512"
    assert len(sring) == 2
    assert sring.len_for("mldsa65-ed25519-sha512") == 2
    assert sring.verify_with_metadata(
        b"release", sig2, ctx=b"v2", policy=SecurityPolicy.HYBRID_REQUIRED
    ) == ("MLDSA65-Ed25519-SHA512", 1, 2)
    assert (
        sring.verify(b"release", sig2, ctx=b"v2", policy=SecurityPolicy.HYBRID_REQUIRED)
        == "MLDSA65-Ed25519-SHA512"
    )

    tight_sring = SignatureKeyring(max_attempts_per_algorithm=1)
    assert tight_sring.max_attempts_per_algorithm == 1
    tight_sring.add_wire_key(vk1)
    tight_sring.add_wire_key(vk2)
    with pytest.raises(VerificationError):
        tight_sring.verify(b"release", sig2, ctx=b"v2", policy=SecurityPolicy.HYBRID_REQUIRED)


@pytest.mark.parametrize(
    ("dsa", "alg_name"),
    [
        (MlDsa44, "ml-dsa-44"),
        (MlDsa65, "ml-dsa-65"),
        (MlDsa87, "ml-dsa-87"),
    ],
)
def test_ml_dsa_mu_hasher_from_signing_key_and_errors(dsa, alg_name: str) -> None:
    seed = bytes(range(0x20, 0x40))
    pk, sk = dsa.from_seed(seed)
    msg = b"QuantAegis MlDsaMuHasher.from_signing_key streaming check! " * 17
    ctx = b"mu-from-sk"

    # With explicit context: from_signing_key matches from_verifying_key across chunk splits
    h_sk = MlDsaMuHasher.from_signing_key(alg_name, sk, ctx=ctx)
    h_sk.update(msg[:13])
    h_sk.update(msg[13:199])
    h_sk.update(msg[199:])
    mu_sk = h_sk.finalize()

    h_vk = MlDsaMuHasher.from_verifying_key(alg_name, pk, ctx=ctx)
    h_vk.update(msg)
    mu_vk = h_vk.finalize()

    assert len(mu_sk) == MlDsaMuHasher.MU_LEN == 64
    assert mu_sk == mu_vk
    sig = dsa.sign_mu_deterministic(sk, mu_sk)
    assert sig == dsa.sign_deterministic(sk, msg, ctx=ctx)
    dsa.verify_mu(pk, mu_vk, sig)

    # With default ctx=None: from_signing_key also matches from_verifying_key
    h_sk_empty = MlDsaMuHasher.from_signing_key(alg_name, sk)
    h_sk_empty.update(msg)
    h_vk_empty = MlDsaMuHasher.from_verifying_key(alg_name, pk)
    h_vk_empty.update(msg)
    assert h_sk_empty.finalize() == h_vk_empty.finalize()

    # Invalid signing key length raises InvalidKeyError
    with pytest.raises(InvalidKeyError):
        MlDsaMuHasher.from_signing_key(alg_name, sk[:-1], ctx=ctx)
    with pytest.raises(InvalidKeyError):
        MlDsaMuHasher.from_signing_key(alg_name, sk + b"\x00", ctx=ctx)

    # The key is checked before the context, including for a full-size invalid key.
    long_ctx = bytes(256)
    for bad in (sk[:-1], b"\xff" * len(sk)):
        with pytest.raises(InvalidKeyError):
            MlDsaMuHasher.from_signing_key(alg_name, bad, ctx=long_ctx)
        with pytest.raises(InvalidKeyError):
            dsa.mu_hasher_from_sk(bad, ctx=long_ctx)
    with pytest.raises(InvalidKeyError):
        MlDsaMuHasher.from_verifying_key(alg_name, pk[:-1], ctx=long_ctx)
    with pytest.raises(QuantAegisError) as caught:
        MlDsaMuHasher.from_signing_key(alg_name, sk, ctx=long_ctx)
    assert type(caught.value) is QuantAegisError

    # Non-ML-DSA and unknown algorithms raise UnsupportedAlgorithmError
    for bad_alg in ("slh-dsa-shake-128f", "mldsa65-ed25519-sha512", "rsa-2048"):
        with pytest.raises(UnsupportedAlgorithmError):
            MlDsaMuHasher.from_signing_key(bad_alg, sk, ctx=ctx)
        with pytest.raises(UnsupportedAlgorithmError):
            MlDsaMuHasher.from_verifying_key(bad_alg, pk, ctx=ctx)


def test_case_insensitive_aliases_preserve_name_and_separator_rules() -> None:
    kem, signatures = KemKeyring(), SignatureKeyring()
    for level in ("512", "768", "1024"):
        assert kem.len_for(f"mL-KeM-{level}") == kem.len_for(f"ML_KEM_{level}") == 0
    assert kem.len_for("XwInG") == kem.len_for("X-Wing") == 0
    for level in ("44", "65", "87"):
        for name in (f"ML_DSA_{level}", f"Ml-DSA-{level}", f"mldsa{level}"):
            assert signatures.len_for(name) == 0
    for level in ("128s", "128f", "192s", "192f", "256s", "256f"):
        for name in (f"SLH_DSA_SHAKE_{level}", f"Slh-DSA-Shake-{level}"):
            assert signatures.len_for(name) == 0
    for name in ("MLDSA65-Ed25519-SHA512", "MlDSA65-Ed25519", "ML_DSA_65_ED25519"):
        assert signatures.len_for(name) == 0
    for bad in ("ML-KEM_512", "XL", "X-Wing ", "x\x00wing", "\u212aEM"):
        with pytest.raises(UnsupportedAlgorithmError) as caught:
            kem.len_for(bad)
        assert str(caught.value) == f"unknown KEM algorithm: {bad}"
    pk, sk = AgileKem.generate_keypair("XwInG", policy="PeRmIsSiVe")
    for policy in ("PERMISSIVE", "Nist_Post_2030", "CRYPTREC_Category3_Plus", "Hybrid_Required"):
        assert AgileKem.inspect_public_key(pk, policy=policy) == "X-Wing"
    for aead in ("AES_256_GCM", "AeS-256-gCm", "Chacha20_Poly1305", "CHACHA20-POLY1305"):
        envelope = Envelope.seal(pk, b"test", aead=aead)
        assert Envelope.open(sk, envelope) == b"test"


def test_envelope_default_kem_selection_and_unknown_aead_error() -> None:
    # Omitting algorithm (None) selects the policy's default KEM (X-Wing) for all policies.
    for policy in (
        SecurityPolicy.PERMISSIVE,
        SecurityPolicy.NIST_POST_2030,
        SecurityPolicy.CRYPTREC_CATEGORY3_PLUS,
        SecurityPolicy.HYBRID_REQUIRED,
    ):
        pk_env, sk_env = Envelope.generate_keypair(None, policy=policy)
        assert AgileKem.inspect_public_key(pk_env, policy=policy) == "X-Wing"

        env = Envelope.seal(pk_env, b"default-kem-and-aead", policy=policy)
        assert Envelope.inspect(env) == ("X-Wing", "AES-256-GCM", XWing.CT_LEN)
        assert Envelope.open(sk_env, env, policy=policy) == b"default-kem-and-aead"

    # Default no-argument calls also select X-Wing under default CRYPTREC Category 3+ policy.
    pk_def, sk_def = Envelope.generate_keypair()
    assert AgileKem.inspect_public_key(pk_def) == "X-Wing"
    pk_agile, _ = AgileKem.generate_keypair()
    assert AgileKem.inspect_public_key(pk_agile) == "X-Wing"

    # Unknown AEAD name raises UnsupportedAlgorithmError
    for bad_aead in ("aes-128-gcm", "xchacha20-poly1305", "unknown-aead", ""):
        with pytest.raises(UnsupportedAlgorithmError):
            Envelope.seal(pk_def, b"plaintext", aead=bad_aead)
    assert Envelope.open(sk_def, Envelope.seal(pk_def, b"ok")) == b"ok"
