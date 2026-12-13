"""PyO3 tests for FIPS 204 ML-DSA-44 / 65 / 87 and RFC 9881 SPKI/PKCS#8 PEM codecs."""

import hashlib
import pytest
import quantaegis


@pytest.mark.parametrize(
    ("cls", "pk_len", "sk_len", "sig_len", "exp_pk", "exp_sig_empty", "exp_sig_ctx"),
    [
        (
            quantaegis.MlDsa44,
            1312,
            2560,
            2420,
            "373c7bf2cac5bd2a6c35933bab0fa1c951f22247e1333383fcb618822080373f",
            "0a9ebe32e4941b7c114ad449933458b388eb66b83c5338eefe1cff69d51d972a",
            "de0334f57abddbb61aa2442cf206e7e2dbdc276d6503956194ab58a9e110b99d",
        ),
        (
            quantaegis.MlDsa65,
            1952,
            4032,
            3309,
            "1800725067e388d837d911fe4f66101cc1961b1bb755030dc574272cfb00013f",
            "e57315b36bf82ab09b68101ecf56306f2325351837b84f2fd94661d6de23316b",
            "2c78da9914aadde5910bffaf2308f20b7fdfe455ac8b101334a6a04d000fea3e",
        ),
        (
            quantaegis.MlDsa87,
            2592,
            4896,
            4627,
            "e6cf50a9c2fa5234f59949ff61f8161db4d629532127f4aefa8bb10811ecfb1e",
            "61e48263d6dcceeb65b3f52ec64d2067d0df877e8dd3b069f93a95b866663912",
            "216f5ddc104afbe3b2e3f4858e0ff827e00361b9ccf1ac1ee102c18f074250dc",
        ),
    ],
)
def test_ml_dsa_roundtrip_and_go_cross_verified_kats(
    cls, pk_len, sk_len, sig_len, exp_pk, exp_sig_empty, exp_sig_ctx
) -> None:
    assert cls.PK_LEN == pk_len
    assert cls.SK_LEN == sk_len
    assert cls.SIG_LEN == sig_len
    assert cls.SEED_LEN == 32
    assert cls.MAX_CTX_LEN == 255

    # Randomized OS RNG keygen + hedged signing
    pk, sk = cls.keygen()
    assert len(pk) == pk_len
    assert len(sk) == sk_len

    msg = b"Post-Quantum Cryptography FIPS 204 ML-DSA KAT message"
    ctx = b"pqc-rs-phase4-context"
    sig1 = cls.sign(sk, msg, ctx=ctx)
    sig2 = cls.sign(sk, msg, ctx=ctx)
    assert len(sig1) == sig_len
    assert sig1 != sig2
    cls.verify(pk, msg, sig1, ctx=ctx)
    cls.verify(pk, msg, sig2, ctx=ctx)

    # Wrong context or tampered signature raises VerificationError
    with pytest.raises(quantaegis.VerificationError):
        cls.verify(pk, msg, sig1, ctx=b"wrong")
    bad = bytearray(sig1)
    bad[0] ^= 0x01
    with pytest.raises(quantaegis.VerificationError):
        cls.verify(pk, msg, bytes(bad), ctx=ctx)

    # Deterministic KAT cross-verified against Go 1.27.4 crypto/mldsa
    seed = bytes(range(32))
    kat_pk, kat_sk = cls.from_seed(seed)
    kat_sig_empty = cls.sign_deterministic(kat_sk, msg)
    kat_sig_ctx = cls.sign_deterministic(kat_sk, msg, ctx=ctx)
    assert hashlib.sha3_256(kat_pk).hexdigest() == exp_pk
    assert hashlib.sha3_256(kat_sig_empty).hexdigest() == exp_sig_empty
    assert hashlib.sha3_256(kat_sig_ctx).hexdigest() == exp_sig_ctx
    cls.verify(kat_pk, msg, kat_sig_empty)
    cls.verify(kat_pk, msg, kat_sig_ctx, ctx=ctx)


def test_rfc9881_spki_and_pkcs8_pem_roundtrip_and_policy() -> None:
    seed = b"\x5a" * 32

    for alg_arg, alg_name, cls in [
        ("ml-dsa-65", "ML-DSA-65", quantaegis.MlDsa65),
        ("ml-dsa-87", "ML-DSA-87", quantaegis.MlDsa87),
    ]:
        pk, sk = cls.from_seed(seed)
        spki_pem = quantaegis.ml_dsa_public_to_spki_pem(alg_arg, pk)
        assert spki_pem.startswith("-----BEGIN PUBLIC KEY-----\n")
        dec_alg, dec_pk = quantaegis.ml_dsa_public_from_spki_pem(spki_pem)
        assert dec_alg == alg_name
        assert dec_pk == pk

        pkcs8_pem = quantaegis.ml_dsa_seed_to_pkcs8_pem(alg_arg, seed)
        assert pkcs8_pem.startswith("-----BEGIN PRIVATE KEY-----\n")
        sk_alg, dec_sk = quantaegis.ml_dsa_private_from_pkcs8_pem(pkcs8_pem)
        assert sk_alg == alg_name
        assert dec_sk == sk

    # CRYPTREC Category 3+ policy rejects ML-DSA-44 PEM import, while permissive allows it
    pk44, _ = quantaegis.MlDsa44.from_seed(seed)
    pem44 = quantaegis.ml_dsa_public_to_spki_pem("ml-dsa-44", pk44)
    with pytest.raises(quantaegis.PolicyViolationError):
        quantaegis.ml_dsa_public_from_spki_pem(pem44, policy="cryptrec_category3_plus")
    alg44, dec_pk44 = quantaegis.ml_dsa_public_from_spki_pem(pem44, policy="permissive")
    assert alg44 == "ML-DSA-44"
    assert dec_pk44 == pk44
