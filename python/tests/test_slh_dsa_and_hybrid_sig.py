"""PyO3 tests for FIPS 205 SLH-DSA-SHAKE, RFC 9909 PEM, and Composite MLDSA65-Ed25519-SHA512."""

import hashlib
import pytest
import quantaegis


def test_composite_mldsa65_ed25519_kat_and_and_gate() -> None:
    assert quantaegis.MlDsa65Ed25519.PK_LEN == 1984
    assert quantaegis.MlDsa65Ed25519.SK_LEN == 64
    assert quantaegis.MlDsa65Ed25519.SIG_LEN == 3373

    seed = bytes(range(0x10, 0x30)) + bytes(range(0x50, 0x70))
    pk, sk = quantaegis.MlDsa65Ed25519.from_seed(seed)
    msg = b"IETF LAMPS Composite MLDSA65-Ed25519-SHA512 KAT message"
    ctx = b"hybrid-release-v1"

    sig = quantaegis.MlDsa65Ed25519.sign_deterministic(sk, msg, ctx=ctx)
    assert hashlib.sha3_256(pk).hexdigest() == "a658289d6190d7575a65e90a2f99600a35892eebadc3540ff67f1eba78936dbc"
    assert hashlib.sha3_256(sig).hexdigest() == "7b00df25673fca4c696719ae679d4726bd8c299997a08b9f7c187db858c39123"
    quantaegis.MlDsa65Ed25519.verify(pk, msg, sig, ctx=ctx)

    # Flipping ML-DSA half OR Ed25519 half must both raise QuantAegisError
    bad_pq = bytearray(sig)
    bad_pq[0] ^= 0x01
    with pytest.raises(quantaegis.QuantAegisError):
        quantaegis.MlDsa65Ed25519.verify(pk, msg, bytes(bad_pq), ctx=ctx)

    bad_ed = bytearray(sig)
    bad_ed[-1] ^= 0x01
    with pytest.raises(quantaegis.QuantAegisError):
        quantaegis.MlDsa65Ed25519.verify(pk, msg, bytes(bad_ed), ctx=ctx)


@pytest.mark.parametrize(
    ("cls", "pk_len", "sk_len", "sig_len"),
    [
        (quantaegis.SlhDsaShake128f, 32, 64, 17088),
        (quantaegis.SlhDsaShake192f, 48, 96, 35664),
        (quantaegis.SlhDsaShake256f, 64, 128, 49856),
    ],
)
def test_slh_dsa_fast_variants_roundtrip_and_tamper(cls, pk_len, sk_len, sig_len) -> None:
    assert cls.PK_LEN == pk_len
    assert cls.SK_LEN == sk_len
    assert cls.SIG_LEN == sig_len

    pk, sk = cls.keygen()
    assert len(pk) == pk_len
    assert len(sk) == sk_len
    msg = b"hash-based signature payload"
    ctx = b"firmware-signing"

    sig = cls.sign(sk, msg, ctx=ctx)
    assert len(sig) == sig_len
    cls.verify(pk, msg, sig, ctx=ctx)

    det1 = cls.sign_deterministic(sk, msg, ctx=ctx)
    det2 = cls.sign_deterministic(sk, msg, ctx=ctx)
    assert det1 == det2
    cls.verify(pk, msg, det1, ctx=ctx)

    bad = bytearray(sig)
    bad[100] ^= 0x01
    with pytest.raises(quantaegis.QuantAegisError):
        cls.verify(pk, msg, bytes(bad), ctx=ctx)


def test_rfc9909_slh_dsa_pem_roundtrip_and_policy() -> None:
    pk192, sk192 = quantaegis.SlhDsaShake192f.keygen()
    spki_pem = quantaegis.slh_dsa_public_to_spki_pem("slh-dsa-shake-192f", pk192)
    assert spki_pem.startswith("-----BEGIN PUBLIC KEY-----\n")
    alg, dec_pk = quantaegis.slh_dsa_public_from_spki_pem(spki_pem)
    assert alg == "SLH-DSA-SHAKE-192f"
    assert dec_pk == pk192

    pkcs8_pem = quantaegis.slh_dsa_private_to_pkcs8_pem("slh-dsa-shake-192f", sk192)
    assert pkcs8_pem.startswith("-----BEGIN PRIVATE KEY-----\n")
    sk_alg, dec_sk = quantaegis.slh_dsa_private_from_pkcs8_pem(pkcs8_pem)
    assert sk_alg == "SLH-DSA-SHAKE-192f"
    assert dec_sk == sk192

    # CRYPTREC Category 3+ rejects SLH-DSA-SHAKE-128f PEM import
    pk128, _ = quantaegis.SlhDsaShake128f.keygen()
    pem128 = quantaegis.slh_dsa_public_to_spki_pem("slh-dsa-shake-128f", pk128)
    with pytest.raises(quantaegis.QuantAegisError):
        quantaegis.slh_dsa_public_from_spki_pem(pem128, policy="cryptrec_category3_plus")
    alg128, dec_pk128 = quantaegis.slh_dsa_public_from_spki_pem(pem128, policy="permissive")
    assert alg128 == "SLH-DSA-SHAKE-128f"
    assert dec_pk128 == pk128
