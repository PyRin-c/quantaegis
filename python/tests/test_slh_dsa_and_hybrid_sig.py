"""PyO3 tests for FIPS 205 SLH-DSA-SHAKE, RFC 9909 PEM, and Composite MLDSA65-Ed25519-SHA512."""

from base64 import b64decode
from collections import Counter
import hashlib
import pytest
import quantaegis
from vector_files import vector_blocks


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

    # Flipping ML-DSA half OR Ed25519 half must both raise VerificationError
    bad_pq = bytearray(sig)
    bad_pq[0] ^= 0x01
    with pytest.raises(quantaegis.VerificationError):
        quantaegis.MlDsa65Ed25519.verify(pk, msg, bytes(bad_pq), ctx=ctx)

    bad_ed = bytearray(sig)
    bad_ed[-1] ^= 0x01
    with pytest.raises(quantaegis.VerificationError):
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
    with pytest.raises(quantaegis.VerificationError):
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
    with pytest.raises(quantaegis.PolicyViolationError):
        quantaegis.slh_dsa_public_from_spki_pem(pem128, policy="cryptrec_category3_plus")
    alg128, dec_pk128 = quantaegis.slh_dsa_public_from_spki_pem(pem128, policy="permissive")
    assert alg128 == "SLH-DSA-SHAKE-128f"
    assert dec_pk128 == pk128


def test_slh_dsa_small_variants_acvp_verify_and_tamper() -> None:
    variants = {
        "SLH-DSA-SHAKE-128s": (quantaegis.SlhDsaShake128s, 32, 64, 7856, "permissive"),
        "SLH-DSA-SHAKE-192s": (quantaegis.SlhDsaShake192s, 48, 96, 16224, "cryptrec_category3_plus"),
        "SLH-DSA-SHAKE-256s": (quantaegis.SlhDsaShake256s, 64, 128, 29792, "cryptrec_category3_plus"),
    }
    for cls, pk_len, sk_len, sig_len, _ in variants.values():
        assert cls.PK_LEN == pk_len
        assert cls.SK_LEN == sk_len
        assert cls.SIG_LEN == sig_len
        assert cls.MAX_CTX_LEN == 255

    counts: Counter[tuple[str, bool]] = Counter()
    for case in vector_blocks("acvp_fips205_slhdsa_sigver_small.txt"):
        if case["iface"] != "external":
            continue
        param = case["param"]
        cls, pk_len, _sk_len, sig_len, policy = variants[param]
        pk, msg, ctx, sig = (b64decode(case[k], validate=True) for k in ("pk", "msg", "ctx", "sig"))
        assert len(pk) == pk_len

        if case["passed"] == "1":
            assert len(sig) == sig_len
            cls.verify(pk, msg, sig, ctx=ctx)

            # 1-bit tamper rejection via direct primitive API
            tampered = bytearray(sig)
            tampered[0] ^= 0x01
            with pytest.raises(quantaegis.VerificationError):
                cls.verify(pk, msg, bytes(tampered), ctx=ctx)

            # AgileSignature raw wrapping + verification roundtrip
            vk_wire = quantaegis.AgileSignature.verifying_from_raw(param, pk, policy=policy)
            sig_wire = quantaegis.AgileSignature.signature_from_raw(param, sig, policy=policy)
            assert quantaegis.AgileSignature.inspect_verifying_key(vk_wire) == param
            assert quantaegis.AgileSignature.inspect_signature(sig_wire) == param
            assert quantaegis.AgileSignature.verifying_to_raw(vk_wire, policy=policy) == pk
            assert quantaegis.AgileSignature.signature_to_raw(sig_wire, policy=policy) == sig
            quantaegis.AgileSignature.verify(vk_wire, msg, sig_wire, ctx=ctx, policy=policy)

            bad_sig_wire = quantaegis.AgileSignature.signature_from_raw(
                param, bytes(tampered), policy=policy
            )
            with pytest.raises(quantaegis.VerificationError):
                quantaegis.AgileSignature.verify(vk_wire, msg, bad_sig_wire, ctx=ctx, policy=policy)

            counts[param, True] += 1
        else:
            with pytest.raises(quantaegis.VerificationError):
                cls.verify(pk, msg, sig, ctx=ctx)
            counts[param, False] += 1

    for param in variants:
        assert counts[param, True] == 2
        assert counts[param, False] == 12


@pytest.mark.parametrize(
    ("alg_arg", "canonical", "pk_len", "sk_len", "allowed_in_cryptrec"),
    [
        ("slh-dsa-shake-128s", "SLH-DSA-SHAKE-128s", 32, 64, False),
        ("slh-dsa-shake-192s", "SLH-DSA-SHAKE-192s", 48, 96, True),
        ("slh-dsa-shake-256s", "SLH-DSA-SHAKE-256s", 64, 128, True),
    ],
)
def test_slh_dsa_small_variants_from_raw_rfc9909_and_policy(
    alg_arg: str,
    canonical: str,
    pk_len: int,
    sk_len: int,
    allowed_in_cryptrec: bool,
) -> None:
    # Construct deterministic raw keys matching 2n-byte pk and 4n-byte (SK.seed || SK.prf || pk)
    # so key framing and RFC 9909 PEM/DER roundtrips execute in sub-millisecond time.
    raw_pk = bytes((i * 7 + 3) & 0xFF for i in range(pk_len))
    raw_sk = bytes((i * 11 + 5) & 0xFF for i in range(sk_len - pk_len)) + raw_pk

    # AgileSignature from_raw / to_raw roundtrip under permissive policy
    vk_wire = quantaegis.AgileSignature.verifying_from_raw(alg_arg, raw_pk, policy="permissive")
    sk_wire = quantaegis.AgileSignature.signing_from_raw(alg_arg, raw_sk, policy="permissive")
    assert quantaegis.AgileSignature.verifying_to_raw(vk_wire, policy="permissive") == raw_pk
    assert quantaegis.AgileSignature.signing_to_raw(sk_wire, policy="permissive") == raw_sk

    # Invalid raw key lengths raise InvalidKeyError
    with pytest.raises(quantaegis.InvalidKeyError):
        quantaegis.AgileSignature.verifying_from_raw(alg_arg, raw_pk[:-1], policy="permissive")
    with pytest.raises(quantaegis.InvalidKeyError):
        quantaegis.AgileSignature.signing_from_raw(alg_arg, raw_sk[:-1], policy="permissive")

    # RFC 9909 SPKI PEM & DER roundtrip
    spki_pem = quantaegis.slh_dsa_public_to_spki_pem(alg_arg, raw_pk)
    assert spki_pem.startswith("-----BEGIN PUBLIC KEY-----\n")
    assert quantaegis.slh_dsa_public_from_spki_pem(spki_pem, policy="permissive") == (
        canonical,
        raw_pk,
    )

    spki_der = quantaegis.slh_dsa_public_to_spki_der(alg_arg, raw_pk)
    assert quantaegis.slh_dsa_public_from_spki_der(spki_der, policy="permissive") == (
        canonical,
        raw_pk,
    )

    # RFC 9909 PKCS#8 PEM & DER roundtrip
    pkcs8_pem = quantaegis.slh_dsa_private_to_pkcs8_pem(alg_arg, raw_sk)
    assert pkcs8_pem.startswith("-----BEGIN PRIVATE KEY-----\n")
    assert quantaegis.slh_dsa_private_from_pkcs8_pem(pkcs8_pem, policy="permissive") == (
        canonical,
        raw_sk,
    )

    pkcs8_der = quantaegis.slh_dsa_private_to_pkcs8_der(alg_arg, raw_sk)
    assert quantaegis.slh_dsa_private_from_pkcs8_der(pkcs8_der, policy="permissive") == (
        canonical,
        raw_sk,
    )

    # Policy enforcement: 128s is rejected under CRYPTREC Category 3+; 192s/256s are allowed.
    if allowed_in_cryptrec:
        assert quantaegis.slh_dsa_public_from_spki_pem(spki_pem) == (canonical, raw_pk)
        assert quantaegis.slh_dsa_public_from_spki_der(spki_der) == (canonical, raw_pk)
        assert quantaegis.slh_dsa_private_from_pkcs8_pem(pkcs8_pem) == (canonical, raw_sk)
        assert quantaegis.slh_dsa_private_from_pkcs8_der(pkcs8_der) == (canonical, raw_sk)
        assert quantaegis.AgileSignature.verifying_to_raw(vk_wire) == raw_pk
        assert quantaegis.AgileSignature.signing_to_raw(sk_wire) == raw_sk
    else:
        with pytest.raises(quantaegis.PolicyViolationError):
            quantaegis.slh_dsa_public_from_spki_pem(spki_pem, policy="cryptrec_category3_plus")
        with pytest.raises(quantaegis.PolicyViolationError):
            quantaegis.slh_dsa_public_from_spki_der(spki_der, policy="cryptrec_category3_plus")
        with pytest.raises(quantaegis.PolicyViolationError):
            quantaegis.slh_dsa_private_from_pkcs8_pem(pkcs8_pem, policy="cryptrec_category3_plus")
        with pytest.raises(quantaegis.PolicyViolationError):
            quantaegis.slh_dsa_private_from_pkcs8_der(pkcs8_der, policy="cryptrec_category3_plus")
        with pytest.raises(quantaegis.PolicyViolationError):
            quantaegis.AgileSignature.verifying_from_raw(
                alg_arg, raw_pk, policy="cryptrec_category3_plus"
            )
        with pytest.raises(quantaegis.PolicyViolationError):
            quantaegis.AgileSignature.signing_from_raw(
                alg_arg, raw_sk, policy="cryptrec_category3_plus"
            )

    # Pure SLH-DSA variants are always rejected under hybrid_required
    with pytest.raises(quantaegis.PolicyViolationError):
        quantaegis.slh_dsa_public_from_spki_der(spki_der, policy="hybrid_required")
    with pytest.raises(quantaegis.PolicyViolationError):
        quantaegis.AgileSignature.verifying_from_raw(alg_arg, raw_pk, policy="hybrid_required")
