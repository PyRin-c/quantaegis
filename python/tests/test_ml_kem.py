"""Test suite for the PyO3 + maturin Python bindings (package `quantaegis`)."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import sys
import sysconfig
import pytest

import quantaegis
from quantaegis import (
    InvalidCiphertextError,
    InvalidKeyError,
    MlDsa65,
    MlDsa87,
    MlKem512,
    MlKem768,
    MlKem1024,
    XWing,
    hazmat,
)


@pytest.mark.parametrize(
    ("kem", "ek_len", "dk_len", "ct_len"),
    [
        (MlKem512, 800, 1632, 768),
        (MlKem768, 1184, 2400, 1088),
        (MlKem1024, 1568, 3168, 1568),
    ],
)
def test_ml_kem_os_rng_roundtrip(kem, ek_len: int, dk_len: int, ct_len: int) -> None:
    assert kem.EK_LEN == ek_len
    assert kem.DK_LEN == dk_len
    assert kem.CT_LEN == ct_len
    assert kem.SHARED_SECRET_LEN == 32
    assert kem.SEED_LEN == 32

    ek, dk = kem.keygen()
    assert len(ek) == ek_len
    assert len(dk) == dk_len

    kem.validate_ek(ek)
    kem.validate_dk(dk)

    ct, ss_enc = kem.encaps(ek)
    assert len(ct) == ct_len
    assert len(ss_enc) == 32

    ss_dec = kem.decaps(dk, ct)
    assert ss_dec == ss_enc


def test_ml_kem_implicit_rejection_matches_fips_203() -> None:
    d = b"\x11" * 32
    z = b"\x22" * 32
    m = b"\x33" * 32

    ek, dk = hazmat.MlKem768.keygen_derand(d, z)
    ct, ss_valid = hazmat.MlKem768.encaps_derand(ek, m)
    assert MlKem768.decaps(dk, ct) == ss_valid

    # Flip 1 bit in ciphertext -> constant-time implicit rejection SHAKE256(z || ct, 32)
    tampered = bytearray(ct)
    tampered[0] ^= 0x01
    tampered_bytes = bytes(tampered)

    ss_rej = MlKem768.decaps(dk, tampered_bytes)
    assert ss_rej != ss_valid
    assert ss_rej == hashlib.shake_256(z + tampered_bytes).digest(32)


def test_ml_kem_validation_errors_raise_quantaegis_error() -> None:
    ek, dk = MlKem768.keygen()

    # Invalid length
    with pytest.raises(InvalidKeyError):
        MlKem768.validate_ek(ek[:16])
    with pytest.raises(InvalidKeyError):
        MlKem768.validate_dk(dk[:16])
    with pytest.raises(InvalidCiphertextError):
        MlKem768.decaps(dk, b"\x00" * 10)
    with pytest.raises(InvalidKeyError):
        hazmat.MlKem768.keygen_derand(b"\x00" * 16, b"\x00" * 32)

    # FIPS 203 Section 7.2 modulus check: coefficient 0 = 3329 (0x0D01)
    bad_ek = bytearray(ek)
    bad_ek[0] = 0x01
    bad_ek[1] = (bad_ek[1] & 0xF0) | 0x0D
    with pytest.raises(InvalidKeyError):
        MlKem768.validate_ek(bytes(bad_ek))
    with pytest.raises(InvalidKeyError):
        MlKem768.encaps(bytes(bad_ek))

    # FIPS 203 Section 7.3 hash check: corrupt stored H(ek) inside dk
    bad_dk = bytearray(dk)
    h_offset = 384 * 3 + MlKem768.EK_LEN
    bad_dk[h_offset] ^= 0x80
    with pytest.raises(InvalidKeyError):
        MlKem768.validate_dk(bytes(bad_dk))


@pytest.mark.parametrize(
    ("kem", "hazmat_kem", "expected_hex"),
    [
        (MlKem512, hazmat.MlKem512, "86b1b4703b8ffef6f7f3290c6dbce4ad954498a0673ded401a94828e8c519a59"),
        # Exact match with Go 1.27.4 stdlib crypto/mlkem/mlkem_test.go (n = 100)
        (MlKem768, hazmat.MlKem768, "1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415"),
        # Cross-verified against Go 1.27.4 stdlib crypto/mlkem (n = 100)
        (MlKem1024, hazmat.MlKem1024, "800018fec3e2723f73f1d657fe239b4d5d8782efaade297e8cd448e54cc2ac00"),
    ],
)
def test_fips_203_accumulated_100_via_python(kem, hazmat_kem, expected_hex: str) -> None:
    iterations = 100
    per_iter = 32 + 32 + 32 + kem.CT_LEN
    stream = hashlib.shake_128(b"").digest(iterations * per_iter)
    pos = 0
    acc = hashlib.shake_128()

    for _ in range(iterations):
        d = stream[pos : pos + 32]
        pos += 32
        z = stream[pos : pos + 32]
        pos += 32
        ek, dk = hazmat_kem.keygen_derand(d, z)
        acc.update(ek)

        m = stream[pos : pos + 32]
        pos += 32
        ct, k = hazmat_kem.encaps_derand(ek, m)
        acc.update(ct)
        acc.update(k)
        assert kem.decaps(dk, ct) == k

        ct1 = stream[pos : pos + kem.CT_LEN]
        pos += kem.CT_LEN
        k1 = kem.decaps(dk, ct1)
        acc.update(k1)

    assert acc.hexdigest(32) == expected_hex


def test_fips_202_sha3_and_shake_match_hashlib() -> None:
    for msg in [b"", b"abc", bytes([0xA3]) * 200]:
        assert quantaegis.sha3_256(msg) == hashlib.sha3_256(msg).digest()
        assert quantaegis.sha3_512(msg) == hashlib.sha3_512(msg).digest()
        assert quantaegis.shake128(msg, 200) == hashlib.shake_128(msg).digest(200)
        assert quantaegis.shake256(msg, 200) == hashlib.shake_256(msg).digest(200)


def test_multithreaded_gil_release_and_free_threading() -> None:
    # On free-threaded CPython (3.13t / 3.14t / 3.15t), importing `quantaegis`
    # must NOT re-enable the GIL (PyO3 `#[pymodule(gil_used = false)]`).
    if sysconfig.get_config_var("Py_GIL_DISABLED") == 1:
        is_gil_enabled = getattr(sys, "_is_gil_enabled", None)
        assert callable(is_gil_enabled)
        assert is_gil_enabled() is False

    def worker(idx: int) -> bool:
        ek, dk = MlKem768.keygen()
        ct, ss1 = MlKem768.encaps(ek)
        if MlKem768.decaps(dk, ct) != ss1:
            return False

        x_ek, x_dk = XWing.keygen()
        x_ct, x_ss1 = XWing.encaps(x_ek)
        if XWing.decaps(x_dk, x_ct) != x_ss1:
            return False

        pk, sk = MlDsa65.keygen()
        msg = f"thread-worker-{idx}".encode()
        sig = MlDsa65.sign(sk, msg, ctx=b"mt")
        MlDsa65.verify(pk, msg, sig, ctx=b"mt")

        # Also exercise the largest ML-DSA-87 parameter set on worker threads
        # (guards against stack overflow on 128 KiB musl/Alpine thread stacks).
        pk87, sk87 = MlDsa87.keygen()
        sig87 = MlDsa87.sign(sk87, msg, ctx=b"mt87")
        MlDsa87.verify(pk87, msg, sig87, ctx=b"mt87")
        return True

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(worker, range(24)))
    assert all(results)
