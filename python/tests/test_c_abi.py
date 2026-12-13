"""End-to-end verification of the compiled C ABI shared library (`quantaegis-ffi`) and `include/quantaegis.h`.

Uses `cffi` to parse the declarations directly from `crates/quantaegis-ffi/include/quantaegis.h` and invoke
exported C functions in the built shared runtime library, including cross-interop with PyO3 `quantaegis`.
"""

from base64 import b64decode
from collections import Counter
import hashlib
import os
from pathlib import Path
import re
import sys

import pytest

import quantaegis
from vector_files import vector_blocks

_REQUIRE_C_ABI = os.environ.get("QUANTAEGIS_REQUIRE_C_ABI", "").strip().lower() in {
    "1",
    "true",
    "yes",
}
_REQUIRED_C_ABI_PROFILE = os.environ.get("QUANTAEGIS_C_ABI_PROFILE", "").strip().lower()

# `cffi` is a dev-only dependency. Skip this module instead of failing collection when it is
# absent, so `pytest -k "not test_c_abi"` still works in wheel/sdist smoke-test environments.
# In CI (`QUANTAEGIS_REQUIRE_C_ABI=1`), missing `cffi` or shared library is a hard failure.
if _REQUIRE_C_ABI:
    from cffi import FFI
else:
    FFI = pytest.importorskip("cffi").FFI

REPO_ROOT = Path(__file__).resolve().parents[2]

QUANTAEGIS_ERR_INVALID_LENGTH = -2
QUANTAEGIS_ERR_BUFFER_OVERLAP = -10
HEADER_PATH = REPO_ROOT / "crates" / "quantaegis-ffi" / "include" / "quantaegis.h"


def _find_shared_lib() -> Path:
    if sys.platform == "win32":
        lib_name = "quantaegis_ffi.dll"
    elif sys.platform == "darwin":
        lib_name = "libquantaegis_ffi.dylib"
    else:
        lib_name = "libquantaegis_ffi.so"

    if _REQUIRED_C_ABI_PROFILE:
        if _REQUIRED_C_ABI_PROFILE not in {"release", "debug"}:
            pytest.fail(
                f"Unsupported QUANTAEGIS_C_ABI_PROFILE={_REQUIRED_C_ABI_PROFILE!r}; "
                "expected 'release' or 'debug'"
            )
        profiles: tuple[str, ...] = (_REQUIRED_C_ABI_PROFILE,)
    else:
        profiles = ("release", "debug")

    for profile in profiles:
        candidate = REPO_ROOT / "target" / profile / lib_name
        if candidate.exists():
            return candidate
    searched = ",".join(profiles)
    msg = f"Compiled C ABI runtime `{lib_name}` not found in target/{{{searched}}}"
    if _REQUIRE_C_ABI or _REQUIRED_C_ABI_PROFILE:
        pytest.fail(msg)
    pytest.skip(msg)


def _header_to_cdef(header_text: str, *, include_hazmat: bool = True) -> str:
    """Strips preprocessor directives and C++ extern guards so cffi can parse `quantaegis.h` verbatim.

    Honors `#ifdef QUANTAEGIS_HAZMAT` / `#endif` blocks so tests can verify both the default
    safe-only header surface and the opt-in hazmat surface.
    """
    # Remove block comments
    cleaned = re.sub(r"/\*.*?\*/", "", header_text, flags=re.DOTALL)
    lines: list[str] = []
    skip_extern_close = False
    hazmat_depth = 0
    for raw_line in cleaned.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("#ifdef QUANTAEGIS_HAZMAT"):
            hazmat_depth += 1
            continue
        if line.startswith("#endif") and hazmat_depth > 0:
            hazmat_depth -= 1
            continue
        if line.startswith("#"):
            continue
        if hazmat_depth > 0 and not include_hazmat:
            continue
        if line == 'extern "C" {':
            skip_extern_close = True
            continue
        if skip_extern_close and line == "}":
            skip_extern_close = False
            continue
        lines.append(line)
    assert hazmat_depth == 0, "unbalanced #ifdef QUANTAEGIS_HAZMAT in quantaegis.h"
    return "\n".join(lines)


def test_c_abi_header_gates_derand_behind_quant_aegis_hazmat() -> None:
    header_text = HEADER_PATH.read_text(encoding="utf-8")
    safe_cdef = _header_to_cdef(header_text, include_hazmat=False)
    hazmat_cdef = _header_to_cdef(header_text, include_hazmat=True)
    for fn_name in (
        "quantaegis_ml_kem_512_keygen_derand",
        "quantaegis_ml_kem_512_encaps_derand",
        "quantaegis_ml_kem_768_keygen_derand",
        "quantaegis_ml_kem_768_encaps_derand",
        "quantaegis_ml_kem_1024_keygen_derand",
        "quantaegis_ml_kem_1024_encaps_derand",
        "quantaegis_xwing_keygen_derand",
        "quantaegis_xwing_encaps_derand",
    ):
        assert fn_name not in safe_cdef, f"{fn_name} leaked into default quantaegis.h surface"
        assert fn_name in hazmat_cdef, f"{fn_name} missing under QUANTAEGIS_HAZMAT"
    # Verify safe-only header parses cleanly with cffi
    safe_ffi = FFI()
    safe_ffi.cdef(safe_cdef)


@pytest.fixture(scope="module")
def c_runtime():
    lib_path = _find_shared_lib()
    ffi = FFI()
    cdef = _header_to_cdef(HEADER_PATH.read_text(encoding="utf-8"))
    ffi.cdef(cdef)
    lib = ffi.dlopen(str(lib_path))
    return ffi, lib


def test_c_abi_metadata_and_zeroize(c_runtime) -> None:
    ffi, lib = c_runtime
    assert lib.quantaegis_abi_version() == 1
    version = ffi.string(lib.quantaegis_version_string()).decode("utf-8")
    assert version.startswith("0.3.0")

    expected_messages = {
        0: b"ok",
        -1: b"null pointer argument",
        -2: b"invalid buffer length",
        -3: b"invalid encapsulation key",
        -4: b"invalid decapsulation key",
        -5: b"invalid ciphertext",
        -6: b"OS CSPRNG failure",
        -7: b"invalid verifying key",
        -8: b"invalid signing key",
        -9: b"invalid signature",
        QUANTAEGIS_ERR_BUFFER_OVERLAP: b"overlapping input/output buffers",
        -99: b"internal error",
    }
    for code, expected in expected_messages.items():
        msg_ptr = lib.quantaegis_status_message(code)
        assert msg_ptr != ffi.NULL
        assert ffi.string(msg_ptr) == expected

    for unknown in (-999, 1, -11):
        msg_ptr = lib.quantaegis_status_message(unknown)
        assert msg_ptr != ffi.NULL
        assert ffi.string(msg_ptr) == b"unknown status code"

    # NULL and zero-length zeroize calls are safe no-ops
    lib.quantaegis_zeroize(ffi.NULL, 0)
    lib.quantaegis_zeroize(ffi.NULL, 32)

    buf = ffi.new("uint8_t[32]", b"\xaa" * 32)
    lib.quantaegis_zeroize(buf, 0)
    assert bytes(ffi.buffer(buf, 32)) == b"\xaa" * 32
    lib.quantaegis_zeroize(buf, 32)
    assert bytes(ffi.buffer(buf, 32)) == b"\x00" * 32


def test_c_abi_fips_202_sha3_and_shake(c_runtime) -> None:
    ffi, lib = c_runtime
    msg = bytes([0xA3]) * 200

    out32 = ffi.new("uint8_t[32]")
    assert lib.quantaegis_sha3_256(msg, len(msg), out32, 32) == 0
    assert bytes(ffi.buffer(out32, 32)) == hashlib.sha3_256(msg).digest()

    out64 = ffi.new("uint8_t[64]")
    assert lib.quantaegis_sha3_512(msg, len(msg), out64, 64) == 0
    assert bytes(ffi.buffer(out64, 64)) == hashlib.sha3_512(msg).digest()

    out200 = ffi.new("uint8_t[200]")
    assert lib.quantaegis_shake128(msg, len(msg), out200, 200) == 0
    assert bytes(ffi.buffer(out200, 200)) == hashlib.shake_128(msg).digest(200)

    assert lib.quantaegis_shake256(msg, len(msg), out200, 200) == 0
    assert bytes(ffi.buffer(out200, 200)) == hashlib.shake_256(msg).digest(200)

    # Empty input with NULL pointer is accepted
    assert lib.quantaegis_sha3_256(ffi.NULL, 0, out32, 32) == 0
    assert bytes(ffi.buffer(out32, 32)) == hashlib.sha3_256(b"").digest()


def test_c_abi_sha3_and_shake_allow_overlapping_buffers(c_runtime) -> None:
    ffi, lib = c_runtime
    msg = bytes(range(200))

    def run(call) -> bytes:
        buf = ffi.new("uint8_t[200]", msg)
        assert call(buf) == 0
        return bytes(ffi.buffer(buf, 200))

    # Fully in place: `quantaegis_sha3_256(buf, 32, buf, 32)` replaces the input with its digest.
    out = run(lambda b: lib.quantaegis_sha3_256(b, 32, b, 32))
    assert out[:32] == hashlib.sha3_256(msg[:32]).digest()
    out = run(lambda b: lib.quantaegis_sha3_512(b, 64, b, 64))
    assert out[:64] == hashlib.sha3_512(msg[:64]).digest()

    # Same start with a longer input, and a partial overlap inside the input.
    out = run(lambda b: lib.quantaegis_sha3_256(b, 200, b, 32))
    assert out[:32] == hashlib.sha3_256(msg).digest()
    assert out[32:] == msg[32:]
    out = run(lambda b: lib.quantaegis_sha3_512(b, 200, b + 100, 64))
    assert out[100:164] == hashlib.sha3_512(msg).digest()

    # SHAKE output longer than the input it overwrites, and a partial overlap.
    out = run(lambda b: lib.quantaegis_shake128(b, 50, b, 200))
    assert out == hashlib.shake_128(msg[:50]).digest(200)
    out = run(lambda b: lib.quantaegis_shake256(b + 100, 100, b + 50, 150))
    assert out[50:] == hashlib.shake_256(msg[100:]).digest(150)


def test_c_abi_rejects_overlapping_kem_and_signature_buffers(c_runtime) -> None:
    ffi, lib = c_runtime
    ek_len, dk_len, ct_len = 1184, 2400, 1088
    buf = ffi.new(f"uint8_t[{ek_len + dk_len + ct_len + 64}]")
    ek, ct = buf, buf + ek_len
    ss_enc, ss_dec = ct + ct_len, ct + ct_len + 32
    dk = ffi.new(f"uint8_t[{dk_len}]")
    ss = ffi.new("uint8_t[32]")

    # ML-KEM-768: keygen outputs overlapping each other.
    assert lib.quantaegis_ml_kem_768_keygen(ek, ek_len, ek + 1, dk_len) == QUANTAEGIS_ERR_BUFFER_OVERLAP
    assert lib.quantaegis_ml_kem_768_keygen(ek, ek_len, dk, dk_len) == 0
    # Encaps: ct_out identical to / partially overlapping ek, and ss_out inside ct_out.
    assert lib.quantaegis_ml_kem_768_encaps(ek, ek_len, ek, ct_len, ss, 32) == QUANTAEGIS_ERR_BUFFER_OVERLAP
    assert (
        lib.quantaegis_ml_kem_768_encaps(ek, ek_len, ek + ek_len - 1, ct_len, ss, 32)
        == QUANTAEGIS_ERR_BUFFER_OVERLAP
    )
    assert lib.quantaegis_ml_kem_768_encaps(ek, ek_len, ct, ct_len, ct + 8, 32) == QUANTAEGIS_ERR_BUFFER_OVERLAP
    # Adjacent, non-overlapping buffers (`ek | ct | ss_enc | ss_dec`) work end to end.
    assert lib.quantaegis_ml_kem_768_encaps(ek, ek_len, ct, ct_len, ss_enc, 32) == 0
    assert lib.quantaegis_ml_kem_768_decaps(dk, dk_len, ct, ct_len, ct, 32) == QUANTAEGIS_ERR_BUFFER_OVERLAP
    assert lib.quantaegis_ml_kem_768_decaps(dk, dk_len, ct, ct_len, ss_dec, 32) == 0
    assert bytes(ffi.buffer(ss_enc, 32)) == bytes(ffi.buffer(ss_dec, 32))

    # Signatures: msg overlapping sig_out (in-place signing) is rejected before any work is done.
    for name, pk_len, sk_len, sig_len in (
        ("ml_dsa_65", 1952, 4032, 3309),
        ("mldsa65_ed25519", 1984, 64, 3373),
        ("slh_dsa_shake_128f", 32, 64, 17088),
    ):
        keygen = getattr(lib, f"quantaegis_{name}_keygen")
        sign = getattr(lib, f"quantaegis_{name}_sign")
        sign_det = getattr(lib, f"quantaegis_{name}_sign_deterministic")
        pk = ffi.new(f"uint8_t[{pk_len}]")
        sk = ffi.new(f"uint8_t[{sk_len}]")
        sig = ffi.new(f"uint8_t[{sig_len}]")
        assert keygen(pk, pk_len, sk, sk_len) == 0
        for f in (sign, sign_det):
            assert f(sk, sk_len, sig, 64, ffi.NULL, 0, sig, sig_len) == QUANTAEGIS_ERR_BUFFER_OVERLAP
            assert f(sk, sk_len, sig + sig_len - 1, 1, ffi.NULL, 0, sig, sig_len) == QUANTAEGIS_ERR_BUFFER_OVERLAP
            assert f(sk, sk_len, ffi.NULL, 0, sig + 8, 8, sig, sig_len) == QUANTAEGIS_ERR_BUFFER_OVERLAP


def test_c_abi_rejects_lengths_above_ptrdiff_max(c_runtime) -> None:
    ffi, lib = c_runtime
    size_max = int(ffi.cast("size_t", -1))
    ek = ffi.new("uint8_t[1184]")
    dk = ffi.new("uint8_t[2400]")
    sk = ffi.new("uint8_t[4032]")
    sig = ffi.new("uint8_t[3309]")
    msg = ffi.new("uint8_t[32]")
    out = ffi.new("uint8_t[64]", b"\xaa" * 64)

    # `(size_t)-1` (e.g. from a signed/unsigned mix-up) and PTRDIFF_MAX + 1 are rejected up front.
    for huge in (size_max, size_max // 2 + 1):
        assert lib.quantaegis_ml_kem_768_validate_ek(ek, huge) == QUANTAEGIS_ERR_INVALID_LENGTH
        assert lib.quantaegis_sha3_256(msg, huge, out, 32) == QUANTAEGIS_ERR_INVALID_LENGTH
        assert lib.quantaegis_shake256(msg, 32, out, huge) == QUANTAEGIS_ERR_INVALID_LENGTH
        assert (
            lib.quantaegis_ml_dsa_65_sign(sk, 4032, msg, huge, ffi.NULL, 0, sig, 3309)
            == QUANTAEGIS_ERR_INVALID_LENGTH
        )
        assert (
            lib.quantaegis_ml_kem_768_keygen_derand(msg, huge, msg, 32, ek, 1184, dk, 2400)
            == QUANTAEGIS_ERR_INVALID_LENGTH
        )
        lib.quantaegis_zeroize(out, huge)  # no-op instead of undefined behavior
    assert bytes(ffi.buffer(out, 64)) == b"\xaa" * 64


@pytest.mark.parametrize(
    ("variant", "ek_len", "dk_len", "ct_len"),
    [
        ("512", 800, 1632, 768),
        ("768", 1184, 2400, 1088),
        ("1024", 1568, 3168, 1568),
    ],
)
def test_c_abi_ml_kem_roundtrip_and_guards(
    c_runtime, variant: str, ek_len: int, dk_len: int, ct_len: int
) -> None:
    ffi, lib = c_runtime
    keygen = getattr(lib, f"quantaegis_ml_kem_{variant}_keygen")
    encaps = getattr(lib, f"quantaegis_ml_kem_{variant}_encaps")
    decaps = getattr(lib, f"quantaegis_ml_kem_{variant}_decaps")
    validate_ek = getattr(lib, f"quantaegis_ml_kem_{variant}_validate_ek")
    validate_dk = getattr(lib, f"quantaegis_ml_kem_{variant}_validate_dk")

    ek = ffi.new(f"uint8_t[{ek_len}]")
    dk = ffi.new(f"uint8_t[{dk_len}]")
    ct = ffi.new(f"uint8_t[{ct_len}]")
    ss1 = ffi.new("uint8_t[32]")
    ss2 = ffi.new("uint8_t[32]")

    assert keygen(ek, ek_len, dk, dk_len) == 0
    assert validate_ek(ek, ek_len) == 0
    assert validate_dk(dk, dk_len) == 0
    assert encaps(ek, ek_len, ct, ct_len, ss1, 32) == 0
    assert decaps(dk, dk_len, ct, ct_len, ss2, 32) == 0
    assert bytes(ffi.buffer(ss1, 32)) == bytes(ffi.buffer(ss2, 32))

    # Null pointer & length guards
    assert keygen(ffi.NULL, ek_len, dk, dk_len) == -1
    assert validate_ek(ek, 10) == -2

    # Modulus check failure (-3)
    bad_ek = bytearray(bytes(ffi.buffer(ek, ek_len)))
    bad_ek[0] = 0x01
    bad_ek[1] = (bad_ek[1] & 0xF0) | 0x0D
    assert validate_ek(bytes(bad_ek), ek_len) == -3

    # FIPS 203 Section 7.3 H(ek) hash check failure (-4): H(ek) sits at dk[dk_len - 64 : dk_len - 32]
    bad_dk = bytearray(bytes(ffi.buffer(dk, dk_len)))
    bad_dk[dk_len - 64] ^= 0x80
    assert validate_dk(bytes(bad_dk), dk_len) == -4
    assert decaps(bytes(bad_dk), dk_len, ct, ct_len, ss2, 32) == -4


def test_c_abi_and_pyo3_cross_interop_and_100_cycle_vector(c_runtime) -> None:
    ffi, lib = c_runtime

    # Cross-interop: keygen in C ABI DLL -> encaps in PyO3 -> decaps in C ABI DLL
    ek = ffi.new("uint8_t[1184]")
    dk = ffi.new("uint8_t[2400]")
    assert lib.quantaegis_ml_kem_768_keygen(ek, 1184, dk, 2400) == 0

    ct_py, ss_py = quantaegis.MlKem768.encaps(bytes(ffi.buffer(ek, 1184)))
    ss_c = ffi.new("uint8_t[32]")
    assert lib.quantaegis_ml_kem_768_decaps(dk, 2400, ct_py, len(ct_py), ss_c, 32) == 0
    assert bytes(ffi.buffer(ss_c, 32)) == ss_py

    # 100-cycle Go 1.27.4 verified FIPS 203 ML-KEM-768 vector straight through C ABI DLL
    stream = hashlib.shake_128(b"").digest(100 * (64 + 32 + 1088))
    pos = 0
    acc = hashlib.shake_128()
    ct_buf = ffi.new("uint8_t[1088]")
    ss_buf = ffi.new("uint8_t[32]")
    ss_dec = ffi.new("uint8_t[32]")

    for _ in range(100):
        d = stream[pos : pos + 32]
        pos += 32
        z = stream[pos : pos + 32]
        pos += 32
        assert lib.quantaegis_ml_kem_768_keygen_derand(d, 32, z, 32, ek, 1184, dk, 2400) == 0
        acc.update(bytes(ffi.buffer(ek, 1184)))

        m = stream[pos : pos + 32]
        pos += 32
        assert lib.quantaegis_ml_kem_768_encaps_derand(ek, 1184, m, 32, ct_buf, 1088, ss_buf, 32) == 0
        ct_bytes = bytes(ffi.buffer(ct_buf, 1088))
        k_bytes = bytes(ffi.buffer(ss_buf, 32))
        acc.update(ct_bytes)
        acc.update(k_bytes)

        assert lib.quantaegis_ml_kem_768_decaps(dk, 2400, ct_bytes, 1088, ss_dec, 32) == 0
        assert bytes(ffi.buffer(ss_dec, 32)) == k_bytes

        ct1 = stream[pos : pos + 1088]
        pos += 1088
        assert lib.quantaegis_ml_kem_768_decaps(dk, 2400, ct1, 1088, ss_dec, 32) == 0
        acc.update(bytes(ffi.buffer(ss_dec, 32)))

    assert (
        acc.hexdigest(32)
        == "1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415"
    )


def test_c_abi_xwing_roundtrip_kat_and_pyo3_interop(c_runtime) -> None:
    ffi, lib = c_runtime

    ek = ffi.new("uint8_t[1216]")
    dk = ffi.new("uint8_t[32]")
    ct = ffi.new("uint8_t[1120]")
    ss1 = ffi.new("uint8_t[32]")
    ss2 = ffi.new("uint8_t[32]")

    assert lib.quantaegis_xwing_keygen(ek, 1216, dk, 32) == 0
    assert lib.quantaegis_xwing_validate_ek(ek, 1216) == 0
    assert lib.quantaegis_xwing_encaps(ek, 1216, ct, 1120, ss1, 32) == 0
    assert lib.quantaegis_xwing_decaps(dk, 32, ct, 1120, ss2, 32) == 0
    assert bytes(ffi.buffer(ss1, 32)) == bytes(ffi.buffer(ss2, 32))

    # Cross-interop: C ABI keygen -> PyO3 XWing encaps -> C ABI decaps
    ct_py, ss_py = quantaegis.XWing.encaps(bytes(ffi.buffer(ek, 1216)))
    assert lib.quantaegis_xwing_decaps(dk, 32, ct_py, 1120, ss2, 32) == 0
    assert bytes(ffi.buffer(ss2, 32)) == ss_py

    # Go-verified deterministic X-Wing KAT through C ABI DLL
    sk_seed = b"\x7f" * 32
    eseed = b"\x3e" * 64
    assert lib.quantaegis_xwing_keygen_derand(sk_seed, 32, ek, 1216, dk, 32) == 0
    assert lib.quantaegis_xwing_encaps_derand(ek, 1216, eseed, 64, ct, 1120, ss1, 32) == 0
    assert (
        bytes(ffi.buffer(ss1, 32)).hex()
        == "619ad73cda73270d9444e15f2f1b433aad8c08f18507a7511ce64406226a3f09"
    )


@pytest.mark.parametrize(
    ("variant", "pk_len", "sk_len", "sig_len", "py_cls", "exp_pk_hex", "exp_sig_hex"),
    [
        (
            "44",
            1312,
            2560,
            2420,
            quantaegis.MlDsa44,
            "373c7bf2cac5bd2a6c35933bab0fa1c951f22247e1333383fcb618822080373f",
            "de0334f57abddbb61aa2442cf206e7e2dbdc276d6503956194ab58a9e110b99d",
        ),
        (
            "65",
            1952,
            4032,
            3309,
            quantaegis.MlDsa65,
            "1800725067e388d837d911fe4f66101cc1961b1bb755030dc574272cfb00013f",
            "2c78da9914aadde5910bffaf2308f20b7fdfe455ac8b101334a6a04d000fea3e",
        ),
        (
            "87",
            2592,
            4896,
            4627,
            quantaegis.MlDsa87,
            "e6cf50a9c2fa5234f59949ff61f8161db4d629532127f4aefa8bb10811ecfb1e",
            "216f5ddc104afbe3b2e3f4858e0ff827e00361b9ccf1ac1ee102c18f074250dc",
        ),
    ],
)
def test_c_abi_ml_dsa_roundtrip_kat_and_pyo3_interop(
    c_runtime, variant, pk_len, sk_len, sig_len, py_cls, exp_pk_hex, exp_sig_hex
) -> None:
    ffi, lib = c_runtime
    keygen = getattr(lib, f"quantaegis_ml_dsa_{variant}_keygen")
    keygen_seed = getattr(lib, f"quantaegis_ml_dsa_{variant}_keygen_from_seed")
    sign = getattr(lib, f"quantaegis_ml_dsa_{variant}_sign")
    sign_det = getattr(lib, f"quantaegis_ml_dsa_{variant}_sign_deterministic")
    verify = getattr(lib, f"quantaegis_ml_dsa_{variant}_verify")

    pk = ffi.new(f"uint8_t[{pk_len}]")
    sk = ffi.new(f"uint8_t[{sk_len}]")
    sig = ffi.new(f"uint8_t[{sig_len}]")
    msg = b"Post-Quantum Cryptography FIPS 204 ML-DSA KAT message"
    ctx = b"pqc-rs-phase4-context"

    # Randomized roundtrip + tamper rejection
    assert keygen(pk, pk_len, sk, sk_len) == 0
    assert sign(sk, sk_len, msg, len(msg), ctx, len(ctx), sig, sig_len) == 0
    assert verify(pk, pk_len, msg, len(msg), ctx, len(ctx), sig, sig_len) == 0

    # Cross-interop: C ABI signature verified by PyO3
    py_cls.verify(bytes(ffi.buffer(pk, pk_len)), msg, bytes(ffi.buffer(sig, sig_len)), ctx=ctx)

    # Tampered signature rejected with QUANTAEGIS_ERR_INVALID_SIGNATURE (-9)
    sig[0] ^= 0x01
    assert verify(pk, pk_len, msg, len(msg), ctx, len(ctx), sig, sig_len) == -9

    # Go-verified deterministic KAT straight through C ABI DLL
    seed = bytes(range(32))
    assert keygen_seed(seed, 32, pk, pk_len, sk, sk_len) == 0
    assert sign_det(sk, sk_len, msg, len(msg), ctx, len(ctx), sig, sig_len) == 0
    assert hashlib.sha3_256(bytes(ffi.buffer(pk, pk_len))).hexdigest() == exp_pk_hex
    assert hashlib.sha3_256(bytes(ffi.buffer(sig, sig_len))).hexdigest() == exp_sig_hex


def test_c_abi_mldsa65_ed25519_and_slh_dsa_interop(c_runtime) -> None:
    ffi, lib = c_runtime

    # 1. Composite MLDSA65-Ed25519-SHA512 through C ABI + Go-verified KAT + PyO3 interop
    pk = ffi.new("uint8_t[1984]")
    sk = ffi.new("uint8_t[64]")
    sig = ffi.new("uint8_t[3373]")
    seed = bytes(range(0x10, 0x30)) + bytes(range(0x50, 0x70))
    msg = b"IETF LAMPS Composite MLDSA65-Ed25519-SHA512 KAT message"
    ctx = b"hybrid-release-v1"

    assert lib.quantaegis_mldsa65_ed25519_keygen_from_seed(seed, 64, pk, 1984, sk, 64) == 0
    assert lib.quantaegis_mldsa65_ed25519_sign_deterministic(sk, 64, msg, len(msg), ctx, len(ctx), sig, 3373) == 0
    assert lib.quantaegis_mldsa65_ed25519_verify(pk, 1984, msg, len(msg), ctx, len(ctx), sig, 3373) == 0
    assert (
        hashlib.sha3_256(bytes(ffi.buffer(pk, 1984))).hexdigest()
        == "a658289d6190d7575a65e90a2f99600a35892eebadc3540ff67f1eba78936dbc"
    )
    assert (
        hashlib.sha3_256(bytes(ffi.buffer(sig, 3373))).hexdigest()
        == "7b00df25673fca4c696719ae679d4726bd8c299997a08b9f7c187db858c39123"
    )
    quantaegis.MlDsa65Ed25519.verify(bytes(ffi.buffer(pk, 1984)), msg, bytes(ffi.buffer(sig, 3373)), ctx=ctx)

    # Randomized keygen + hedged `quantaegis_mldsa65_ed25519_sign` -> `verify` roundtrip
    rand_pk = ffi.new("uint8_t[1984]")
    rand_sk = ffi.new("uint8_t[64]")
    hedged_sig1 = ffi.new("uint8_t[3373]")
    hedged_sig2 = ffi.new("uint8_t[3373]")
    assert lib.quantaegis_mldsa65_ed25519_keygen(rand_pk, 1984, rand_sk, 64) == 0
    assert lib.quantaegis_mldsa65_ed25519_sign(rand_sk, 64, msg, len(msg), ctx, len(ctx), hedged_sig1, 3373) == 0
    assert lib.quantaegis_mldsa65_ed25519_sign(rand_sk, 64, msg, len(msg), ctx, len(ctx), hedged_sig2, 3373) == 0
    assert bytes(ffi.buffer(hedged_sig1, 3373)) != bytes(ffi.buffer(hedged_sig2, 3373))
    assert lib.quantaegis_mldsa65_ed25519_verify(rand_pk, 1984, msg, len(msg), ctx, len(ctx), hedged_sig1, 3373) == 0
    assert lib.quantaegis_mldsa65_ed25519_verify(rand_pk, 1984, msg, len(msg), ctx, len(ctx), hedged_sig2, 3373) == 0
    quantaegis.MlDsa65Ed25519.verify(
        bytes(ffi.buffer(rand_pk, 1984)), msg, bytes(ffi.buffer(hedged_sig1, 3373)), ctx=ctx
    )
    # Tampering ML-DSA half or Ed25519 half is rejected with -9
    hedged_sig1[0] ^= 0x01
    assert lib.quantaegis_mldsa65_ed25519_verify(rand_pk, 1984, msg, len(msg), ctx, len(ctx), hedged_sig1, 3373) == -9
    hedged_sig2[3372] ^= 0x01
    assert lib.quantaegis_mldsa65_ed25519_verify(rand_pk, 1984, msg, len(msg), ctx, len(ctx), hedged_sig2, 3373) == -9

    # 2. SLH-DSA-SHAKE-128f through C ABI + PyO3 interop
    slh_pk = ffi.new("uint8_t[32]")
    slh_sk = ffi.new("uint8_t[64]")
    slh_sig = ffi.new("uint8_t[17088]")
    assert lib.quantaegis_slh_dsa_shake_128f_keygen(slh_pk, 32, slh_sk, 64) == 0
    assert lib.quantaegis_slh_dsa_shake_128f_sign(slh_sk, 64, msg, len(msg), ctx, len(ctx), slh_sig, 17088) == 0
    assert lib.quantaegis_slh_dsa_shake_128f_verify(slh_pk, 32, msg, len(msg), ctx, len(ctx), slh_sig, 17088) == 0
    quantaegis.SlhDsaShake128f.verify(
        bytes(ffi.buffer(slh_pk, 32)), msg, bytes(ffi.buffer(slh_sig, 17088)), ctx=ctx
    )
    slh_sig[0] ^= 0x01
    assert lib.quantaegis_slh_dsa_shake_128f_verify(slh_pk, 32, msg, len(msg), ctx, len(ctx), slh_sig, 17088) == -9


def test_c_abi_slh_dsa_all_external_acvp_verification_vectors(c_runtime) -> None:
    _, lib = c_runtime
    sig_lengths = {
        "128f": 17088, "128s": 7856, "192f": 35664, "192s": 16224,
        "256f": 49856, "256s": 29792,
    }
    counts = Counter()
    for family in ("fast", "small"):
        for case in vector_blocks(f"acvp_fips205_slhdsa_sigver_{family}.txt"):
            if case["iface"] != "external":
                continue
            variant = case["param"].removeprefix("SLH-DSA-SHAKE-")
            verify = getattr(lib, f"quantaegis_slh_dsa_shake_{variant}_verify")
            pk, msg, ctx, sig = (b64decode(case[k], validate=True) for k in ("pk", "msg", "ctx", "sig"))
            expected = 0 if case["passed"] == "1" else -9
            if len(sig) != sig_lengths[variant]:
                assert case["passed"] == "0"
                expected = QUANTAEGIS_ERR_INVALID_LENGTH
            status = verify(pk, len(pk), msg, len(msg), ctx, len(ctx), sig, len(sig))
            assert status == expected, (case["param"], case["tc"])
            counts[variant, status] += 1
    for variant in sig_lengths:
        assert (counts[variant, 0], counts[variant, -9], counts[variant, -2]) == (2, 8, 4)


@pytest.mark.parametrize(
    ("name", "pk_len", "sk_len", "sig_len"),
    [
        ("ml_dsa_44", 1312, 2560, 2420),
        ("ml_dsa_65", 1952, 4032, 3309),
        ("ml_dsa_87", 2592, 4896, 4627),
        ("mldsa65_ed25519", 1984, 64, 3373),
        ("slh_dsa_shake_128f", 32, 64, 17088),
    ],
)
def test_c_abi_signature_context_length_boundaries(
    c_runtime, name: str, pk_len: int, sk_len: int, sig_len: int
) -> None:
    ffi, lib = c_runtime
    keygen = getattr(lib, f"quantaegis_{name}_keygen")
    sign = getattr(lib, f"quantaegis_{name}_sign")
    sign_det = getattr(lib, f"quantaegis_{name}_sign_deterministic")
    verify = getattr(lib, f"quantaegis_{name}_verify")

    pk = ffi.new(f"uint8_t[{pk_len}]")
    sk = ffi.new(f"uint8_t[{sk_len}]")
    sig = ffi.new(f"uint8_t[{sig_len}]")
    assert keygen(pk, pk_len, sk, sk_len) == 0

    msg = b"context-length-boundary-test"
    ctx_255 = b"x" * 255
    ctx_256 = b"x" * 256

    # Maximum valid context length (255 bytes) succeeds for sign, sign_deterministic, and verify
    assert sign_det(sk, sk_len, msg, len(msg), ctx_255, 255, sig, sig_len) == 0
    assert verify(pk, pk_len, msg, len(msg), ctx_255, 255, sig, sig_len) == 0
    assert sign(sk, sk_len, msg, len(msg), ctx_255, 255, sig, sig_len) == 0
    assert verify(pk, pk_len, msg, len(msg), ctx_255, 255, sig, sig_len) == 0

    # Over-long context (256 bytes) is rejected with QUANTAEGIS_ERR_INVALID_LENGTH (-2)
    assert sign(sk, sk_len, msg, len(msg), ctx_256, 256, sig, sig_len) == QUANTAEGIS_ERR_INVALID_LENGTH
    assert (
        sign_det(sk, sk_len, msg, len(msg), ctx_256, 256, sig, sig_len)
        == QUANTAEGIS_ERR_INVALID_LENGTH
    )
    assert verify(pk, pk_len, msg, len(msg), ctx_256, 256, sig, sig_len) == QUANTAEGIS_ERR_INVALID_LENGTH
