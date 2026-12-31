"""Tests for QAEN v2 envelopes, indexed KemKeyring kid lookup, and experimental HpkeBase."""

from __future__ import annotations

import pytest

import quantaegis as qa


def test_qaen_v2_roundtrip_inspect_and_backward_compat() -> None:
    pk, sk = qa.Envelope.generate_keypair("X-Wing", policy=qa.SecurityPolicy.HYBRID_REQUIRED)
    derived_pub = qa.Envelope.derive_kid(pk, policy=qa.SecurityPolicy.HYBRID_REQUIRED)
    derived_sec = qa.Envelope.derive_kid_from_secret(sk, policy=qa.SecurityPolicy.HYBRID_REQUIRED)
    assert len(derived_pub) == 16
    assert derived_pub == derived_sec

    explicit_kid = bytes([0x42]) * 16

    for aead in ("aes-256-gcm", "chacha20-poly1305"):
        for kid_mode, kid_arg, exp_kid in (
            ("omit", None, None),
            ("derived", None, derived_pub),
            ("explicit", explicit_kid, explicit_kid),
        ):
            wire = qa.Envelope.seal_v2(
                pk,
                b"python-qaen-v2-payload",
                aad=b"python-aad",
                aead=aead,
                policy=qa.SecurityPolicy.HYBRID_REQUIRED,
                kid_mode=kid_mode,
                kid=kid_arg,
            )
            # Legacy 3-tuple inspect remains compatible.
            kem_name, aead_name, ct_len = qa.Envelope.inspect(wire)
            assert kem_name == "X-Wing"
            assert ct_len == 1120
            assert aead_name.lower() == aead

            # Detailed inspect returns (version, kem, aead, kem_ct_len, flags, kid).
            ver, kem2, aead2, ct_len2, flags, got_kid = qa.Envelope.inspect_detailed(wire)
            assert (ver, kem2, aead2, ct_len2) == (2, kem_name, aead_name, 1120)
            assert flags == (0x01 if exp_kid is not None else 0x00)
            assert got_kid == exp_kid

            assert (
                qa.Envelope.open(
                    sk, wire, aad=b"python-aad", policy=qa.SecurityPolicy.HYBRID_REQUIRED
                )
                == b"python-qaen-v2-payload"
            )
            assert (
                qa.Envelope.open_auto(
                    sk,
                    wire,
                    aad=b"python-aad",
                    policy=qa.SecurityPolicy.HYBRID_REQUIRED,
                    allow_v1=False,
                    require_kid=(exp_kid is not None),
                )
                == b"python-qaen-v2-payload"
            )


def test_qaen_v2_options_and_o1_keyring_lookup() -> None:
    ring = qa.KemKeyring()
    for _ in range(66):
        _, decoy_sk = qa.Envelope.generate_keypair("ML-KEM-512", policy="permissive")
        ring.add_wire_key_with_derived_kid(decoy_sk, policy="permissive")

    pk, sk = qa.Envelope.generate_keypair("ML-KEM-512", policy="permissive")
    alg, kid = ring.add_wire_key_with_derived_kid(sk, policy="permissive")
    assert alg == "ML-KEM-512"
    assert len(kid) == 16
    assert ring.indexed_kid_count == 67

    # Duplicate (kem, kid) rejected with InvalidKeyError without mutating keyring.
    with pytest.raises(qa.InvalidKeyError):
        ring.add_wire_key_with_kid(sk, kid, policy="permissive")
    assert len(ring) == 67

    env_v2 = qa.Envelope.seal_v2(
        pk, b"indexed-secret", aad=b"ctx", policy="permissive", kid_mode="derived"
    )
    pt, ver, kem, aead, idx, attempts, has_kid = ring.open_with_options(
        env_v2, aad=b"ctx", policy="permissive", allow_v1=False, require_kid=True
    )
    assert pt == b"indexed-secret"
    assert (ver, kem, aead, idx, attempts, has_kid) == (
        2,
        "ML-KEM-512",
        "AES-256-GCM",
        66,
        1,
        True,
    )

    # Unknown kid does NOT fall back to linear scan.
    env_unknown = qa.Envelope.seal_v2(
        pk,
        b"no-fallback",
        aad=b"ctx",
        policy="permissive",
        kid_mode="explicit",
        kid=bytes([0xEE]) * 16,
    )
    with pytest.raises(qa.DecryptionError):
        ring.open_with_options(env_unknown, aad=b"ctx", policy="permissive")

    # v1 rejected when allow_v1=False; require_kid rejects omit.
    env_v1 = qa.Envelope.seal(pk, b"legacy", aad=b"ctx", policy="permissive")
    with pytest.raises(qa.PolicyViolationError):
        qa.Envelope.open_auto(sk, env_v1, aad=b"ctx", policy="permissive", allow_v1=False)
    env_omit = qa.Envelope.seal_v2(pk, b"no-kid", aad=b"ctx", policy="permissive")
    with pytest.raises(qa.PolicyViolationError):
        qa.Envelope.open_auto(sk, env_omit, aad=b"ctx", policy="permissive", require_kid=True)


def test_hpke_base_mlkem768_and_mlkem768_x25519_raw_and_wire_keys() -> None:
    # 1. ML-KEM-768 with raw keys and QAPK/QASK wire keys
    ek768, dk768 = qa.MlKem768.keygen()
    enc, ct_tag = qa.HpkeBase.seal(
        ek768,
        b"hpke-mlkem768-raw",
        suite=qa.HpkeBase.SUITE_ML_KEM_768,
        info=b"info-768",
        aad=b"aad-768",
    )
    assert len(enc) == 1088
    assert (
        qa.HpkeBase.open(
            dk768,
            enc,
            ct_tag,
            suite=qa.HpkeBase.SUITE_ML_KEM_768,
            info=b"info-768",
            aad=b"aad-768",
        )
        == b"hpke-mlkem768-raw"
    )
    with pytest.raises(qa.PolicyViolationError):
        qa.HpkeBase.seal(
            ek768,
            b"blocked",
            suite=qa.HpkeBase.SUITE_ML_KEM_768,
            policy=qa.SecurityPolicy.HYBRID_REQUIRED,
        )

    # 2. MLKEM768-X25519 (X-Wing) with QAPK/QASK wire keys and concat API
    pk_xw, sk_xw = qa.Envelope.generate_keypair("X-Wing", policy=qa.SecurityPolicy.HYBRID_REQUIRED)
    combined = qa.HpkeBase.seal_concat(
        pk_xw,
        b"hpke-xwing-wire",
        suite=qa.HpkeBase.SUITE_MLKEM768_X25519,
        info=b"info-xw",
        aad=b"aad-xw",
        policy=qa.SecurityPolicy.HYBRID_REQUIRED,
    )
    assert len(combined) == 1120 + len(b"hpke-xwing-wire") + 16
    assert (
        qa.HpkeBase.open_concat(
            sk_xw,
            combined,
            suite=qa.HpkeBase.SUITE_MLKEM768_X25519,
            info=b"info-xw",
            aad=b"aad-xw",
            policy=qa.SecurityPolicy.HYBRID_REQUIRED,
        )
        == b"hpke-xwing-wire"
    )
    with pytest.raises(qa.DecryptionError):
        qa.HpkeBase.open_concat(
            sk_xw,
            combined,
            suite=qa.HpkeBase.SUITE_MLKEM768_X25519,
            info=b"wrong-info",
            aad=b"aad-xw",
            policy=qa.SecurityPolicy.HYBRID_REQUIRED,
        )
