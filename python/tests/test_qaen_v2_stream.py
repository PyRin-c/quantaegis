"""Tests for QAEN v2 streaming authenticated encryption (P4)."""

from __future__ import annotations

import pytest

import quantaegis as qa


def test_stream_sealer_opener_roundtrip_and_boundaries() -> None:
    pk, sk = qa.Envelope.generate_keypair("x-wing")
    aad = b"python-stream-aad"
    chunk_len = qa.EnvelopeStreamSealer.CHUNK_LEN
    assert chunk_len == 1_048_576

    for payload, expected_records in [
        (b"", 1),
        (b"hello streaming pqc!", 1),
        (bytes([0xAB]) * chunk_len, 2),
        (bytes((i * 17 + 3) & 0xFF for i in range(chunk_len + 99)), 2),
    ]:
        with qa.EnvelopeStreamSealer(
            pk, aad=aad, aead="aes-256-gcm", kid_mode="derived"
        ) as sealer:
            prefix = sealer.prefix
            ver, kem, aead, ct_len, flags, kid = sealer.header
            assert ver == 2
            assert kem == "X-Wing"
            assert aead == "AES-256-GCM"
            assert ct_len == 1120
            assert flags == 0x03
            assert kid == qa.Envelope.derive_kid(pk)

            parts = []
            for i in range(0, len(payload), 200_000):
                parts.append(sealer.push(payload[i : i + 200_000]))
            parts.append(sealer.finish())
            body = b"".join(parts)

        assert qa.Envelope.stream_prefix_len(prefix[:4]) is None
        assert qa.Envelope.stream_prefix_len(prefix[:11]) == len(prefix)
        assert qa.Envelope.inspect_stream_header(prefix) == (
            2,
            "X-Wing",
            "AES-256-GCM",
            1120,
            0x03,
            kid,
        )

        # One-shot inspect MUST reject streaming header.
        with pytest.raises(qa.DecryptionError):
            qa.Envelope.inspect(prefix)

        with qa.EnvelopeStreamOpener(sk, prefix, aad=aad) as opener:
            out_parts = []
            for i in range(0, len(body), 123_457):
                out_parts.append(opener.push(body[i : i + 123_457]))
            assert opener.is_finished
            meta = opener.finish()
        assert b"".join(out_parts) == payload
        assert meta == (2, "X-Wing", "AES-256-GCM", 0, 1, True, len(payload), expected_records)


def test_stream_iter_helpers_single_key_and_keyring() -> None:
    pk1, sk1 = qa.Envelope.generate_keypair("x-wing")
    pk2, sk2 = qa.Envelope.generate_keypair("x-wing")
    ring = qa.KemKeyring()
    ring.add_wire_key_with_derived_kid(sk1)
    explicit_kid = b"PY-STREAM-KID-02"
    ring.add_wire_key_with_kid(sk2, explicit_kid)

    payload = b"streamed-via-iter-" * 70_000  # ~1.26 MiB
    in_chunks = [payload[i : i + 100_000] for i in range(0, len(payload), 100_000)]

    stream_chunks = list(
        qa.seal_stream_iter(
            pk2,
            in_chunks,
            aad=b"iter-aad",
            aead="chacha20-poly1305",
            kid_mode="explicit",
            kid=explicit_kid,
            require_kid=True,
        )
    )
    raw_stream = b"".join(stream_chunks)
    # Re-slice into awkward 5-byte prefix slices + 64 KiB body chunks.
    fed_chunks = [raw_stream[:5], raw_stream[5:11], raw_stream[11:500]] + [
        raw_stream[i : i + 65_536] for i in range(500, len(raw_stream), 65_536)
    ]

    recovered_single = b"".join(
        qa.open_stream_iter(sk2, fed_chunks, aad=b"iter-aad", require_kid=True)
    )
    assert recovered_single == payload

    recovered_ring = b"".join(
        qa.open_stream_iter(ring, fed_chunks, aad=b"iter-aad", require_kid=True)
    )
    assert recovered_ring == payload

    # Direct KemKeyring.open_stream
    prefix_len = qa.EnvelopeStreamOpener.prefix_len(raw_stream[:11])
    assert prefix_len is not None
    with ring.open_stream(raw_stream[:prefix_len], aad=b"iter-aad", require_kid=True) as op:
        pt = op.push(raw_stream[prefix_len:])
        ver, kem, aead, key_index, attempts, has_kid, total_len, rec_count = op.finish()
    assert pt == payload
    assert (ver, kem, aead, key_index, attempts, has_kid, total_len, rec_count) == (
        2,
        "X-Wing",
        "ChaCha20-Poly1305",
        1,
        1,
        True,
        len(payload),
        2,
    )


def test_stream_rejects_truncation_trailing_tamper_limits_and_reuse() -> None:
    pk, sk = qa.Envelope.generate_keypair("ml-kem-768")
    payload = b"X" * (qa.EnvelopeStreamSealer.CHUNK_LEN + 10)
    with qa.EnvelopeStreamSealer(pk, aad=b"a") as sealer:
        prefix = sealer.prefix
        rec0 = sealer.push(payload)
        rec1 = sealer.finish()
        with pytest.raises(qa.QuantAegisError):
            sealer.push(b"after-finish")
        with pytest.raises(qa.QuantAegisError):
            sealer.finish()

    # 1. Truncated stream (missing final record) -> finish() raises!
    with qa.EnvelopeStreamOpener(sk, prefix, aad=b"a") as op:
        assert len(op.push(rec0)) == qa.EnvelopeStreamSealer.CHUNK_LEN
        assert not op.is_finished
        with pytest.raises(qa.DecryptionError):
            op.finish()

    # 2. Trailing byte after final record -> raises!
    with pytest.raises(qa.DecryptionError):
        list(qa.open_stream_iter(sk, [prefix, rec0, rec1 + b"\x00"], aad=b"a"))

    # 3. Reordered records -> raises!
    with qa.EnvelopeStreamOpener(sk, prefix, aad=b"a") as op:
        with pytest.raises(qa.DecryptionError):
            op.push(rec1)

    # 4. Tampered ciphertext -> raises DecryptionError and poisons opener!
    bad_rec1 = bytearray(rec1)
    bad_rec1[-1] ^= 0x01
    with qa.EnvelopeStreamOpener(sk, prefix, aad=b"a") as op:
        assert len(op.push(rec0)) == qa.EnvelopeStreamSealer.CHUNK_LEN
        with pytest.raises(qa.DecryptionError):
            op.push(bytes(bad_rec1))
        with pytest.raises(qa.DecryptionError):
            op.push(rec1)

    # 5. Stream total plaintext limit enforced on sealer and opener.
    with qa.EnvelopeStreamSealer(pk, max_total_plaintext_len=5) as small_sealer:
        small_sealer.push(b"12345")
        with pytest.raises(qa.QuantAegisError):
            small_sealer.push(b"6")

    with qa.EnvelopeStreamOpener(sk, prefix, aad=b"a", max_total_plaintext_len=10) as small_op:
        with pytest.raises(qa.DecryptionError):
            small_op.push(rec0)
