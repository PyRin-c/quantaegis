"""Tests for Python CMS AuthEnvelopedData + KEMRecipientInfo adapter (RFC 9629 / RFC 9936)."""

from __future__ import annotations

import pytest

import quantaegis as qa

RFC9936_APPENDIX_C_CMS_PEM = """\
-----BEGIN CMS-----
MIID4gYLKoZIhvcNAQkQARegggPRMIIDzQIBADGCA3ikggN0BgsqhkiG9w0BCRAN
AzCCA2MCAQCAFFmXiMN67UAO5AXRsqM2arF9gkpRMAsGCWCGSAFlAwQEAQSCAwA+
pA/GygkOLIr3bicnqzjgZS2VFZhv4YaCf+hOWW5CG4X9RZzHiZc3LJ3jHRkbOcHV
o+tt21aq3t52XMOQ/bvC+IyxdWgdQgG4HM38sk/vE68vWhq8+NivOE8CoBCm6Rnx
mHpemxwOLT8H9YqfpTnOhswUmRChaSwMpM4Ozk7u0uZpnLl2MyRS3koutcph97CB
Mww0eY73EqJOWcM86h8fnm1PvzdDo4RnQwARM29i2HB5K4Zr780dGzZb7RlSZz06
Wwwgs4a079HPY/03a9R8zEasTdjsZrBHxMlaz/HP0CikGbAC/aG2F8umHS6Rz+j/
+8uP/U1fatixWMIZ423FFAXcDAsjSXmsZY5yvd8bZ3O5ayrj5NB76GBIBAwBZ0Nv
qDnnUpsAzJq1Wi8l22PMn1V1lOaRwR5VPUo+vHYPXxnl/hRIOLTH0VkdqbXUZ0lP
2crFLMVQQGA5nb23IpjrmkwBewB4b9x9nXqletu4thw03h4oiyq3KBcdzhQ80WlT
+YTBrtVZ5WuqDOZY0yzOQvRAdQTNelea0O+bdxNeqjm2+To6LlmXgH8GNhyD9OZ/
jj+c9oMWARUU9dhaGBzq1xTNSUDk66wB1mUo2jL4nOoEKOjrytz4qhiMn2LoWxlX
ZVt/4rjXlzt6cia2bZO/eyMvPc9lPIS07PGpkg2xlJrXULVGpVUqIOVJCXGbjAwH
BW/LfldK0qMuyVAB3ehEgb530DntW/dCYuzzmB8bANM2apwuBhxH4kGgYcYklWDS
uERqSAw4woupidn2itxLuvKiC0fkkjEoxyNC1Zf9olneC4PCBW1rd+eZsxkySqUL
HWWcKlYCm3RTxfO6UkPZ+nSdkXxA2dEB5FO8ixDkKnwIkyPAJveD4QC5+m5wFEJN
pvo3kryVfughnQFrdz8o/tzJYqSFq6/+wCMoGXHimqaJg57P0mGekih80jDbJqJQ
fMUA6xx6UpO1/pF64pvxrTUBJPijEWNSFLQR259n07hb1xUBhTfqRbQfQbTGYFEw
DQYLKoZIhvcNAQkQAxwCARAwCwYJYIZIAWUDBAEFBBjAUOQ5L5wU3QrCIgID8xfX
AflPndknePUwOgYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBBjARBAxcpXRouBvwO42n
GGwCARCADZTIaJqZ0sOOGS+muggEEFzxeGxXx0ArVPyTwwpKRTM=
-----END CMS-----
"""

RFC9936_APPENDIX_C_BOB_SK_PEM = """\
-----BEGIN PRIVATE KEY-----
MFQCAQAwCwYJYIZIAWUDBAQBBEKAQAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZ
GhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=
-----END PRIVATE KEY-----
"""


def test_cms_rfc9936_appendix_c_official_vector() -> None:
    alg, raw_dk = qa.ml_kem_private_from_pkcs8_pem(
        RFC9936_APPENDIX_C_BOB_SK_PEM, policy="permissive"
    )
    assert alg == "ML-KEM-512"
    qask = qa.AgileKem.secret_from_raw("ml-kem-512", raw_dk, policy="permissive")

    aead, has_aa, total, recips = qa.CmsAuthEnvelopedData.inspect_pem(RFC9936_APPENDIX_C_CMS_PEM)
    assert aead == "AES-128-GCM"
    assert not has_aa
    assert total == 1
    assert len(recips) == 1
    expected_ski = bytes.fromhex("599788C37AED400EE405D1B2A3366AB17D824A51")
    assert recips[0] == ("ski", "ML-KEM-512", "AES-128-KW", expected_ski, False)

    pt, content_aead, kem, wrap, idx, has_ukm, has_auth_attrs = (
        qa.CmsAuthEnvelopedData.decrypt_pem(
            qask,
            RFC9936_APPENDIX_C_CMS_PEM,
            expected_ski=expected_ski,
            policy="permissive",
        )
    )
    assert pt == b"Hello, world!"
    assert (content_aead, kem, wrap, idx, has_ukm, has_auth_attrs) == (
        "AES-128-GCM",
        "ML-KEM-512",
        "AES-128-KW",
        0,
        False,
        False,
    )

    with pytest.raises(qa.PolicyViolationError):
        qa.CmsAuthEnvelopedData.decrypt_pem(
            qask, RFC9936_APPENDIX_C_CMS_PEM, policy="cryptrec_category3_plus"
        )


def test_cms_multi_recipient_der_pem_ukm_and_spki_pkcs8_keys() -> None:
    pk768, sk768 = qa.Envelope.generate_keypair("ml-kem-768")
    pk1024, sk1024 = qa.Envelope.generate_keypair("ml-kem-1024")
    # Also verify SPKI DER public key input works directly.
    raw768_pk = qa.AgileKem.public_to_raw(pk768)
    spki768_der = qa.ml_kem_public_to_spki_der("ml-kem-768", raw768_pk)

    ski1 = b"\x11" * 20
    ski2 = b"\x22" * 20
    msg = b"Multi-recipient Python CMS AuthEnvelopedData payload"

    cms_pem = qa.CmsAuthEnvelopedData.encrypt_pem(
        [(spki768_der, ski1, b"ukm-768"), (pk1024, ski2, None)],
        msg,
        content_aead="aes-256-gcm",
        policy="cryptrec_category3_plus",
    )
    assert cms_pem.startswith("-----BEGIN CMS-----\n")
    cms_der = qa.CmsAuthEnvelopedData.decode_pem(cms_pem)
    assert qa.CmsAuthEnvelopedData.encode_pem(cms_der) == cms_pem

    pt1, aead1, kem1, wrap1, _, ukm1, _ = qa.CmsAuthEnvelopedData.decrypt_pem(
        sk768, cms_pem, expected_ski=ski1
    )
    assert pt1 == msg
    assert (aead1, kem1, wrap1, ukm1) == ("AES-256-GCM", "ML-KEM-768", "AES-256-KW", True)

    pt2, aead2, kem2, wrap2, _, ukm2, _ = qa.CmsAuthEnvelopedData.decrypt(
        sk1024, cms_der, expected_ski=ski2
    )
    assert pt2 == msg
    assert (aead2, kem2, wrap2, ukm2) == ("AES-256-GCM", "ML-KEM-1024", "AES-256-KW", False)

    # Wrong SKI rejected.
    with pytest.raises(qa.DecryptionError):
        qa.CmsAuthEnvelopedData.decrypt(sk768, cms_der, expected_ski=b"\xff" * 20)

    # CRYPTREC Category 3+ rejects AES-128-GCM.
    with pytest.raises(qa.PolicyViolationError):
        qa.CmsAuthEnvelopedData.encrypt(
            [(pk768, ski1, None)], msg, content_aead="aes-128-gcm"
        )
