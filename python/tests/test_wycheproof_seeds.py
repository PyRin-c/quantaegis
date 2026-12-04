"""Wycheproof seed lengths at the variable-length public API boundary."""

from base64 import b64decode
from collections import Counter

import pytest
import quantaegis as qa

from vector_files import vector_blocks


def test_mlkem_rejects_wycheproof_malformed_seeds():
    counts = Counter()
    schemes = {"ML-KEM-512": qa.MlKem512, "ML-KEM-768": qa.MlKem768, "ML-KEM-1024": qa.MlKem1024}
    valid_controls = set()
    for case in vector_blocks("wycheproof_mlkem.txt"):
        if case["suite"] != "seed_decaps":
            continue
        seed = b64decode(case["seed"], validate=True)
        param = case["param"]
        if len(seed) != 64:
            assert case["result"] == "invalid"
            with pytest.raises(qa.InvalidKeyError):
                qa.ml_kem_seed_to_pkcs8_der(param, seed)
            counts[param] += 1
        elif case["result"] == "valid" and param not in valid_controls:
            der = qa.ml_kem_seed_to_pkcs8_der(param, seed)
            alg, dk = qa.ml_kem_private_from_pkcs8_der(der, policy=qa.SecurityPolicy.PERMISSIVE)
            assert alg == param
            ct = b64decode(case["c"], validate=True)
            assert schemes[param].decaps(dk, ct) == bytes.fromhex(case["k"])
            valid_controls.add(param)
    assert valid_controls == set(schemes)
    assert counts == dict.fromkeys(schemes, 20)


def test_mldsa_rejects_wycheproof_malformed_seeds():
    schemes = {"ML-DSA-44": qa.MlDsa44, "ML-DSA-65": qa.MlDsa65, "ML-DSA-87": qa.MlDsa87}
    counts = Counter()
    for case in vector_blocks("wycheproof_mldsa.txt"):
        if case["kind"] == "group":
            suite, param = case["suite"], case["param"]
            if suite == "sign_seed":
                seed = b64decode(case["seed"], validate=True)
        elif suite == "sign_seed" and len(seed) != 32:
            assert case["result"] == "invalid"
            with pytest.raises(qa.InvalidKeyError):
                schemes[param].from_seed(seed)
            counts[param] += 1
    assert counts == dict.fromkeys(schemes, 3)
