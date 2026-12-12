"""Validate emitted JSON against pinned CycloneDX 1.7.2 files, offline."""

import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.exceptions import Unresolvable

import cbom
import prepare_schemas as pins
from test_cbom import HERE, ROW, SAMPLE, cli, document


def references(value):
    if isinstance(value, dict):
        if "$ref" in value:
            yield value["$ref"]
        for child in value.values():
            yield from references(child)
    elif isinstance(value, list):
        for item in value:
            yield from references(item)


class SchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Verify every byte before parsing. No network or filesystem fallback
        # for missing identifiers, even if the input is an absolute URI.
        docs = {
            name: json.loads(pins.checked(name, (pins.CACHE / name).read_bytes()))
            for name in pins.SHA256
        }
        cls.definitions = docs.pop("cryptography-defs.json")
        cls.schemas = docs
        cls.registry = Registry().with_resources(
            (schema["$id"], Resource.from_contents(schema)) for schema in docs.values()
        )
        cls.validator = Draft7Validator(docs["bom-1.7.schema.json"], registry=cls.registry)

    def test_integrity_and_reference_closure(self):
        external = set()
        for name, schema in self.schemas.items():
            self.assertEqual(schema["$id"], f"http://cyclonedx.org/schema/{name}")
            self.assertEqual(schema["$schema"], "http://json-schema.org/draft-07/schema#")
            Draft7Validator.check_schema(schema)
            resolver = self.registry.resolver(schema["$id"])
            for ref in references(schema):
                resolver.lookup(ref)
                if not ref.startswith("#"):
                    external.add(ref.split("#")[0])
        self.assertEqual(external, set(self.schemas) - {"bom-1.7.schema.json"})
        self.assertEqual(self.schemas["spdx.schema.json"]["$comment"], "v1.1-3.29.0")
        for name in pins.SHA256:
            with self.assertRaises(ValueError):
                pins.checked(name, (pins.CACHE / name).read_bytes() + b" ")

    def test_no_external_resolution(self):
        with patch("socket.socket", side_effect=AssertionError("network access")):
            for uri in ("https://invalid.invalid/schema", "file:///forbidden"):
                with self.assertRaises(Unresolvable):
                    self.registry.resolver().lookup(uri)

    def read_bom(self, data, profile):
        bom = json.loads(data.decode("utf-8"))
        self.validator.validate(bom)
        # specVersion is only a string in the upstream schema. Also constrain
        # the output to known fields so unexpected claims fail this test.
        self.assertEqual(set(bom), {"bomFormat", "specVersion", "version", "metadata", "components"})
        self.assertEqual((bom["bomFormat"], bom["specVersion"], bom["version"]),
                         ("CycloneDX", "1.7", 1))
        self.assertEqual(bom["metadata"], {"properties": [
            {"name": "quantaegis:usage:profile", "value": profile},
            {"name": "quantaegis:usage:selection", "value": "verified/allow"},
        ]})
        refs = set()
        counts = {}
        for component in bom["components"]:
            self.assertEqual(set(component), {"type", "bom-ref", "name", "cryptoProperties", "properties"})
            self.assertEqual(component["type"], "cryptographic-asset")
            crypto = component["cryptoProperties"]
            self.assertEqual(set(crypto), {"assetType", "algorithmProperties"})
            self.assertEqual(crypto["assetType"], "algorithm")
            name = component["name"]
            primitive = crypto["algorithmProperties"]["primitive"]
            role = {"ae": "aead", "signature": "signature", "kem": "kem"}[primitive]
            ref = component["bom-ref"]
            self.assertEqual(ref, f"{profile}:{role}:{name}")
            self.assertNotIn(ref, refs)
            self.assertNotIn(name, counts)
            refs.add(ref)
            count, = component["properties"]
            self.assertEqual(count["name"], "quantaegis:usage:count")
            counts[name] = int(count["value"])
        return bom, counts

    def test_shared_sample_and_empty(self):
        for data, expected in ((SAMPLE, {"ML-KEM-768": 1}), (document(), {}),
                               (document(dict(ROW, evidence="declared", decision="unknown")), {})):
            for profile in ("current", "candidate"):
                result = cli(profile, "-", data=data)
                self.assertEqual((result.returncode, result.stderr), (0, b""))
                _, counts = self.read_bom(result.stdout, profile)
                self.assertEqual(counts, expected if profile == "candidate" else {})

    def test_file_roundtrip_and_separation(self):
        expected = {
            "current": {"ML-KEM-768": 7},
            "candidate": {"ML-KEM-768": 2, "X-Wing": 5, "ML-DSA-65": 2},
        }
        with tempfile.TemporaryDirectory() as directory:
            for profile, counts in expected.items():
                path = Path(directory) / f"{profile}.cdx.json"
                result = cli(profile, HERE / "fixtures/comparison.json", path)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"", b""))
                _, actual = self.read_bom(path.read_bytes(), profile)
                self.assertEqual(actual, counts)

    def test_migration_cli_demo(self):
        # Actual migration-check output from 13dc98b, including rejected claims.
        data = (HERE / "fixtures/migration-demo.json").read_bytes()
        hybrid = {"X-Wing": 1, "AES-256-GCM": 1, "MLDSA65-Ed25519-SHA512": 1}
        expected = {
            "current": {**dict.fromkeys(hybrid, 2), "ML-KEM-768": 1,
                        "ChaCha20-Poly1305": 1, "ML-DSA-65": 1},
            "candidate": hybrid,
        }
        for profile, counts in expected.items():
            result = cli(profile, "-", data=data)
            self.assertEqual((result.returncode, result.stderr), (0, b""))
            _, actual = self.read_bom(result.stdout, profile)
            self.assertEqual(actual, counts)
        table = cli("compare", "-", data=data)
        self.assertEqual((table.returncode, table.stderr), (0, b""))
        self.assertIn(b"ML-KEM-768 declared reject 0 1 +1".split(),
                      [line.split() for line in table.stdout.splitlines()])

    def test_sdk_and_registry_mapping(self):
        crypto_schema = self.schemas["cryptography-defs.schema.json"]
        Draft7Validator(crypto_schema, registry=self.registry).validate(self.definitions)
        families = {entry["family"]: entry["variant"] for entry in self.definitions["algorithms"]}
        sdk = (HERE.parents[1] / "crates/quantaegis-sdk/src/algorithm.rs").read_text("utf-8")
        sdk_names = set(re.findall(r'Self::\w+ => "([^"]+)"', sdk))
        rows = [
            dict(ROW, role=role, algorithm=name, count=2**32 - 1)
            for role, names in cbom.ALGORITHMS.items() for name in names
        ]
        result = cli("candidate", "-", data=document(*rows))
        self.assertEqual(result.returncode, 0)
        bom, counts = self.read_bom(result.stdout, "candidate")
        self.assertEqual(counts, dict.fromkeys(sdk_names, 2**32 - 1))
        self.assertEqual(len(counts), 16)
        for component in bom["components"]:
            name = component["name"]
            props = component["cryptoProperties"]["algorithmProperties"]
            if name in ("X-Wing", "MLDSA65-Ed25519-SHA512"):
                self.assertNotIn(name, families)
                self.assertEqual(props, {"primitive": "kem" if name == "X-Wing" else "signature"})
                continue
            family = props["algorithmFamily"]
            variants = families[family]
            self.assertIn(props["primitive"], {v["primitive"] for v in variants})
            if name == "AES-256-GCM":
                self.assertEqual(props, {"primitive": "ae", "mode": "gcm",
                                         "algorithmFamily": "AES", "parameterSetIdentifier": "256"})
            elif name == "ChaCha20-Poly1305":
                self.assertEqual(props, {"primitive": "ae", "algorithmFamily": "ChaCha20"})
                self.assertIn({"pattern": name, "primitive": "ae"}, variants)
            else:
                self.assertEqual(family, name.split("-SHAKE")[0] if name.startswith("SLH")
                                 else name.rsplit("-", 1)[0])
                self.assertEqual(props, {
                    "primitive": "kem" if family == "ML-KEM" else "signature",
                    "algorithmFamily": family,
                    "parameterSetIdentifier": name.removeprefix(family + "-"),
                })
                # These three registry patterns only contain literal text
                # and parenthesized alternatives, also valid as regexes.
                self.assertTrue(any(re.fullmatch(v["pattern"], name) for v in variants
                                    if not v["pattern"].startswith("Hash")))

    def test_schema_rejects_unregistered_family(self):
        bom, _ = self.read_bom(cli("candidate", "-", data=SAMPLE).stdout, "candidate")
        props = bom["components"][0]["cryptoProperties"]["algorithmProperties"]
        props["algorithmFamily"] = "X-Wing"
        self.assertFalse(self.validator.is_valid(bom))
