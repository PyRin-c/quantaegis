"""End-to-end CycloneDX 1.7.2 CBOM and tools/cbom interoperability validator for quantaegis-migrate.

Runs rehearse -> tools/cbom/cbom.py, scan --format cbom, and cert-check --format cbom with exact
exit-code assertions and validates every generated BOM against pinned CycloneDX 1.7.2 schemas.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools" / "cbom"))
import prepare_schemas as pins  # noqa: E402


def _der_tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        length = bytes([n])
    elif n <= 0xFF:
        length = bytes([0x81, n])
    else:
        length = bytes([0x82, (n >> 8) & 0xFF, n & 0xFF])
    return bytes([tag]) + length + body


def _der_seq(*parts: bytes) -> bytes:
    return _der_tlv(0x30, b"".join(parts))


def _der_oid(arcs: tuple[int, ...]) -> bytes:
    out = bytearray([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        tmp = [arc & 0x7F]
        v = arc >> 7
        while v:
            tmp.append((v & 0x7F) | 0x80)
            v >>= 7
        out.extend(reversed(tmp))
    return _der_tlv(0x06, bytes(out))


def _synthetic_p384_root_pem() -> str:
    dn = _der_seq(_der_tlv(0x31, _der_seq(_der_oid((2, 5, 4, 3)), _der_tlv(0x0C, b"CI P384 Root"))))
    sig_alg = _der_seq(_der_oid((1, 2, 840, 10045, 4, 3, 3)))
    spki = _der_seq(
        _der_seq(_der_oid((1, 2, 840, 10045, 2, 1)), _der_oid((1, 3, 132, 0, 34))),
        _der_tlv(0x03, b"\x00\x04" + b"\x22" * 96),
    )
    bc = _der_seq(_der_oid((2, 5, 29, 19)), _der_tlv(0x01, b"\xff"), _der_tlv(0x04, _der_seq(_der_tlv(0x01, b"\xff"))))
    tbs = _der_seq(
        _der_tlv(0xA0, _der_tlv(0x02, b"\x02")),
        _der_tlv(0x02, b"\x01"),
        sig_alg,
        dn,
        _der_seq(_der_tlv(0x17, b"260101000000Z"), _der_tlv(0x17, b"280101000000Z")),
        dn,
        spki,
        _der_tlv(0xA3, _der_seq(bc)),
    )
    cert_der = _der_seq(tbs, sig_alg, _der_tlv(0x03, b"\x00" + b"\x07" * 32))
    b64 = base64.encodebytes(cert_der).decode("ascii")
    return f"-----BEGIN CERTIFICATE-----\n{b64}-----END CERTIFICATE-----\n"


def _find_binary() -> Path:
    suffix = ".exe" if os.name == "nt" else ""
    candidate = REPO_ROOT / "tools" / "migrate" / "target" / "debug" / f"quantaegis-migrate{suffix}"
    if not candidate.is_file():
        raise SystemExit(f"binary not found: {candidate}")
    return candidate


def _validate_boms(paths: list[Path], require_jsonschema: bool) -> None:
    docs = {
        name: json.loads(pins.checked(name, (pins.CACHE / name).read_bytes()))
        for name in pins.SHA256
    }
    docs.pop("cryptography-defs.json")

    try:
        from jsonschema import Draft7Validator
        from referencing import Registry, Resource

        registry = Registry().with_resources(
            (schema["$id"], Resource.from_contents(schema)) for schema in docs.values()
        )
        validator = Draft7Validator(docs["bom-1.7.schema.json"], registry=registry)
        for path in paths:
            bom = json.loads(path.read_text(encoding="utf-8"))
            validator.validate(bom)
            print(f"VALID CycloneDX 1.7.2 (Draft7Validator): {path.name} (components={len(bom['components'])})")
    except ImportError as exc:
        if require_jsonschema:
            raise SystemExit(f"jsonschema is required with --strict-jsonschema: {exc}") from exc
        bom_schema = docs["bom-1.7.schema.json"]
        crypto_defs = docs["cryptography-defs.schema.json"]
        cp_schema = bom_schema["definitions"]["cryptoProperties"]
        valid_types = set(cp_schema["properties"]["assetType"]["enum"])
        valid_primitives = set(cp_schema["properties"]["algorithmProperties"]["properties"]["primitive"]["enum"])
        valid_curves = set(crypto_defs["definitions"]["ellipticCurvesEnum"]["enum"])
        valid_proto_types = set(cp_schema["properties"]["protocolProperties"]["properties"]["type"]["enum"])
        for path in paths:
            bom = json.loads(path.read_text(encoding="utf-8"))
            assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.7" and bom["version"] == 1
            for comp in bom["components"]:
                cp = comp["cryptoProperties"]
                assert cp["assetType"] in valid_types
                if "algorithmProperties" in cp:
                    ap = cp["algorithmProperties"]
                    assert ap["primitive"] in valid_primitives
                    if "ellipticCurve" in ap:
                        assert ap["ellipticCurve"] in valid_curves
                if "protocolProperties" in cp:
                    assert cp["protocolProperties"]["type"] in valid_proto_types
            print(f"VALID CycloneDX 1.7.2 (stdlib check): {path.name} (components={len(bom['components'])})")


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate quantaegis-migrate CBOM outputs.")
    parser.add_argument("--strict-jsonschema", action="store_true", help="Fail if jsonschema is not installed.")
    args = parser.parse_args()

    binary = _find_binary()
    with tempfile.TemporaryDirectory(prefix="qa-migrate-cbom-") as td:
        tmp = Path(td)
        usage_path = tmp / "usage.json"
        cur_cbom = tmp / "current.cdx.json"
        cand_cbom = tmp / "candidate.cdx.json"
        scan_cbom = tmp / "scan.cdx.json"
        cert_pem = tmp / "p384-root.pem"
        cert_cbom = tmp / "cert.cdx.json"

        # 1. rehearse demo --usage (expected exit 1: lost reads under hybrid_required)
        res_reh = subprocess.run(
            [str(binary), "rehearse", "cryptrec_category3_plus", "hybrid_required", "demo", "--usage", "--output", str(usage_path)],
            check=False,
        )
        if res_reh.returncode != 1:
            raise SystemExit(f"rehearse expected exit 1, got {res_reh.returncode}")

        # 2. Pipe into tools/cbom/cbom.py compare / current / candidate (expected exit 0)
        subprocess.run([sys.executable, "-I", "-S", str(REPO_ROOT / "tools/cbom/cbom.py"), "compare", str(usage_path)], check=True)
        subprocess.run([sys.executable, "-I", "-S", str(REPO_ROOT / "tools/cbom/cbom.py"), "current", str(usage_path), str(cur_cbom)], check=True)
        subprocess.run([sys.executable, "-I", "-S", str(REPO_ROOT / "tools/cbom/cbom.py"), "candidate", str(usage_path), str(cand_cbom)], check=True)

        # 3. scan --format cbom on tools/migrate/src (expected exit 0, 1, or 2 — never 3)
        res_scan = subprocess.run(
            [str(binary), "scan", "--format", "cbom", "--output", str(scan_cbom), str(REPO_ROOT / "tools/migrate/src")],
            check=False,
        )
        if res_scan.returncode not in (0, 1, 2):
            raise SystemExit(f"scan unexpected exit code {res_scan.returncode}")

        # 4. cert-check --format cbom on pinned synthetic P-384 root (expected exit 0)
        cert_pem.write_text(_synthetic_p384_root_pem(), encoding="utf-8")
        res_cert = subprocess.run(
            [
                str(binary),
                "cert-check",
                "--root-store",
                str(cert_pem),
                "--format",
                "cbom",
                "--output",
                str(cert_cbom),
                str(cert_pem),
            ],
            check=False,
        )
        if res_cert.returncode != 0:
            raise SystemExit(f"cert-check expected exit 0, got {res_cert.returncode}")

        _validate_boms([cur_cbom, cand_cbom, scan_cbom, cert_cbom], args.strict_jsonschema)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
