"""Exercise the real CLI, Python extension and Wasm using the same disposable bytes."""
from base64 import b64decode
from dataclasses import dataclass, replace
import json
from pathlib import Path
import subprocess
import sys
import tempfile

if not __debug__:
    raise SystemExit(
        "Python optimization disables assertions. "
        "Run python -B examples/migration-check/verify.py from the repository root."
    )

HERE = Path(__file__).resolve().parent
ARCHIVE = HERE.parents[2] / "crates/quantaegis-sdk/tests/fixtures/envelope_v1"
VECTORS = HERE.parents[2] / "tests/vectors"
_, package, cli, wasm = sys.argv
sys.path.insert(0, package)
import quantaegis as qa

CURRENT = qa.SecurityPolicy.CRYPTREC_CATEGORY3_PLUS.value
HYBRID = qa.SecurityPolicy.HYBRID_REQUIRED.value
COMPOSITE = "MLDSA65-Ed25519-SHA512"
AAD = b"private-record-marker"
DATA = b"never-print-plaintext-marker"
INNER = b"quantaegis-vault-cli-v1"
OUTER = b"quantaegis-migration-envelope-v1"


def field(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def flip(data: bytes) -> bytes:
    return data[:-1] + bytes([data[-1] ^ 1])


def public_vector(filename: str, case: int) -> dict[str, str]:
    target = f"tc={case}"
    lines = []
    with (VECTORS / filename).open(encoding="utf-8") as source:
        for raw in source:
            line = raw.rstrip("\n")
            if not line:
                if target in lines:
                    break
                lines.clear()
            elif not line.startswith("#"):
                lines.append(line)
    if target in lines:
        return dict(line.split("=", 1) for line in lines)
    raise AssertionError(f"missing test vector {filename} tc={case}")


@dataclass(frozen=True, repr=False)
class Fixture:
    kind: str
    env: bytes
    qask_vector: bytes
    aad: bytes = AAD
    vk: bytes = b""
    sig: bytes = b""

    def row(self) -> bytes:
        fields = [self.aad, self.env]
        if self.kind == "signed":
            fields.append(self.sig)
        return (" ".join(x.hex() or "-" for x in fields) + "\n").encode()


def fixtures():
    # Expectations describe operations in the order (open, verify).
    ok = ("pass", "pass")
    bare = ("pass", "absent")
    bad = ("auth", "absent")
    # The CLI requires regular files. Only published test vectors (or their
    # deliberate corruptions) go into recipient files, never fresh private keys.
    xwing = public_vector("xwing_draft11.txt", 2)
    pk = qa.AgileKem.public_from_raw("X-Wing", b64decode(xwing["pk"], validate=True))
    sk = qa.AgileKem.secret_from_raw("X-Wing", b64decode(xwing["sk"], validate=True))
    recipient = qa.AgileKem.secret_from_raw("X-Wing", (ARCHIVE / "recipient.bin").read_bytes())
    assert sk != recipient  # The archived QAEN samples use X-Wing tc=1.
    mlkem = public_vector("acvp_fips203_mlkem.txt", 86)
    assert (mlkem["fn"], mlkem["param"]) == ("decapsulation", "ML-KEM-768")
    dk = b64decode(mlkem["dk"], validate=True)
    # FIPS 203, Algorithm 16, line 2: dk_PKE || ek || H(ek) || z.
    ek = dk[-(qa.MlKem768.EK_LEN + 64):-64]
    old_pk = qa.AgileKem.public_from_raw("ML-KEM-768", ek)
    old_sk = qa.AgileKem.secret_from_raw("ML-KEM-768", dk)
    vk, signing = qa.AgileSignature.generate_keypair(COMPOSITE)
    message = field(b"\x01") + field(AAD) + field(DATA)
    wire = qa.AgileSignature.sign(signing, message, ctx=INNER)
    frame = message + field(qa.AgileSignature.signature_to_raw(wire))

    def vault(public: bytes, qask_vector: bytes, inner: bytes) -> Fixture:
        return Fixture("vault", qa.Envelope.seal(public, inner, aad=AAD), qask_vector, vk=vk)

    yield "legacy-vault", vault(old_pk, old_sk, frame), ok, ("policy", "blocked")
    yield "hybrid-vault", vault(pk, sk, frame), ok, ok
    invalid_inner = ("pass", "invalid")
    yield "tampered-inner", vault(pk, sk, flip(frame)), invalid_inner, invalid_inner
    env = qa.Envelope.seal(pk, DATA, aad=AAD, aead="chacha20-poly1305")
    item = Fixture("qaen", env, sk)
    yield "bare", item, bare, bare
    yield "wrong-aad", replace(item, aad=b"wrong"), bad, bad
    yield "tag", replace(item, env=flip(env)), bad, bad
    yield "wrong-recipient", replace(item, qask_vector=recipient), bad, bad
    yield "truncated", replace(item, env=env[:20]), ("malformed", "absent"), ("malformed", "absent")
    unknown = ("unsupported", "absent")
    yield "unknown-kem", replace(item, env=env[:5] + b"\xff\xff" + env[7:]), unknown, unknown
    yield "unknown-aead", replace(item, env=env[:7] + b"\xff" + env[8:]), unknown, unknown
    signed = replace(item, kind="signed", vk=vk, sig=qa.AgileSignature.sign(signing, env, ctx=OUTER))
    yield "outer", signed, ok, ok
    invalid = ("blocked", "invalid")
    yield "tampered-outer", replace(signed, sig=flip(signed.sig)), invalid, invalid
    yield "wrong-verifier", replace(signed, vk=qa.AgileSignature.generate_keypair(COMPOSITE)[0]), invalid, invalid
    yield "missing-outer", replace(signed, sig=b""), ("blocked", "missing"), ("blocked", "missing")
    vk65, signing65 = qa.AgileSignature.generate_keypair("ML-DSA-65")
    yield "pure-outer", replace(signed, vk=vk65, sig=qa.AgileSignature.sign(signing65, env, ctx=OUTER)), ok, ("blocked", "policy")
    for name in ["aes-256-gcm", "chacha20-poly1305"]:
        blob = (ARCHIVE / f"corpus/{name}.bin").read_bytes()
        yield name, Fixture("qaen", blob, recipient, b"quantaegis-fuzz-aad"), bare, bare

    # Corrupt one key header at a time, keeping the signed envelope intact.
    for label, mutate in [
        ("unknown-key", lambda k: k[:5] + b"\xff\xff" + k[7:]),
        ("version-key", lambda k: k[:4] + b"\xff" + k[5:]),
        ("short-key", lambda k: k[:-1]),
    ]:
        yield label + "-qask", replace(signed, qask_vector=mutate(sk)), (label, "pass"), (label, "pass")
        yield label + "-qavk", replace(signed, vk=mutate(vk)), ("blocked", label), ("blocked", label)

    def short_ct(blob: bytes) -> bytes:
        size = int.from_bytes(blob[8:10], "big")
        return blob[:8] + (size - 1).to_bytes(2, "big") + blob[10:]

    # The envelope still parses. Verify both the key checks and policy precedence.
    old = short_ct(qa.Envelope.seal(old_pk, DATA, aad=AAD))
    damaged = Fixture("qaen", old, old_sk)
    denied = ("policy", "absent")
    yield "length", damaged, ("length", "absent"), denied
    yield "length-mismatch", replace(damaged, qask_vector=sk), ("invalid-key", "absent"), denied
    unknown_sk = old_sk[:5] + b"\xff\xff" + old_sk[7:]
    yield "length-unknown-key", replace(damaged, qask_vector=unknown_sk), ("unknown-key", "absent"), denied
    yield "length-key-policy", replace(item, env=short_ct(env), qask_vector=old_sk), ("invalid-key", "absent"), denied
    outer = replace(damaged, kind="signed", vk=vk, sig=qa.AgileSignature.sign(signing, old, ctx=OUTER))
    yield "signed-length", outer, ("length", "pass"), ("policy", "pass")
    yield "signed-length-bad-signature", replace(outer, sig=flip(outer.sig)), invalid, invalid


def python_check(f: Fixture, policy: str):
    if f.kind == "signed":
        if not f.sig:
            return "blocked", "missing"
        try:
            qa.AgileSignature.verify(f.vk, f.env, f.sig, ctx=OUTER, policy=policy)
        except qa.PolicyViolationError:
            return "blocked", "policy"
        except qa.UnsupportedAlgorithmError:
            return "blocked", "unknown-key"
        except qa.InvalidKeyError:
            return "blocked", "invalid-key"
        except qa.VerificationError:
            return "blocked", "invalid"
    verify = {"vault": "blocked", "signed": "pass", "qaen": "absent"}[f.kind]
    try:
        qa.Envelope.inspect(f.env)
    except qa.UnsupportedAlgorithmError:
        return "unsupported", verify
    except qa.DecryptionError:
        return "malformed", verify
    try:
        frame = qa.Envelope.open(f.qask_vector, f.env, aad=f.aad, policy=policy)
    except qa.PolicyViolationError:
        return "policy", verify
    except qa.UnsupportedAlgorithmError:
        return "unknown-key", verify
    except qa.InvalidKeyError:
        return "invalid-key", verify
    except qa.DecryptionError:
        # Python does not distinguish bad KEM length from authentication failure.
        return "decryption-error", verify
    if f.kind == "vault":
        # These synthetic frames all have the same known canonical message.
        msg = field(b"\x01") + field(f.aad) + field(DATA)
        raw = frame[len(msg) + 4:]
        assert frame == msg + field(raw)
        signature = qa.AgileSignature.signature_from_raw(COMPOSITE, raw, policy=policy)
        try:
            qa.AgileSignature.verify(f.vk, msg, signature, ctx=INNER, policy=policy)
            verify = "pass"
        except qa.VerificationError:
            verify = "invalid"
    return "pass", verify


def wasm_check(f: Fixture, policy: str):
    # Only public vectors and synthetic records go over the local child pipe.
    case = dict(mode=f.kind, policy=policy, env=f.env.hex(), sk=f.qask_vector.hex(), aad=f.aad.hex(),
                vk=qa.AgileSignature.verifying_to_raw(f.vk).hex() if f.vk else "",
                sig=qa.AgileSignature.signature_to_raw(f.sig).hex() if f.sig else "",
                algorithm=qa.AgileSignature.inspect_signature(f.sig) if f.sig else "")
    proc = subprocess.run(["node", HERE / "peer.mjs", wasm], input=json.dumps(case).encode(),
                          capture_output=True, timeout=30)
    if proc.returncode:
        raise RuntimeError("Wasm peer failed")
    return tuple(json.loads(proc.stdout))


UNKNOWN = {"blocked", "absent", "unsupported", "unknown-key", "version-key", "no-key", "no-vk"}


def read_result(pair):
    opened, verified = pair
    if opened == "blocked" or (opened == "pass" and verified != "absent"):
        return verified
    return opened


def check_counts(line, operation, status, kind):
    reasons = {
        "blocked": "Blocked", "policy": "Policy", "auth": "Authentication",
        "malformed": "Malformed", "length": "Malformed", "absent": "NoSignature",
        "missing": "MissingSignature", "unsupported": "Unsupported",
        "unknown-key": "Unsupported", "version-key": "Unsupported",
        "invalid-key": "InvalidKey", "short-key": "InvalidKey",
        "invalid": "Signature" if kind == "signed" else "VaultFrameOrSignature",
        "no-key": "MissingRecipient", "no-vk": "MissingVerifier",
    }
    result = "pass" if status == "pass" else "unknown" if status in UNKNOWN else "reject"
    expected = [operation] + [f"{k}={2 if k == result else 0}" for k in ("pass", "reject", "unknown")]
    if status != "pass":
        expected.append(reasons[status] + "=2")
    assert line.split() == expected, (operation, status)


def expected_rows(f: Fixture, profile, pair):
    opened, verified = pair
    try:
        kem, aead, _ = qa.Envelope.inspect(f.env)
    except (qa.UnsupportedAlgorithmError, qa.DecryptionError):
        kem = aead = "unknown"
    sig = "unknown"
    if f.kind == "vault" and verified == "pass":
        sig = COMPOSITE
    if f.kind == "signed" and f.sig and verified != "unsupported":
        sig = qa.AgileSignature.inspect_signature(f.sig)

    def row(role, algorithm, status):
        claim = "unverified" if algorithm == "unknown" else "declared"
        if status == "pass":
            evidence, decision = "verified", "allow"
        elif status in ("absent", "missing"):
            evidence, decision = "absent", ("unknown" if status == "absent" else "reject")
        elif status in UNKNOWN:
            evidence, decision = claim, "unknown"
        elif status in ("policy", "invalid-key", "short-key"):
            evidence, decision = claim, "reject"
        else:
            evidence, decision = "failed", "reject"
        return dict(profile=profile, role=role, algorithm=algorithm,
                    evidence=evidence, decision=decision, count=2)

    yield row("kem", kem, opened)
    yield row("aead", aead, opened if opened in ("pass", "auth") else "blocked")
    yield row("signature", sig, verified)


def cli_check(f: Fixture, current, candidate) -> None:
    before, after = map(read_result, (current, candidate))
    lost = before == "pass" and after not in UNKNOWN and after != "pass"
    uncertain = before == "pass" and after in UNKNOWN
    incomplete = before != "pass" or after != "pass"
    expected = 1 if lost else 2 if incomplete else 0

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        args = [cli, CURRENT, HYBRID, f.kind]
        for flag, value in [("--recipient", f.qask_vector), ("--trusted", f.vk)]:
            if value:
                path = root / ("private-filename" + flag)
                path.write_bytes(value)
                args.extend([flag, str(path)])
        source = root / "batch"
        source.write_bytes(f.row() * 2)

        def snapshot():
            return {p.name: p.read_bytes() for p in root.iterdir()}

        original = snapshot()

        def invoke(*flags: str) -> bytes:
            with source.open("rb") as stdin:
                proc = subprocess.run([*args, *flags], cwd=root, stdin=stdin, capture_output=True, timeout=30)
            assert proc.returncode == expected and not proc.stderr
            assert original == snapshot()
            for value in [DATA, f.aad, f.qask_vector, f.vk, f.sig, f.env, b"private-filename", str(root).encode()]:
                if len(value) > 8:
                    assert value not in proc.stdout and value.hex().encode() not in proc.stdout
            return proc.stdout

        human = invoke().decode().splitlines()
        assert human[0] == (f"records=2 lost_reads={2 * lost} read_became_unknown={2 * uncertain} "
                            f"incomplete_pairs={2 * incomplete}")
        usage = json.loads(invoke("--usage"))
        assert set(usage) == {"schema", "observations"} and usage["schema"] == "quantaegis-usage-v1"
        rows = usage["observations"]
        assert len(rows) == 6 and all(type(r["count"]) is int for r in rows)
        for index, (profile, pair) in enumerate([("current", current), ("candidate", candidate)]):
            lines = human[2 + 6 * index:7 + 6 * index]
            check_counts(lines[2], "open", pair[0], f.kind)
            check_counts(lines[3], "verify", pair[1], f.kind)
            check_counts(lines[4], "read", read_result(pair), f.kind)
            for expected_row in expected_rows(f, profile, pair):
                assert expected_row in rows, (profile, expected_row["role"], pair)


def cli_errors_and_contract(legacy: Fixture) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        key = root / "private-recipient"
        vk = root / "private-verifier"
        vk.write_bytes(legacy.vk)
        keys = ["--recipient", str(key), "--trusted", str(vk)]

        def run(batch: bytes, *args: str):
            return subprocess.run([cli, CURRENT, *args], input=batch, capture_output=True,
                                  cwd=root, timeout=30)

        failures = [
            (b"", [HYBRID, "qaen"]),
            (legacy.row() + b"private-bad-row", [HYBRID, "qaen"]),
            (b"- 00\n" * 257, [HYBRID, "qaen"]),
            (b"- 00", ["private-policy", "qaen"]),
            (b"- 00", [HYBRID, "vault", "--recipient", str(root / "private-missing")]),
        ]
        key.write_bytes(b"K" * 4097)
        failures.append((legacy.row(), [HYBRID, "vault", *keys]))
        for batch, args in failures:
            proc = run(batch, *args, "--usage")
            assert proc.returncode == 3 and not proc.stdout
            assert proc.stderr.startswith(b"migration-check: ") and b"private" not in proc.stderr
            assert str(root).encode() not in proc.stderr and b"KKKK" not in proc.stderr

        key.write_bytes(legacy.qask_vector)
        mixed = legacy.row() + replace(legacy, env=flip(legacy.env)).row()
        proc = run(mixed, HYBRID, "vault", *keys)
        assert proc.returncode == 1 and b"records=2 lost_reads=1 " in proc.stdout
        assert b"Authentication=1" in proc.stdout
        proc = run(legacy.row(), CURRENT, "vault", *keys, "--usage")
        assert proc.returncode == 0
        sample = json.loads((HERE / "usage-v1.json").read_bytes())
        assert sample["observations"][0] in json.loads(proc.stdout)["observations"]


def check_endings(f: Fixture) -> None:
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        key, batch = root / "recipient", root / "batch"
        key.write_bytes(f.qask_vector)
        args = [cli, CURRENT, HYBRID, "qaen", "--recipient", str(key)]
        for ending in (b"\n", b"\r\n", b"", b"\r"):
            # A malformed final line must suppress even a valid first row.
            data = f.row() + f.row().removesuffix(b"\n") + ending
            batch.write_bytes(data)
            for extra in ([], ["--usage"]):
                with batch.open("rb") as stream:
                    p = subprocess.run(args + extra, stdin=stream, cwd=root, capture_output=True, timeout=30)
                if ending == b"\r":
                    assert p.returncode == 3 and not p.stdout and p.stderr.startswith(b"migration-check: ")
                else:
                    assert p.returncode == 0 and not p.stderr
                    if extra:
                        assert [r["count"] for r in json.loads(p.stdout)["observations"]] == [2] * 6
                    else:
                        assert p.stdout.startswith(b"records=2 lost_reads=0 ")
                assert batch.read_bytes() == data and key.read_bytes() == f.qask_vector
                assert set(root.iterdir()) == {key, batch}


def main() -> None:
    rust = python = node = skipped = 0
    # Compare only what each binding exposes, without guessing the cause from text.
    py_labels = {"length": "decryption-error", "auth": "decryption-error",
                 "short-key": "invalid-key", "version-key": "invalid-key"}
    wasm_labels = {"length": "length-error", "short-key": "length-error",
                   "unknown-key": "unsupported"}
    for name, fixture, current, candidate in fixtures():
        print(f"checking {name}", flush=True)
        if name == "legacy-vault":
            cli_errors_and_contract(fixture)
        cli_check(fixture, current, candidate)
        rust += 2
        for policy, expected in [(CURRENT, current), (HYBRID, candidate)]:
            py_expected = tuple(py_labels.get(s, s) for s in expected)
            assert python_check(fixture, policy) == py_expected, (name, policy, "Python")
            python += 1
            if name.endswith("-qavk") or (name == "pure-outer" and policy == HYBRID):
                # Wasm has no QAVK parser or signature policy gate.
                print(f"Wasm unverified: {name} under {policy}")
                skipped += 1
                continue
            wasm_expected = tuple(wasm_labels.get(s, s) for s in expected)
            assert wasm_check(fixture, policy) == wasm_expected, (name, policy, "Wasm")
            node += 1
        if name == "outer":
            cli_check(replace(fixture, vk=b""), ("blocked", "no-vk"), ("blocked", "no-vk"))
            cli_check(replace(fixture, qask_vector=b""), ("no-key", "pass"), ("no-key", "pass"))
            unknown_sig = fixture.sig[:5] + b"\xff\xff" + fixture.sig[7:]
            cli_check(replace(fixture, sig=unknown_sig), ("blocked", "unsupported"), ("blocked", "unsupported"))
            rust += 6
        if name == "bare":
            check_endings(fixture)
            unknown = ("unsupported", "absent")
            cli_check(replace(fixture, env=b"QAEN\xff" + fixture.env[5:]), unknown, unknown)
            cli_check(replace(fixture, qask_vector=b""), ("no-key", "absent"), ("no-key", "absent"))
            rust += 4
        if name in ("length", "signed-length"):
            cli_check(replace(fixture, qask_vector=b""), current, candidate)
            rust += 2
    print("Passed 8 additional CLI checks and 4 line endings in both output modes")
    print(f"Passed profile checks: Rust {rust}, Python {python}, Wasm {node} ({skipped} unverified)")


if __name__ == "__main__":
    main()
