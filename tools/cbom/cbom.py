"""Offline comparison and CycloneDX 1.7 export of QuantAegis usage v1."""

import json
import sys
from collections import Counter
from typing import BinaryIO, NamedTuple, NoReturn, TextIO

PROFILES = ("current", "candidate")
EVIDENCE = ("verified", "declared", "failed", "unverified", "absent")
DECISIONS = ("allow", "reject", "unknown")
MAX_BYTES = 1 << 20
MAX_GROUPS = 4096
MAX_COUNT = (1 << 32) - 1

# SDK algorithm.rs name() -> CycloneDX 1.7 algorithm properties. The two
# hybrids have no family in the pinned registry. Never split them into assets.
ALGORITHMS = {
    "kem": {
        **{
            f"ML-KEM-{p}": {"algorithmFamily": "ML-KEM", "parameterSetIdentifier": p}
            for p in ("512", "768", "1024")
        },
        "X-Wing": {},
    },
    "aead": {
        "AES-256-GCM": {
            "algorithmFamily": "AES",
            "parameterSetIdentifier": "256",
            "mode": "gcm",
        },
        "ChaCha20-Poly1305": {"algorithmFamily": "ChaCha20"},
    },
    "signature": {
        **{
            f"ML-DSA-{p}": {"algorithmFamily": "ML-DSA", "parameterSetIdentifier": p}
            for p in ("44", "65", "87")
        },
        **{
            f"SLH-DSA-SHAKE-{p}": {
                "algorithmFamily": "SLH-DSA",
                "parameterSetIdentifier": f"SHAKE-{p}",
            }
            for p in ("128s", "128f", "192s", "192f", "256s", "256f")
        },
        "MLDSA65-Ed25519-SHA512": {},
    },
}
PRIMITIVES = {"kem": "kem", "aead": "ae", "signature": "signature"}


class Group(NamedTuple):
    role: str
    algorithm: str
    evidence: str
    decision: str


Usage = dict[str, dict[Group, int]]


def check_limits(data: bytes | bytearray) -> None:
    """Limit containers before the JSON decoder allocates or recurses."""
    if len(data) > MAX_BYTES:
        raise ValueError
    limits = (2, MAX_GROUPS, 6)
    remaining: list[int] = []
    quoted = escaped = False
    for byte in data:
        if escaped:
            escaped = False
        elif quoted and byte == ord("\\"):
            escaped = True
        elif byte == ord('"'):
            quoted = not quoted
        elif not quoted and byte in b"[{":
            # v1 permits only root object -> observations array -> row.
            depth = len(remaining)
            if depth >= len(limits) or byte != b"{[{"[depth]:
                raise ValueError
            remaining.append(limits[depth])
        elif not quoted and byte == ord(","):
            if not remaining or remaining[-1] <= 1:
                raise ValueError
            remaining[-1] -= 1
        elif not quoted and byte in b"]}":
            if not remaining:
                raise ValueError
            remaining.pop()


def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def reject_number(_: str) -> NoReturn:
    raise ValueError


def count_token(token: str) -> int:
    if len(token) > 10:
        raise ValueError
    return int(token)


def read_usage(stream: BinaryIO) -> Usage:
    # A short read can end at a temporary gap, even after a valid JSON value.
    # Require EOF and reserve just one byte to detect an oversized document.
    data = bytearray()
    while len(data) <= MAX_BYTES:
        chunk = stream.read(min(64 * 1024, MAX_BYTES + 1 - len(data)))
        if chunk is None:  # Would block. Do not poll or change the input mode.
            raise OSError
        if not chunk:
            break
        data.extend(chunk)
    check_limits(data)
    text = data.decode("utf-8")
    del data
    doc = json.loads(
        text,
        object_pairs_hook=unique_object,
        parse_int=count_token,
        parse_float=reject_number,
        parse_constant=reject_number,
    )
    del text
    if not isinstance(doc, dict) or doc.keys() != {"schema", "observations"}:
        raise ValueError
    rows = doc["observations"]
    if doc["schema"] != "quantaegis-usage-v1" or not isinstance(rows, list):
        raise ValueError
    usage: Usage = {profile: {} for profile in PROFILES}
    text_fields = ("profile", "role", "algorithm", "evidence", "decision")
    fields = {*text_fields, "count"}
    for row in rows:
        if not isinstance(row, dict) or row.keys() != fields:
            raise ValueError
        if not all(isinstance(row[k], str) for k in text_fields):
            raise ValueError
        profile, count = row["profile"], row["count"]
        if profile not in PROFILES or type(count) is not int or not 1 <= count <= MAX_COUNT:
            raise ValueError

        group = Group(row["role"], row["algorithm"], row["evidence"], row["decision"])
        role, name, evidence, decision = group
        if role not in ALGORITHMS or (name != "unknown" and name not in ALGORITHMS[role]):
            raise ValueError
        if evidence not in EVIDENCE or decision not in DECISIONS:
            raise ValueError
        if evidence == "verified" and name == "unknown":
            raise ValueError
        if evidence == "absent" and name != "unknown":
            raise ValueError
        if decision == "allow" and evidence != "verified":
            raise ValueError
        if group in usage[profile]:
            raise ValueError
        usage[profile][group] = count
    return usage


def compare(usage: Usage) -> str:
    current, candidate = usage["current"], usage["candidate"]
    groups = current.keys() | candidate.keys()
    lines = [
        "Observation counts per role. Delta = candidate - current.",
        "Only verified/allow rows enter each profile's CBOM.",
    ]
    if not groups:
        return "\n".join(lines + ["No observations."]) + "\n"

    for role in ALGORITHMS:
        rows = sorted(group for group in groups if group.role == role)
        if not rows:
            continue
        lines += [
            "",
            f"[{role}]",
            f"{'algorithm':22} {'evidence':10} {'decision':8} "
            f"{'current':>11} {'candidate':>11} {'delta':>12}",
        ]
        # Subtotals keep role, evidence AND policy decision separate.
        before: Counter[tuple[str, str]] = Counter()
        after: Counter[tuple[str, str]] = Counter()
        for group in rows:
            key = (group.evidence, group.decision)
            left, right = current.get(group, 0), candidate.get(group, 0)
            before[key] += left
            after[key] += right
            lines.append(format_row(group, left, right))
        lines.append("")
        for evidence, decision in sorted(before):
            key = (evidence, decision)
            subtotal = Group(role, "all algorithms", evidence, decision)
            lines.append(format_row(subtotal, before[key], after[key]))
    return "\n".join(lines) + "\n"


def format_row(group: Group, current: int, candidate: int) -> str:
    return (
        f"{group.algorithm:22} {group.evidence:10} {group.decision:8} "
        f"{current:11} {candidate:11} {candidate - current:+12}"
    )


def export(usage: Usage, profile: str) -> dict[str, object]:
    components = []
    for (role, name, evidence, decision), count in sorted(usage[profile].items()):
        if (evidence, decision) != ("verified", "allow"):
            continue
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"{profile}:{role}:{name}",
            "name": name,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": PRIMITIVES[role],
                    **ALGORITHMS[role][name],
                },
            },
            "properties": [{"name": "quantaegis:usage:count", "value": str(count)}],
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "metadata": {
            "properties": [
                {"name": "quantaegis:usage:profile", "value": profile},
                {"name": "quantaegis:usage:selection", "value": "verified/allow"},
            ],
        },
        "components": components,
    }


HELP = b"""Usage
  cbom.py compare INPUT
  cbom.py current INPUT [OUTPUT.cdx.json]
  cbom.py candidate INPUT [OUTPUT.cdx.json]
Use - for stdin. Omit OUTPUT to write JSON to stdout. Files must be new.
"""


def binary_stream(stream: TextIO | None) -> BinaryIO:
    if stream is None or stream.closed or not hasattr(stream, "buffer"):
        raise OSError
    return stream.buffer


def write_standard(stream: TextIO | None, data: bytes) -> None:
    # Use the raw writer (already unbuffered with -u). Otherwise a broken
    # pipe can leave bytes for a second flush at shutdown, changing exit to 120.
    buffer = binary_stream(stream)
    raw = getattr(buffer, "raw", buffer)
    remaining = memoryview(data)
    while remaining:
        written = raw.write(remaining)
        if not written:
            raise OSError
        remaining = remaining[written:]


def diagnose(message: bytes) -> None:
    try:
        write_standard(sys.stderr, message)
    except (OSError, MemoryError):
        pass  # Preserve the original exit status. Never fall back to stdout.


def main(args: list[str]) -> int:
    # The only paths are explicit operator arguments. Never echo exceptions,
    # filenames, untrusted keys or values, including in argument errors.
    try:
        if args in (["--help"], ["-h"]):
            write_standard(sys.stdout, HELP)
            return 0
        if not (
            (len(args) == 2 and args[0] == "compare")
            or (len(args) in (2, 3) and args[0] in PROFILES)
        ):
            diagnose(HELP)
            return 2

        mode, source = args[:2]
        for path in args[1:]:
            if "://" in path or path.replace("\\", "/").startswith("//"):
                raise ValueError
        # Read fresh inputs without buffering ahead of the one-byte size probe.
        if source == "-":
            stdin = binary_stream(sys.stdin)
            usage = read_usage(getattr(stdin, "raw", stdin))
        else:
            with open(source, "rb", buffering=0) as stream:
                usage = read_usage(stream)
        if mode == "compare":
            content = compare(usage)
        else:
            content = json.dumps(export(usage, mode), indent=2) + "\n"
        data = content.encode("utf-8")
        if len(args) == 3:
            with open(args[2], "xb") as output:
                output.write(data)
        else:
            write_standard(sys.stdout, data)
    # io.UnsupportedOperation also inherits from ValueError.
    except OSError:
        diagnose(b"Cannot read input or write output.\n")
        return 1
    except ValueError:
        diagnose(b"Invalid QuantAegis usage v1 input.\n")
        return 2
    except MemoryError:
        diagnose(b"Insufficient memory.\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
