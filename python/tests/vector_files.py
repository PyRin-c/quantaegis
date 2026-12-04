"""Read the repository's blank-line-separated key=value vector records."""

from pathlib import Path


def vector_blocks(filename):
    path = Path(__file__).resolve().parents[2] / "tests" / "vectors" / filename
    with path.open(encoding="ascii") as source:
        block = {}
        for line in source:
            line = line.strip()
            if line and not line.startswith("#"):
                key, value = line.split("=", 1)
                block[key] = value
            elif not line and block:
                yield block
                block = {}
        if block:
            yield block
