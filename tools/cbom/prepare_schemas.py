"""Explicit setup for the schema tests only. No usage documents are read."""

import hashlib
from pathlib import Path

# CycloneDX/specification release 1.7.2. Include even references that this
# particular export does not exercise (JSF 0.82 and SPDX v1.1-3.29.0).
COMMIT = "349314a9d7671d7d2ca5b711a725f49a73979da6"
CACHE = Path(__file__).resolve().parents[2] / ".cache" / "cbom"
SHA256 = {
    "bom-1.7.schema.json": "73308edec3ab2d38bfffd993e96a042b594314143b6971a6e9ed98bbb6bd76ce",
    "cryptography-defs.schema.json": "027b059a729a06d591bac79a584ef04f83fc32d91a826fdba6ad3c98a10e5b44",
    "cryptography-defs.json": "cc1708791ff88378893d75928a48568d92e25f010c8bdd5eda403470a1961146",
    "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
    "spdx.schema.json": "4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359",
}


def checked(name: str, data: bytes) -> bytes:
    if hashlib.sha256(data).hexdigest() != SHA256[name]:
        raise ValueError(f"Wrong SHA-256 for {name}")
    return data


if __name__ == "__main__":
    from urllib.request import urlopen

    base = f"https://raw.githubusercontent.com/CycloneDX/specification/{COMMIT}/schema/"
    CACHE.mkdir(parents=True, exist_ok=True)
    for filename in SHA256:
        with urlopen(base + filename, timeout=30) as response:
            raw = checked(filename, response.read(1 << 20))
        (CACHE / filename).write_bytes(raw)
        print(f"Verified {filename}")
