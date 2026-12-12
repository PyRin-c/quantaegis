"""Verify one detached Pure ML-DSA-65 signature offline using a pinned SPKI."""

import argparse
import hashlib
from pathlib import Path
import re
import sys

from quantaegis import (
    MlDsa65,
    ml_dsa_public_from_spki_der,
    ml_dsa_public_from_spki_pem,
    ml_dsa_public_to_spki_der,
    ml_dsa_public_to_spki_pem,
)


def read_bounded(path: Path, limit: int) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("oversized input")
    return data


def pinned_key(data: bytes, encoding: str, pin: str) -> bytes:
    """Require one RFC 9881 §§2,4 SPKI and its independently provisioned DER pin."""
    if encoding == "der":
        algorithm, pk = ml_dsa_public_from_spki_der(data)
    elif encoding == "pem":
        pem = data.decode("ascii").replace("\r\n", "\n")
        algorithm, pk = ml_dsa_public_from_spki_pem(pem)
        # The SDK can extract one block from a longer document. Require the
        # complete file to match its canonical output, allowing a final newline.
        canonical = ml_dsa_public_to_spki_pem(algorithm, pk)
        if pem not in (canonical, canonical.removesuffix("\n")):
            raise ValueError("expected one canonical PUBLIC KEY block")
    else:
        raise ValueError("unknown encoding")

    if algorithm != "ML-DSA-65":
        raise ValueError("expected ML-DSA-65")
    der = ml_dsa_public_to_spki_der(algorithm, pk)
    if encoding == "der" and data != der:
        raise ValueError("expected one canonical DER object")
    if not re.fullmatch("[0-9a-fA-F]{64}", pin) or hashlib.sha256(der).hexdigest() != pin.lower():
        raise ValueError("untrusted public key")
    return pk


def message_mu(pk: bytes, message: Path) -> bytes:
    """Stream the original bytes for Pure ML-DSA (FIPS 204 Alg. 3, 8 and RFC 9881 App. D)."""
    hasher = MlDsa65.mu_hasher(pk, ctx=b"")
    with message.open("rb") as stream:
        while chunk := stream.read(64 * 1024):
            hasher.update(chunk)
    return hasher.finalize()


def verify(key: Path, encoding: str, pin: str, message: Path, signature: Path) -> None:
    """Verify only the representative recomputed locally from the pinned key and file."""
    pk = pinned_key(read_bounded(key, 8192), encoding, pin)
    sig = read_bounded(signature, MlDsa65.SIG_LEN)
    if len(sig) != MlDsa65.SIG_LEN:
        raise ValueError("incorrect signature length")
    MlDsa65.verify_mu(pk, message_mu(pk, message), sig)


class StoreOnce(argparse.Action):
    """Reject repeated options before they can replace a trusted value."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: object,
        option_string: str | None = None,
    ) -> None:
        if getattr(namespace, self.dest, None) is not None:
            raise argparse.ArgumentError(self, "specify this option only once")
        setattr(namespace, self.dest, values)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--key", action=StoreOnce, required=True, type=Path, help="SPKI public key file")
    parser.add_argument("--format", action=StoreOnce, required=True, choices=("der", "pem"))
    parser.add_argument("--pin", action=StoreOnce, required=True, help="trusted SHA-256 of SPKI DER in hex")
    parser.add_argument("--message", action=StoreOnce, required=True, type=Path, help="original binary file")
    parser.add_argument("--signature", action=StoreOnce, required=True, type=Path, help="raw detached signature")
    args = parser.parse_args()
    try:
        verify(args.key, args.format, args.pin, args.message, args.signature)
    except (OSError, ValueError):
        # Includes QuantAegisError (a ValueError). Never log input bytes.
        print("Verification failed", file=sys.stderr)
        return 1
    print("Verified Pure ML-DSA-65")
    return 0


if __name__ == "__main__":
    sys.exit(main())
