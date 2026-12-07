"""Python producer & peer for the QuantAegis C11 <-> Python quickstart.

Subcommands:
  sign-manifest  Compute SHA3-256 of a payload file, encode a canonical QAMG v1
                 manifest, and sign it with RFC 10073 MLDSA65-Ed25519-SHA512.
  xwing-exchange Run the normal-boundary Flow 2 exchange with a compiled C11
                 `quantaegis_quickstart xwing-responder` binary (only public `ek`
                 and public `ct` cross the process boundary; `ss` is never sent).

Memory-hygiene note:
  Python `bytes` objects returned by `quantaegis` (`sk`, `ss`) are immutable and
  owned by the Python allocator, so neither QuantAegis nor this script can
  explicitly zeroize them. Keep their lifetime short and avoid extra copies.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys

from quantaegis import MlDsa65Ed25519, XWing, sha3_256

from manifest_format import DEFAULT_MANIFEST_CTX, PAYLOAD_MAX_BYTES, encode_manifest


def sign_manifest_files(
    *,
    payload_path: Path,
    product: str,
    version: str,
    out_dir: Path,
    ctx: bytes = DEFAULT_MANIFEST_CTX,
) -> tuple[Path, Path, Path]:
    """Signs a canonical manifest for `payload_path` and writes pk, manifest, and sig."""
    payload = payload_path.read_bytes()
    if len(payload) > PAYLOAD_MAX_BYTES:
        raise ValueError(
            f"payload size {len(payload)} exceeds C11 one-shot hash cap ({PAYLOAD_MAX_BYTES} bytes)"
        )

    digest = sha3_256(payload)
    manifest = encode_manifest(product, version, digest)

    pk, sk = MlDsa65Ed25519.keygen()
    assert len(pk) == MlDsa65Ed25519.PK_LEN == 1984
    sig = MlDsa65Ed25519.sign(sk, manifest, ctx=ctx)
    assert len(sig) == MlDsa65Ed25519.SIG_LEN == 3373
    del sk

    out_dir.mkdir(parents=True, exist_ok=True)
    pk_path = out_dir / "pinned_pk.bin"
    manifest_path = out_dir / "manifest.bin"
    sig_path = out_dir / "manifest.sig"

    pk_path.write_bytes(pk)
    manifest_path.write_bytes(manifest)
    sig_path.write_bytes(sig)
    return pk_path, manifest_path, sig_path


def run_xwing_exchange(c_binary: Path) -> None:
    """Runs Flow 2 (normal mode): C11 keygen -> Python XWing.encaps -> C11 decaps.

    Only public `ek` (1,216 B) and public `ct` (1,120 B) cross the process boundary.
    The derived shared secret `ss` is never transmitted or printed.
    """
    proc = subprocess.Popen(
        [str(c_binary), "xwing-responder"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    try:
        ek_line = proc.stdout.readline()
        if not ek_line.startswith("EK "):
            err = proc.stderr.read()
            raise RuntimeError(f"Unexpected C11 responder output: {ek_line!r}; stderr={err!r}")
        ek = bytes.fromhex(ek_line[3:].strip())
        if len(ek) != XWing.EK_LEN:
            raise ValueError(f"Expected {XWing.EK_LEN}-byte X-Wing ek, got {len(ek)}")
        XWing.validate_ek(ek)

        ct, ss = XWing.encaps(ek)
        assert len(ct) == XWing.CT_LEN == 1120
        assert len(ss) == XWing.SHARED_SECRET_LEN == 32
        # Production code derives a symmetric session key (e.g. via HKDF/SHAKE) and
        # authenticates the peer via an AEAD tag or MAC before trusting the exchange.
        # Here we release `ss` immediately without transmitting or printing it.
        del ss

        proc.stdin.write(f"CT {ct.hex()}\n")
        proc.stdin.flush()
        proc.stdin.close()

        reply = proc.stdout.readline().strip()
        stderr_text = proc.stderr.read()
        rc = proc.wait(timeout=30)
        if rc != 0 or reply != "DECAPS_OK":
            raise RuntimeError(
                f"C11 xwing-responder failed: rc={rc}, reply={reply!r}, stderr={stderr_text!r}"
            )
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_sign = sub.add_parser("sign-manifest", help="Sign a canonical QAMG v1 manifest for a payload file")
    p_sign.add_argument("--payload", type=Path, required=True)
    p_sign.add_argument("--product", required=True)
    p_sign.add_argument("--version", required=True)
    p_sign.add_argument("--out-dir", type=Path, required=True)
    p_sign.add_argument("--ctx", default=DEFAULT_MANIFEST_CTX.decode("ascii"))

    p_xwing = sub.add_parser("xwing-exchange", help="Run normal-mode X-Wing exchange against C11 binary")
    p_xwing.add_argument("--c-binary", type=Path, required=True)

    args = parser.parse_args(argv)
    if args.command == "sign-manifest":
        pk_path, manifest_path, sig_path = sign_manifest_files(
            payload_path=args.payload,
            product=args.product,
            version=args.version,
            out_dir=args.out_dir,
            ctx=args.ctx.encode("utf-8"),
        )
        print(
            f"[ok] signed manifest: pk={pk_path} ({pk_path.stat().st_size} B), "
            f"manifest={manifest_path} ({manifest_path.stat().st_size} B), "
            f"sig={sig_path} ({sig_path.stat().st_size} B)"
        )
        return 0

    run_xwing_exchange(args.c_binary)
    print("[ok] completed C11 <-> Python X-Wing exchange (public ek/ct only)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
