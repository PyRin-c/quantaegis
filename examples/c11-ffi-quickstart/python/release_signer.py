"""Python producer & peer for the QuantAegis C11 <-> Python quickstart.

Subcommands:
  sign-manifest  Compute SHA3-256 of a payload file (with bounded cap+1 read),
                 encode a canonical QAMG v1 manifest, and sign it with
                 RFC 10073 MLDSA65-Ed25519-SHA512.
  xwing-exchange Run the normal-boundary Flow 2 exchange with a compiled C11
                 `quantaegis_quickstart xwing-responder` binary (only public `ek`
                 and public `ct` cross the process boundary; `ss` is never sent).

Trust-anchor note:
  In production, provision the verifying key (`pinned_pk.bin`) out-of-band on
  the verifier (e.g. compiled in, firmware image, or OS trust store). Never
  trust a public key shipped inside the same untrusted download bundle as the
  manifest and payload.

Memory-hygiene note:
  Python `bytes` objects returned by `quantaegis` (`sk`, `ss`) are immutable and
  owned by the Python allocator, so neither QuantAegis nor this script can
  explicitly zeroize them. Keep their lifetime short and avoid extra copies.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess

from quantaegis import MlDsa65Ed25519, XWing, sha3_256

from manifest_format import DEFAULT_MANIFEST_CTX, PAYLOAD_MAX_BYTES, encode_manifest


def read_payload_bounded(payload_path: Path, max_bytes: int = PAYLOAD_MAX_BYTES) -> bytes:
    """Reads at most `max_bytes + 1` bytes so oversized files never cause unbounded allocation."""
    with payload_path.open("rb") as f:
        data = f.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(
            f"payload exceeds C11 one-shot hash cap ({max_bytes} bytes): {payload_path}"
        )
    return data


def _ancestor_casefold_key(path: Path) -> tuple[object, ...]:
    """Computes a collision key from the deepest existing ancestor's (st_dev, st_ino)
    plus the `casefold()` of every non-existent trailing path component.

    This catches collisions between not-yet-created outputs (e.g. `bundle/MANIFEST.SIG`
    vs `bundle/manifest.sig`, or `BundleSub/MANIFEST.SIG` vs `bundlesub/manifest.sig`)
    even on case-insensitive POSIX volumes (macOS APFS, WSL `/mnt/*`) where
    `os.path.normcase` is a no-op and `os.path.samefile` cannot stat missing files.
    """
    resolved = path.resolve()
    cur = resolved
    tail: list[str] = []
    while not cur.exists() and cur.parent != cur:
        tail.append(cur.name.casefold())
        cur = cur.parent
    try:
        st = cur.stat()
        return ("inode", st.st_dev, st.st_ino, tuple(reversed(tail)))
    except OSError:
        return ("path", os.path.normcase(str(resolved)).casefold())


def _validate_no_path_collisions(
    *,
    payload_path: Path,
    pk_path: Path,
    manifest_path: Path,
    sig_path: Path,
) -> None:
    """Rejects path aliases, hardlinks, and case-insensitive FS collisions before writing."""
    labeled = (
        ("payload", payload_path),
        ("pk_out", pk_path),
        ("manifest", manifest_path),
        ("sig", sig_path),
    )
    resolved_entries: list[tuple[str, Path]] = []
    seen_keys: dict[str, tuple[str, Path]] = {}
    seen_ancestor_keys: dict[tuple[object, ...], tuple[str, Path]] = {}

    for label, path in labeled:
        resolved = path.resolve()
        key = os.path.normcase(str(resolved))
        if key in seen_keys:
            prev_label, prev_path = seen_keys[key]
            raise ValueError(
                f"path collision between {prev_label} ({prev_path}) and {label} ({resolved}); "
                "refusing to overwrite"
            )
        seen_keys[key] = (label, resolved)

        ancestor_key = _ancestor_casefold_key(resolved)
        if ancestor_key in seen_ancestor_keys:
            prev_label, prev_path = seen_ancestor_keys[ancestor_key]
            raise ValueError(
                f"case-insensitive path collision between {prev_label} ({prev_path}) "
                f"and {label} ({resolved}); refusing to overwrite"
            )
        seen_ancestor_keys[ancestor_key] = (label, resolved)
        resolved_entries.append((label, resolved))

    # Also catch existing hardlinks and filesystem-equivalent aliases via os.path.samefile.
    for i, (label_a, path_a) in enumerate(resolved_entries):
        for label_b, path_b in resolved_entries[i + 1 :]:
            try:
                is_same = os.path.samefile(path_a, path_b)
            except OSError:
                is_same = False
            if is_same:
                raise ValueError(
                    f"filesystem identity collision (samefile) between {label_a} ({path_a}) "
                    f"and {label_b} ({path_b}); refusing to overwrite"
                )


def sign_manifest_files(
    *,
    payload_path: Path,
    product: str,
    version: str,
    out_dir: Path,
    pk_out: Path | None = None,
    ctx: bytes = DEFAULT_MANIFEST_CTX,
) -> tuple[Path, Path, Path]:
    """Signs a canonical manifest for `payload_path` and writes pk, manifest, and sig."""
    pk_path = pk_out if pk_out is not None else out_dir / "pinned_pk.bin"
    manifest_path = out_dir / "manifest.bin"
    sig_path = out_dir / "manifest.sig"
    _validate_no_path_collisions(
        payload_path=payload_path,
        pk_path=pk_path,
        manifest_path=manifest_path,
        sig_path=sig_path,
    )

    payload = read_payload_bounded(payload_path, PAYLOAD_MAX_BYTES)

    digest = sha3_256(payload)
    manifest = encode_manifest(product, version, digest)

    pk, sk = MlDsa65Ed25519.keygen()
    assert len(pk) == MlDsa65Ed25519.PK_LEN == 1984
    sig = MlDsa65Ed25519.sign(sk, manifest, ctx=ctx)
    assert len(sig) == MlDsa65Ed25519.SIG_LEN == 3373
    del sk

    out_dir.mkdir(parents=True, exist_ok=True)
    pk_path.parent.mkdir(parents=True, exist_ok=True)

    pk_path.write_bytes(pk)
    manifest_path.write_bytes(manifest)
    sig_path.write_bytes(sig)
    return pk_path, manifest_path, sig_path


def _shutdown_process_gracefully(proc: subprocess.Popen[str]) -> None:
    """Closes stdin so C11 exits through `cleanup:` (`quantaegis_zeroize`) before any kill."""
    if proc.stdin is not None and not proc.stdin.closed:
        try:
            proc.stdin.close()
        except OSError:
            pass
    if proc.poll() is None:
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def run_xwing_exchange(c_binary: Path) -> None:
    """Runs Flow 2 (normal mode): C11 keygen -> Python XWing.encaps -> C11 decaps.

    Only public `ek` (1,216 B) and public `ct` (1,120 B) cross the process boundary.
    The derived shared secret `ss` is never transmitted or printed.
    """
    resolved_binary = Path(c_binary).resolve(strict=True)
    proc = subprocess.Popen(
        [str(resolved_binary), "xwing-responder"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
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
        # Production note — two distinct properties:
        #   1. Shared-secret consistency (detecting X-Wing implicit rejection / ct corruption):
        #      derive a symmetric key (e.g. via HKDF/SHAKE) and verify an AEAD tag or MAC.
        #   2. Sender / peer identity authentication:
        #      X-Wing KEM (and QAEN v1) alone do NOT authenticate the sender or peer — anyone
        #      holding `ek` can encapsulate. Authenticate peers separately with a signature
        #      under a pre-trusted key (e.g. MLDSA65-Ed25519-SHA512) or an authenticated channel.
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
        _shutdown_process_gracefully(proc)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_sign = sub.add_parser("sign-manifest", help="Sign a canonical QAMG v1 manifest for a payload file")
    p_sign.add_argument("--payload", type=Path, required=True)
    p_sign.add_argument("--product", required=True)
    p_sign.add_argument("--version", required=True)
    p_sign.add_argument("--out-dir", type=Path, required=True, help="Output directory for manifest.bin and manifest.sig")
    p_sign.add_argument(
        "--pk-out",
        type=Path,
        default=None,
        help="Separate trust-anchor output path for pinned_pk.bin (recommended over bundling with manifest)",
    )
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
            pk_out=args.pk_out,
            ctx=args.ctx.encode("utf-8"),
        )
        print(
            f"[ok] signed manifest: pk={pk_path} ({pk_path.stat().st_size} B, provision out-of-band), "
            f"manifest={manifest_path} ({manifest_path.stat().st_size} B), "
            f"sig={sig_path} ({sig_path.stat().st_size} B)"
        )
        return 0

    run_xwing_exchange(args.c_binary)
    print("[ok] completed C11 <-> Python X-Wing exchange (public ek/ct only)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
