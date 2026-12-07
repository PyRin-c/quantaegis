"""QuantAegis <-> OpenSSL 3.5+ ML-DSA-65 X.509 interoperability example.

Demonstrates how QuantAegis handles ML-DSA-65 key generation, RFC 9881
SPKI/PKCS#8 PEM codecs, and domain-separated application-layer signatures while
delegating X.509 certificate issuance, CSR verification, and strict trust-path
validation to OpenSSL 3.5 LTS (or newer) using its default provider.

Key-material and memory-hygiene notes:
- `MlDsa65.keygen()` returns `(pk, expanded_sk)` where `expanded_sk` is 4,032
  bytes and CANNOT be passed to `ml_dsa_seed_to_pkcs8_pem()`, which requires a
  32-byte `xi` seed. Generate 32-byte seeds from the OS CSPRNG and derive both
  the QuantAegis keypair (`MlDsa65.from_seed(seed)`) and the RFC 9881 PKCS#8
  PEM (`ml_dsa_seed_to_pkcs8_pem("ml-dsa-65", seed)`) from the same seed.
- Both the 32-byte seed and the exported PKCS#8 PEM are full private-key
  material: anyone holding either can derive the complete ML-DSA-65 signing key.
- QuantAegis zeroizes its native Rust buffers on exit, but Python `bytes` and
  `str` objects returned to application code are immutable and owned by the
  Python allocator, so this library cannot zeroize them.
"""

from __future__ import annotations

import base64
from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
from typing import Iterator

from quantaegis import (
    MlDsa65,
    ml_dsa_public_from_spki_pem,
    ml_dsa_seed_to_pkcs8_pem,
)

ALGORITHM_INPUT = "ml-dsa-65"
EXPECTED_ALGORITHM = "ML-DSA-65"
APP_CTX = b"quantaegis-example-x509-app-v1"
MIN_OPENSSL_VERSION = (3, 5)
OPENSSL_CONF_PATH = Path(__file__).resolve().with_name("openssl.cnf")
DEFAULT_CA_SUBJECT = "/CN=QuantAegis Local Example CA"
DEFAULT_LEAF_SUBJECT = "/CN=QuantAegis Local Example Leaf"
DEFAULT_APP_MESSAGE = (
    b'{"event":"release-approval","artifact":"quantaegis-example","rev":1}'
)

_VERSION_RE = re.compile(r"OpenSSL\s+(\d+)\.(\d+)(?:\.(\d+))?")


@dataclass(frozen=True)
class SeedKeyPair:
    """An ML-DSA-65 keypair derived from a 32-byte OS CSPRNG seed.

    WARNING: `seed`, `sk`, and `pkcs8_pem` are all private-key material.
    """

    seed: bytes
    pk: bytes
    sk: bytes
    pkcs8_pem: str


@dataclass(frozen=True)
class InteropResult:
    """Observable outputs of an end-to-end X.509 + QuantAegis interop run."""

    openssl_version: str
    ca_cert_pem: str
    leaf_csr_pem: str
    leaf_cert_pem: str
    leaf_spki_pem: str
    decoded_algorithm: str
    extracted_pk: bytes
    app_message: bytes
    app_ctx: bytes
    app_signature: bytes


def resolve_openssl_executable(explicit: str | os.PathLike[str] | None = None) -> str:
    """Resolve the OpenSSL binary path from an explicit value, env var, or PATH."""
    if explicit is not None:
        return os.fspath(explicit)
    env_exe = os.environ.get("QUANTAEGIS_OPENSSL", "").strip()
    return env_exe if env_exe else "openssl"


def parse_openssl_version_tuple(text: str) -> tuple[int, int] | None:
    """Extract the (major, minor) OpenSSL version tuple from a version segment."""
    match = _VERSION_RE.search(text)
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2))


def is_supported_openssl_version(version_output: str) -> bool:
    """Return True iff both CLI and loaded library report OpenSSL >= 3.5."""
    if "(Library:" in version_output:
        cli_part, lib_part = version_output.split("(Library:", 1)
        cli_ver = parse_openssl_version_tuple(cli_part)
        lib_ver = parse_openssl_version_tuple(lib_part)
        return (
            cli_ver is not None
            and lib_ver is not None
            and cli_ver >= MIN_OPENSSL_VERSION
            and lib_ver >= MIN_OPENSSL_VERSION
        )
    ver = parse_openssl_version_tuple(version_output)
    return ver is not None and ver >= MIN_OPENSSL_VERSION


def run_openssl(
    openssl_exe: str,
    args: list[str],
    *,
    config_path: Path = OPENSSL_CONF_PATH,
    cwd: Path | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Invoke OpenSSL with an explicit argument list and isolated OPENSSL_CONF."""
    env = os.environ.copy()
    env["OPENSSL_CONF"] = str(config_path)
    return subprocess.run(
        [openssl_exe, *args],
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=check,
    )


def ensure_supported_openssl(
    openssl_exe: str,
    *,
    config_path: Path = OPENSSL_CONF_PATH,
) -> str:
    """Verify the OpenSSL binary exists and both CLI and library are >= 3.5."""
    try:
        proc = run_openssl(openssl_exe, ["version"], config_path=config_path)
    except FileNotFoundError as exc:
        raise RuntimeError(
            f"OpenSSL executable {openssl_exe!r} was not found. Install OpenSSL 3.5+ "
            "or set QUANTAEGIS_OPENSSL to an OpenSSL 3.5+ executable."
        ) from exc

    version_line = proc.stdout.strip()
    if not is_supported_openssl_version(version_line):
        raise RuntimeError(
            "OpenSSL 3.5 or later is required for both the CLI and its library; "
            f"found: {version_line!r}"
        )
    return version_line


def is_windows_private_tempdir_supported(
    version_info: tuple[int, int, int],
    implementation_name: str = "cpython",
    releaselevel: str = "final",
) -> bool:
    """Return True iff the Windows Python runtime enforces private ACLs in mkdtemp.

    CPython added private owner-only DACLs for `tempfile.TemporaryDirectory()`
    on Windows (CVE-2024-4030) in final releases 3.10.15, 3.11.10, 3.12.4, and
    3.13.0+. Pre-releases (e.g., 3.13.0a6) and non-CPython builds are rejected.
    """
    if implementation_name != "cpython" or releaselevel != "final":
        return False
    if version_info < (3, 10, 15):
        return False
    if (3, 11, 0) <= version_info < (3, 11, 10):
        return False
    if (3, 12, 0) <= version_info < (3, 12, 4):
        return False
    return True


def ensure_private_tempdir_supported(
    *,
    os_name: str | None = None,
    version_info: tuple[int, int, int] | None = None,
    implementation_name: str | None = None,
    releaselevel: str | None = None,
) -> None:
    """Reject Windows Python runtimes whose TemporaryDirectory lacks private ACLs."""
    active_os = os.name if os_name is None else os_name
    if active_os != "nt":
        return
    active_ver = (
        (sys.version_info.major, sys.version_info.minor, sys.version_info.micro)
        if version_info is None
        else version_info
    )
    active_impl = (
        sys.implementation.name if implementation_name is None else implementation_name
    )
    active_level = (
        sys.version_info.releaselevel if releaselevel is None else releaselevel
    )
    if not is_windows_private_tempdir_supported(active_ver, active_impl, active_level):
        ver_str = ".".join(str(part) for part in active_ver)
        raise RuntimeError(
            "On Windows, this example requires a final (stable) CPython release "
            "(3.10.15+, 3.11.10+, 3.12.4+, or 3.13.0+) so tempfile.TemporaryDirectory() "
            "enforces private owner-only ACLs for temporary private-key files "
            f"(CVE-2024-4030); found {active_impl} {ver_str} (releaselevel={active_level!r})."
        )


@contextmanager
def private_workdir(prefix: str = "quantaegis-x509-") -> Iterator[Path]:
    """Create a temporary directory with restrictive owner-only permissions.

    Enforces mode 0700 on POSIX and requires a Windows CPython release that
    applies private owner-only ACLs in `tempfile.TemporaryDirectory()`.
    """
    ensure_private_tempdir_supported()
    with tempfile.TemporaryDirectory(prefix=prefix) as raw_dir:
        workdir = Path(raw_dir)
        if os.name == "posix":
            os.chmod(workdir, 0o700)
        yield workdir


def write_private_text(path: Path, content: str) -> None:
    """Create a new private file with 0600 permissions on POSIX and write UTF-8 text."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
    except BaseException:
        try:
            path.unlink()
        except OSError:
            pass
        raise


def generate_mldsa65_seed_keypair() -> SeedKeyPair:
    """Generate a fresh 32-byte OS CSPRNG seed, ML-DSA-65 keypair, and PKCS#8 PEM.

    Note: `MlDsa65.keygen()` returns a 4,032-byte expanded secret key that
    cannot be passed to `ml_dsa_seed_to_pkcs8_pem()`, which requires the
    32-byte `xi` seed. Both the seed and the resulting PKCS#8 PEM are full
    private-key material.
    """
    seed = secrets.token_bytes(MlDsa65.SEED_LEN)
    pk, sk = MlDsa65.from_seed(seed)
    pkcs8_pem = ml_dsa_seed_to_pkcs8_pem(ALGORITHM_INPUT, seed)
    return SeedKeyPair(seed=seed, pk=pk, sk=sk, pkcs8_pem=pkcs8_pem)


def create_ca_certificate(
    openssl_exe: str,
    *,
    ca_key_path: Path,
    ca_cert_path: Path,
    subject: str = DEFAULT_CA_SUBJECT,
    days: int = 1,
    config_path: Path = OPENSSL_CONF_PATH,
    cwd: Path | None = None,
) -> None:
    """Issue a local self-signed ML-DSA-65 CA certificate (pure ML-DSA, empty ctx)."""
    run_openssl(
        openssl_exe,
        [
            "req",
            "-provider",
            "default",
            "-config",
            str(config_path),
            "-new",
            "-x509",
            "-key",
            str(ca_key_path),
            "-subj",
            subject,
            "-days",
            str(days),
            "-extensions",
            "ca_ext",
            "-out",
            str(ca_cert_path),
        ],
        config_path=config_path,
        cwd=cwd,
    )


def create_leaf_csr(
    openssl_exe: str,
    *,
    leaf_key_path: Path,
    leaf_csr_path: Path,
    subject: str = DEFAULT_LEAF_SUBJECT,
    config_path: Path = OPENSSL_CONF_PATH,
    cwd: Path | None = None,
) -> None:
    """Create a PKCS#10 CSR signed with pure ML-DSA-65 (empty ctx, no digest flag)."""
    run_openssl(
        openssl_exe,
        [
            "req",
            "-provider",
            "default",
            "-config",
            str(config_path),
            "-new",
            "-key",
            str(leaf_key_path),
            "-subj",
            subject,
            "-out",
            str(leaf_csr_path),
        ],
        config_path=config_path,
        cwd=cwd,
    )


def verify_csr(
    openssl_exe: str,
    *,
    csr_path: Path,
    config_path: Path = OPENSSL_CONF_PATH,
    cwd: Path | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Verify the self-signature on a PKCS#10 CSR with OpenSSL's default provider."""
    return run_openssl(
        openssl_exe,
        [
            "req",
            "-provider",
            "default",
            "-in",
            str(csr_path),
            "-verify",
            "-noout",
        ],
        config_path=config_path,
        cwd=cwd,
        check=check,
    )


def issue_leaf_certificate(
    openssl_exe: str,
    *,
    leaf_csr_path: Path,
    ca_cert_path: Path,
    ca_key_path: Path,
    serial_path: Path,
    leaf_cert_path: Path,
    days: int = 1,
    config_path: Path = OPENSSL_CONF_PATH,
    cwd: Path | None = None,
) -> None:
    """Issue a leaf certificate from a verified CSR without copying CSR extensions."""
    run_openssl(
        openssl_exe,
        [
            "x509",
            "-provider",
            "default",
            "-req",
            "-in",
            str(leaf_csr_path),
            "-CA",
            str(ca_cert_path),
            "-CAkey",
            str(ca_key_path),
            "-CAcreateserial",
            "-CAserial",
            str(serial_path),
            "-days",
            str(days),
            "-extfile",
            str(config_path),
            "-extensions",
            "leaf_ext",
            "-copy_extensions",
            "none",
            "-out",
            str(leaf_cert_path),
        ],
        config_path=config_path,
        cwd=cwd,
    )


def verify_certificate_chain(
    openssl_exe: str,
    *,
    ca_cert_path: Path,
    leaf_cert_path: Path,
    config_path: Path = OPENSSL_CONF_PATH,
    cwd: Path | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Strictly verify a leaf certificate solely against the local CA trust anchor."""
    return run_openssl(
        openssl_exe,
        [
            "verify",
            "-provider",
            "default",
            "-no-CAfile",
            "-no-CApath",
            "-no-CAstore",
            "-trusted",
            str(ca_cert_path),
            "-x509_strict",
            str(leaf_cert_path),
        ],
        config_path=config_path,
        cwd=cwd,
        check=check,
    )


def extract_cert_spki_pem(
    openssl_exe: str,
    *,
    cert_path: Path,
    config_path: Path = OPENSSL_CONF_PATH,
    cwd: Path | None = None,
) -> str:
    """Extract the SubjectPublicKeyInfo PEM from an X.509 certificate."""
    proc = run_openssl(
        openssl_exe,
        [
            "x509",
            "-provider",
            "default",
            "-in",
            str(cert_path),
            "-pubkey",
            "-noout",
        ],
        config_path=config_path,
        cwd=cwd,
    )
    return proc.stdout


def _read_der_tlv(data: bytes, offset: int) -> tuple[int, int, int, int]:
    """Read one ASN.1 DER TLV at `offset` -> (tag, value_start, value_end, next_offset)."""
    if offset >= len(data):
        raise ValueError("Truncated DER element")
    tag = data[offset]
    pos = offset + 1
    if pos >= len(data):
        raise ValueError("Truncated DER length")
    first_len = data[pos]
    pos += 1
    if first_len < 0x80:
        length = first_len
    else:
        num_octets = first_len & 0x7F
        if num_octets == 0 or pos + num_octets > len(data):
            raise ValueError("Invalid DER length encoding")
        length = int.from_bytes(data[pos : pos + num_octets], "big")
        pos += num_octets
    value_start = pos
    value_end = value_start + length
    if value_end > len(data):
        raise ValueError("DER element extends past end of buffer")
    return tag, value_start, value_end, value_end


def tamper_csr_signature_bit(csr_pem: str, bit_offset_from_end: int = 1) -> str:
    """Flip one bit inside a PKCS#10 CSR's signature BIT STRING while keeping DER valid."""
    lines = [
        line.strip()
        for line in csr_pem.strip().splitlines()
        if line.strip() and not line.strip().startswith("-----")
    ]
    der = bytearray(base64.b64decode("".join(lines), validate=True))

    outer_tag, seq_start, seq_end, next_off = _read_der_tlv(bytes(der), 0)
    if outer_tag != 0x30 or next_off != len(der):
        raise ValueError("CSR DER must be a single outer SEQUENCE")

    # CertificationRequest ::= SEQUENCE {
    #   certificationRequestInfo SEQUENCE,
    #   signatureAlgorithm       AlgorithmIdentifier (SEQUENCE),
    #   signature                BIT STRING
    # }
    tag1, _, _, pos = _read_der_tlv(bytes(der), seq_start)
    tag2, _, _, pos = _read_der_tlv(bytes(der), pos)
    tag3, sig_val_start, sig_val_end, end_pos = _read_der_tlv(bytes(der), pos)
    if tag1 != 0x30 or tag2 != 0x30 or tag3 != 0x03 or end_pos != seq_end:
        raise ValueError("Unexpected PKCS#10 CertificationRequest ASN.1 structure")

    sig_len = sig_val_end - sig_val_start
    if sig_len != 1 + MlDsa65.SIG_LEN or der[sig_val_start] != 0x00:
        raise ValueError(
            f"Expected BIT STRING with 0 unused bits and {MlDsa65.SIG_LEN}-byte "
            f"ML-DSA-65 signature, got length {sig_len}"
        )

    target_index = sig_val_end - bit_offset_from_end
    if target_index <= sig_val_start:
        raise ValueError("bit_offset_from_end out of range for signature payload")
    der[target_index] ^= 0x01

    b64 = base64.b64encode(bytes(der)).decode("ascii")
    wrapped = "\n".join(b64[i : i + 64] for i in range(0, len(b64), 64))
    return f"-----BEGIN CERTIFICATE REQUEST-----\n{wrapped}\n-----END CERTIFICATE REQUEST-----\n"


def run_interop_workflow(
    *,
    openssl_exe: str | None = None,
    config_path: Path = OPENSSL_CONF_PATH,
    app_message: bytes = DEFAULT_APP_MESSAGE,
    app_ctx: bytes = APP_CTX,
) -> InteropResult:
    """Execute the full QuantAegis <-> OpenSSL 3.5+ ML-DSA-65 X.509 interop flow."""
    resolved_openssl = resolve_openssl_executable(openssl_exe)
    openssl_version = ensure_supported_openssl(resolved_openssl, config_path=config_path)

    # 1. Generate separate 32-byte OS CSPRNG seeds for CA and leaf, derive both
    #    QuantAegis keypairs and RFC 9881 PKCS#8 PEMs from those seeds.
    ca_keys = generate_mldsa65_seed_keypair()
    leaf_keys = generate_mldsa65_seed_keypair()

    with private_workdir() as workdir:
        ca_key_path = workdir / "ca.key.pem"
        ca_cert_path = workdir / "ca.crt.pem"
        ca_serial_path = workdir / "ca.srl"
        leaf_key_path = workdir / "leaf.key.pem"
        leaf_csr_path = workdir / "leaf.csr.pem"
        leaf_cert_path = workdir / "leaf.crt.pem"

        write_private_text(ca_key_path, ca_keys.pkcs8_pem)
        write_private_text(leaf_key_path, leaf_keys.pkcs8_pem)

        # 2. Issue local CA certificate, create & verify leaf CSR, issue leaf cert
        #    without copying CSR extensions, and strictly verify against local CA only.
        create_ca_certificate(
            resolved_openssl,
            ca_key_path=ca_key_path,
            ca_cert_path=ca_cert_path,
            config_path=config_path,
            cwd=workdir,
        )
        create_leaf_csr(
            resolved_openssl,
            leaf_key_path=leaf_key_path,
            leaf_csr_path=leaf_csr_path,
            config_path=config_path,
            cwd=workdir,
        )
        verify_csr(
            resolved_openssl,
            csr_path=leaf_csr_path,
            config_path=config_path,
            cwd=workdir,
        )
        issue_leaf_certificate(
            resolved_openssl,
            leaf_csr_path=leaf_csr_path,
            ca_cert_path=ca_cert_path,
            ca_key_path=ca_key_path,
            serial_path=ca_serial_path,
            leaf_cert_path=leaf_cert_path,
            config_path=config_path,
            cwd=workdir,
        )
        verify_certificate_chain(
            resolved_openssl,
            ca_cert_path=ca_cert_path,
            leaf_cert_path=leaf_cert_path,
            config_path=config_path,
            cwd=workdir,
        )

        # 3. Extract SPKI PEM from the verified leaf certificate, decode with
        #    QuantAegis, verify algorithm + raw public-key match, and verify an
        #    application-layer message signed with a dedicated context string.
        leaf_spki_pem = extract_cert_spki_pem(
            resolved_openssl,
            cert_path=leaf_cert_path,
            config_path=config_path,
            cwd=workdir,
        )
        alg, raw_pk = ml_dsa_public_from_spki_pem(leaf_spki_pem)
        if alg != EXPECTED_ALGORITHM:
            raise ValueError(
                f"Expected decoded SPKI algorithm {EXPECTED_ALGORITHM!r}, got {alg!r}"
            )
        if raw_pk != leaf_keys.pk:
            raise ValueError(
                "Extracted X.509 SPKI public key does not match expected leaf public key"
            )

        app_signature = MlDsa65.sign(leaf_keys.sk, app_message, ctx=app_ctx)
        MlDsa65.verify(raw_pk, app_message, app_signature, ctx=app_ctx)

        return InteropResult(
            openssl_version=openssl_version,
            ca_cert_pem=ca_cert_path.read_text(encoding="utf-8"),
            leaf_csr_pem=leaf_csr_path.read_text(encoding="utf-8"),
            leaf_cert_pem=leaf_cert_path.read_text(encoding="utf-8"),
            leaf_spki_pem=leaf_spki_pem,
            decoded_algorithm=alg,
            extracted_pk=raw_pk,
            app_message=app_message,
            app_ctx=app_ctx,
            app_signature=app_signature,
        )


def main() -> int:
    result = run_interop_workflow()
    print(f"OpenSSL: {result.openssl_version} (provider=default)")
    print("CA certificate: issued (ML-DSA-65, CA:TRUE, keyCertSign, SKI)")
    print("Leaf CSR: generated and verified with `openssl req -verify -noout`")
    print("Leaf certificate: issued (CA:FALSE, digitalSignature, AKI; no CSR extension copy)")
    print("Chain verification: OK (`openssl verify -provider default -trusted <ca> -x509_strict`)")
    print(
        f"SPKI extraction: OK (alg={result.decoded_algorithm}, "
        f"raw_pk={len(result.extracted_pk)} B, matches expected leaf pk)"
    )
    print(
        f"Application signature: OK (ctx={result.app_ctx.decode('ascii')!r}, "
        f"sig={len(result.app_signature)} B)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
