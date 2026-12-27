"""Standard-library regression tests for usage v1 and the offline CLI."""

import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch

import cbom

HERE = Path(__file__).resolve().parent
SAMPLE = (HERE / "fixtures/usage-v1.json").read_bytes()
COMPARISON = (HERE / "fixtures/comparison.json").read_bytes()
ROW = {
    "profile": "candidate",
    "role": "kem",
    "algorithm": "ML-KEM-768",
    "evidence": "verified",
    "decision": "allow",
    "count": 1,
}


def document(*rows):
    return json.dumps({"schema": "quantaegis-usage-v1", "observations": rows}).encode()


def parse(data):
    return cbom.read_usage(io.BytesIO(data))


def cli(*args, data=b""):
    return subprocess.run(
        [sys.executable, "-I", "-S", HERE / "cbom.py", *args],
        input=data, capture_output=True, timeout=10,
    )


class UsageTests(unittest.TestCase):
    def invalid(self, *cases):
        for index, case in enumerate(cases):
            with self.subTest(case=index), self.assertRaises(ValueError):
                parse(case)

    def test_shared_sample(self):
        self.assertEqual(json.loads(SAMPLE), json.loads(document(ROW)))
        self.assertEqual(parse(SAMPLE), {
            "current": {},
            "candidate": {("kem", "ML-KEM-768", "verified", "allow"): 1},
        })

    def test_strict_document(self):
        self.invalid(
            b"", b"null", b"[]", b"{}", b"\xff", SAMPLE + b"{}",
            b"\xef\xbb\xbf" + SAMPLE, SAMPLE.decode().encode("utf-16"),
            SAMPLE.replace(b"v1", b"v2"),
            SAMPLE.replace(b'"observations"', b'"entries"'),
            SAMPLE.replace(b'"observations"', b'"url":"file:///x","observations"'),
            b'{"schema":"quantaegis-usage-v1","observations":{}}',
            document(None), document(1), document([]), document({}),
            document(dict(ROW, path="private")),
            *(document({k: v for k, v in ROW.items() if k != field}) for field in ROW),
        )

    def test_duplicate_keys_and_groups(self):
        self.invalid(
            SAMPLE.replace(b'"schema"', b'"schema":"v2","schema"'),
            SAMPLE.replace(b'"count"', br'"co\u0075nt":2,"count"'),
            SAMPLE.replace(b'"decision"', b'"decision":"reject","decision"'),
            document(ROW, dict(ROW, count=2)),
        )
        self.assertEqual(len(parse(document(ROW, dict(ROW, profile="current")))["current"]), 1)

    def test_counts(self):
        for count in (True, False, None, 0, -1, 1.0, "1", 2**32, [], {}):
            self.invalid(document(dict(ROW, count=count)))
        for token in (b"1e0", b"1e999", b"NaN", b"Infinity", b"-Infinity", b"9" * 20000):
            self.invalid(SAMPLE.replace(b'"count":1', b'"count":' + token))
        self.assertIn(2**32 - 1, parse(document(dict(ROW, count=2**32-1)))["candidate"].values())

    def test_bounded_read(self):
        limit = 1024 * 1024
        self.assertEqual(parse(SAMPLE.ljust(limit)), parse(SAMPLE))
        stream = io.BytesIO(SAMPLE.ljust(limit + 100))
        with self.assertRaises(ValueError):
            cbom.read_usage(stream)
        self.assertEqual(stream.tell(), limit + 1)

    def test_nesting_and_group_cap_before_decoding(self):
        # The finite set of valid distinct v1 tuples is smaller than 4096.
        cbom.check_limits(document(*([ROW] * 4096)))
        with patch("cbom.json.loads", side_effect=AssertionError("decoder reached")):
            self.invalid(
                document(*([ROW] * 4097)), b"[" * 30000, b'{"observations":[' + b"{" * 30000,
                document(dict(ROW, count={"n": 1})), document(dict(ROW, algorithm=[])),
                b"]", b"}", SAMPLE + b"]", SAMPLE + b"}",
            )
        for unmatched_close in (b"]", b"}", SAMPLE + b"]", SAMPLE + b"}"):
            with self.subTest(unmatched=unmatched_close), self.assertRaises(ValueError):
                cbom.check_limits(unmatched_close)

    def test_member_caps_before_decoding(self):
        with patch("cbom.json.loads", side_effect=AssertionError("decoder reached")):
            self.invalid(
                SAMPLE.replace(b'"schema"', b'"extra":0,"schema"'),
                document(ROW, dict(ROW, extra=0)),
                SAMPLE.replace(b'"schema"', br'"sch\u0065ma":0,"schema"'),
                SAMPLE.replace(b'"count"', br'"co\u0075nt":2,"count"'),
            )
        # Quoted punctuation is not structural. A fresh budget applies per row.
        cbom.check_limits(document(dict(ROW, algorithm='",,,[]{}\\",,'), ROW))
        reordered = json.dumps(dict(reversed(json.loads(SAMPLE).items()))).encode()
        reordered = reordered.replace(b'"count"', br'"co\u0075nt"')
        self.assertEqual(parse(reordered), parse(SAMPLE))
        # Duplicates within the budget must still fail after unescaping.
        self.invalid(br'{"schema":0,"sch\u0065ma":1}')

    def test_allowlists_and_types(self):
        for field in ROW.keys() - {"count"}:
            for value in (1, False, None, {}, [], "UNKNOWN", "", ROW[field] + "\n"):
                self.invalid(document(dict(ROW, **{field: value})))
        for name in ("ml-kem-768", "ML-KEM-٧٦٨", "AES-256-GCM", "ML-DSA-65", "X25519"):
            self.invalid(document(dict(ROW, algorithm=name)))

    def test_impossible_evidence(self):
        self.invalid(
            document(dict(ROW, algorithm="unknown")),
            document(dict(ROW, algorithm="unknown", decision="reject")),
            document(dict(ROW, evidence="absent", decision="unknown")),
            document(dict(ROW, evidence="absent", algorithm="unknown")),
            *(document(dict(ROW, evidence=e)) for e in ("declared", "failed", "unverified")),
        )

    def test_no_input_driven_lookup(self):
        with (
            patch("builtins.open", side_effect=AssertionError("file access")),
            patch("socket.socket", side_effect=AssertionError("network access")),
            patch("socket.getaddrinfo", side_effect=AssertionError("DNS access")),
        ):
            for url in ("file:///forbidden", "https://invalid.invalid/x", r"\\host\path"):
                self.invalid(
                    document(dict(ROW, algorithm=url)), document(dict(ROW, **{"$ref": url})),
                    SAMPLE.replace(b'"schema"', b'"$schema":"https://invalid.invalid","schema"'),
                )
            self.assertIn("verified", cbom.compare(parse(COMPARISON)))
            self.assertEqual(len(cbom.export(parse(COMPARISON), "current")["components"]), 1)


class StreamTests(unittest.TestCase):
    IO_ERROR = b"Cannot read input or write output.\n"
    INVALID = b"Invalid QuantAegis usage v1 input.\n"

    @unittest.skipIf(os.name == "nt" and sys.version_info < (3, 12),
                     "Windows pipe blocking controls require Python 3.12")
    def test_nonblocking_pipe_must_reach_eof(self):
        cmd = [sys.executable, "-I", "-S", HERE / "cbom.py", "candidate", "-"]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "new.cdx.json"
            for target, eof in (([], False), ([output], False), ([], True)):
                reader, writer = os.pipe()
                with os.fdopen(reader, "rb") as source, os.fdopen(writer, "wb") as sink:
                    os.set_blocking(reader, False)
                    sink.write(SAMPLE)
                    sink.flush()
                    if eof:
                        sink.close()
                    result = subprocess.run(cmd + target, stdin=source, capture_output=True, timeout=5)
                    self.assertFalse(os.get_blocking(reader))
                    if eof:
                        self.assertEqual((result.returncode, result.stderr), (0, b""))
                        self.assertEqual(result.stdout, cli("candidate", "-", data=SAMPLE).stdout)
                    else:
                        self.assertEqual((result.returncode, result.stdout, result.stderr),
                                         (1, b"", self.IO_ERROR))
                    self.assertFalse(output.exists())

    def test_blocking_pipe_waits_for_delayed_tail(self):
        cmd = [sys.executable, "-I", "-S", HERE / "cbom.py", "candidate", "-"]
        expected = cli("candidate", "-", data=SAMPLE).stdout
        for prefix, tail, status, out, error in (
            (SAMPLE[:32], SAMPLE[32:], 0, expected, b""),
            (SAMPLE, b"{}", 2, b"", self.INVALID),
        ):
            with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as child:
                try:
                    child.stdin.write(prefix)
                    child.stdin.flush()
                    with self.assertRaises(subprocess.TimeoutExpired):
                        child.wait(timeout=0.1)
                    stdout, stderr = child.communicate(tail, timeout=5)
                    self.assertEqual((child.returncode, stdout, stderr), (status, out, error))
                finally:
                    if child.poll() is None:
                        child.kill()

    def test_pipe_size_boundary(self):
        exact = SAMPLE.ljust(1 << 20)
        accepted = cli("candidate", "-", data=exact)
        self.assertEqual((accepted.returncode, accepted.stderr), (0, b""))
        self.assertEqual(accepted.stdout, cli("candidate", "-", data=SAMPLE).stdout)
        rejected = cli("candidate", "-", data=exact + b" ")
        self.assertEqual((rejected.returncode, rejected.stdout, rejected.stderr),
                         (2, b"", self.INVALID))
        # A shared file offset reveals any read-ahead beyond the size probe.
        with tempfile.TemporaryFile(buffering=0) as source:
            source.write(exact)
            source.write(b" " * 4096)
            source.seek(0)
            result = subprocess.run(
                [sys.executable, "-I", "-S", HERE / "cbom.py", "candidate", "-"],
                stdin=source, capture_output=True, timeout=5,
            )
            self.assertEqual(source.tell(), len(exact) + 1)
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (2, b"", self.INVALID))

    def isolated(self, setup, *args):
        # Only the child loses its streams or simulates allocation failure.
        script = (
            "import json, runpy, sys\n"
            "sys.argv.pop(0)\n" + setup + "\n"
            "runpy.run_path(sys.argv[0], run_name='__main__')"
        )
        return subprocess.run(
            [sys.executable, "-I", "-S", "-c", script, HERE / "cbom.py", *args],
            input=SAMPLE, capture_output=True, timeout=10,
        )

    def test_missing_or_closed_streams(self):
        for setup, args, status, error in (
            ("sys.stdin = None", ("current", "-"), 1, self.IO_ERROR),
            ("sys.stdin.close()", ("current", "-"), 1, self.IO_ERROR),
            ("sys.stdout = None", ("candidate", "-"), 1, self.IO_ERROR),
            ("sys.stdout = None", ("--help",), 1, self.IO_ERROR),
            ("sys.stdout.close()", ("-h",), 1, self.IO_ERROR),
            ("sys.stdout = sys.stdin", ("--help",), 1, self.IO_ERROR),
            ("sys.stderr = None", ("private",), 2, b""),
            ("sys.stderr.close()", ("private",), 2, b""),
            ("sys.stdout = sys.stderr = None", ("compare", "-"), 1, b""),
        ):
            with self.subTest(setup=setup, args=args):
                result = self.isolated(setup, *args)
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (status, b"", error))

    def test_unused_streams_are_optional(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "new.json"
            result = self.isolated("sys.stdin = sys.stdout = sys.stderr = None",
                                   "candidate", HERE / "fixtures/usage-v1.json", output)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"", b""))
            self.assertEqual(output.read_bytes(), cli("candidate", "-", data=SAMPLE).stdout)

    def test_memory_error_is_redacted(self):
        result = self.isolated(
            "def fail(*args, **kwargs): raise MemoryError('private')\njson.loads = fail",
            "candidate", "-",
        )
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (1, b"", b"Insufficient memory.\n"))

    def test_short_and_stalled_writes(self):
        stream = Mock(closed=False)
        write = stream.buffer.raw.write
        write.side_effect = (2, 1, 0, None)
        with patch("cbom.sys", stdout=stream, stderr=None):
            self.assertEqual(cbom.main(["--help"]), 1)
            self.assertEqual(write.call_args_list,
                             [call(cbom.HELP), call(cbom.HELP[2:]), call(cbom.HELP[3:])])
            self.assertEqual(cbom.main(["--help"]), 1)

    def test_broken_pipes(self):
        # No race with a reader process. A failed flush at shutdown would exit 120.
        reader, writer = os.pipe()
        os.close(reader)
        self.addCleanup(os.close, writer)
        for stream, args, status, error in (
            ("stdout", ("candidate", "-"), 1, self.IO_ERROR),
            ("stdout", ("--help",), 1, self.IO_ERROR),
            ("stderr", ("private",), 2, None),
        ):
            with self.subTest(stream=stream, args=args):
                pipes = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, stream: writer}
                result = subprocess.run(
                    [sys.executable, "-I", "-S", HERE / "cbom.py", *args],
                    input=SAMPLE, timeout=10, **pipes,
                )
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (status, None if stream == "stdout" else b"", error))


class OutputTests(unittest.TestCase):
    def test_comparison_and_policy_split(self):
        result = cli("compare", "-", data=COMPARISON)
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        rows = [s.split() for s in result.stdout.decode().splitlines()]
        for expected in (
            "ML-KEM-768 verified allow 7 2 -5",
            "ML-KEM-768 verified reject 1 0 -1",
            "ML-KEM-1024 unverified unknown 0 3 +3",
            "all algorithms verified allow 7 7 +0",
            "AES-256-GCM declared unknown 4 0 -4",
            "ChaCha20-Poly1305 failed reject 0 1 +1",
            "unknown absent unknown 3 0 -3",
            "ML-DSA-65 verified allow 0 2 +2",
        ):
            self.assertIn(expected.split(), rows)
        self.assertEqual([r for r in rows if r and r[0].startswith("[")],
                         [["[kem]"], ["[aead]"], ["[signature]"]])

    def test_compare_omits_empty_roles(self):
        # Only KEM observations present (no AEAD or signature rows): only [kem] section emitted.
        kem_only = parse(document(
            dict(ROW, profile="current", count=3),
            dict(ROW, profile="candidate", count=5),
        ))
        table = cbom.compare(kem_only)
        rows = [line.split() for line in table.splitlines()]
        self.assertEqual([r for r in rows if r and r[0].startswith("[")], [["[kem]"]])
        self.assertIn("ML-KEM-768 verified allow 3 5 +2".split(), rows)
        self.assertIn("all algorithms verified allow 3 5 +2".split(), rows)
        self.assertNotIn("[aead]", table)
        self.assertNotIn("[signature]", table)

        # Only signature observations present (no KEM or AEAD rows): only [signature] section emitted.
        sig_only = parse(document(
            dict(ROW, profile="candidate", role="signature", algorithm="ML-DSA-65", count=4),
        ))
        sig_table = cbom.compare(sig_only)
        sig_rows = [line.split() for line in sig_table.splitlines()]
        self.assertEqual([r for r in sig_rows if r and r[0].startswith("[")], [["[signature]"]])
        self.assertIn("ML-DSA-65 verified allow 0 4 +4".split(), sig_rows)
        self.assertNotIn("[kem]", sig_table)
        self.assertNotIn("[aead]", sig_table)

    def test_subtotals_exceed_u32_and_do_not_cross_roles(self):
        rows = [
            dict(ROW, role=role, algorithm=name, count=2**32 - 1,
                 profile="current" if role == "signature" else "candidate")
            for role, names in cbom.ALGORITHMS.items() for name in names
        ]
        table = cbom.compare(parse(document(*rows)))
        totals = [line.split()[-3:] for line in table.splitlines() if line.startswith("all ")]
        self.assertEqual(totals, [
            ["0", "17179869180", "+17179869180"],
            ["0", "8589934590", "+8589934590"],
            ["42949672950", "0", "-42949672950"],
        ])

    def test_rejected_or_missing_verification_never_exports(self):
        rows = [
            dict(ROW, evidence=evidence, decision=decision, algorithm=algorithm)
            for evidence in ("verified", "declared", "failed", "unverified", "absent")
            for decision in ("unknown", "reject")
            for algorithm in (["unknown"] if evidence == "absent" else ["ML-KEM-768"])
        ]
        usage = parse(document(*rows))
        self.assertEqual(len(usage["candidate"]), len(rows))
        self.assertEqual(cbom.export(usage, "candidate")["components"], [])
        self.assertIn("No observations.", cbom.compare(parse(document())))

    def test_order_independent(self):
        usage = parse(COMPARISON)
        reverse = parse(document(*reversed(json.loads(COMPARISON)["observations"])))
        self.assertEqual(cbom.compare(usage), cbom.compare(reverse))
        for profile in cbom.PROFILES:
            self.assertEqual(cbom.export(usage, profile), cbom.export(reverse, profile))

    def test_no_echo_or_partial_output(self):
        for marker in ("secret\x1b[31m\n::error::oops", "path/private", "\ud800", "<script>"):
            result = cli("current", "-", data=document(dict(ROW, profile="current"),
                                                       dict(ROW, algorithm=marker)))
            self.assertEqual((result.returncode, result.stdout, result.stderr.splitlines()),
                             (2, b"", [b"Invalid QuantAegis usage v1 input."]))
        for args in (("secret", "-"), ("compare", "https://secret"), ("candidate", r"\\secret\data")):
            result = cli(*args)
            self.assertEqual((result.returncode, result.stdout), (2, b""))
            self.assertNotIn(b"secret", result.stderr)

    def test_file_errors_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "private.cdx.json"
            result = cli("current", output)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(b"private", result.stderr)
            self.assertEqual(cli("candidate", "-", output, data=b"{}").returncode, 2)
            self.assertFalse(output.exists())
            output.write_bytes(b"keep")
            self.assertEqual(cli("candidate", "-", output, data=SAMPLE).returncode, 1)
            self.assertEqual(output.read_bytes(), b"keep")
