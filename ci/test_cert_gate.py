# SPDX-License-Identifier: SUL-1.0
"""Unit and end-to-end tests for ci/cert_gate.py."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import importlib.util
from io import StringIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
CERT_GATE_PATH = Path(__file__).with_name("cert_gate.py")


def load_cert_gate():
    spec = importlib.util.spec_from_file_location("cert_gate", CERT_GATE_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


cert_gate = load_cert_gate()


def find_real_cert() -> Path | None:
    candidates = []
    env_cert = os.environ.get("CRITX_CERT_BIN")
    if env_cert:
        candidates.append(Path(env_cert))
    on_path = shutil.which("critx-cert")
    if on_path:
        candidates.append(Path(on_path))
    candidates.append(Path.home() / ".local/share/critx/white-rabbit/bin/critx-cert")
    candidates.append(REPO_ROOT / "target/debug/critx-cert")
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    return None


def assert_single_line_clean(test_case: unittest.TestCase, line: str) -> None:
    for ch in line:
        code = ord(ch)
        test_case.assertFalse(
            code < 32
            or 127 <= code <= 159
            or 0xD800 <= code <= 0xDFFF
            or code in (0x061C, 0x200E, 0x200F)
            or 0x2028 <= code <= 0x202E
            or 0x2066 <= code <= 0x2069,
            f"raw control or bidi character {ch!r} leaked into log line: {line!r}",
        )


def make_nextest_discovery(testcases: dict[str, dict[str, object]]) -> str:
    return json.dumps(
        {
            "rust-suites": {
                "pkg": {
                    "binary-id": "pkg",
                    "status": "listed",
                    "testcases": testcases,
                }
            }
        }
    )


class CertGateTests(unittest.TestCase):
    def _stage_inputs(self, directory: Path, discovery_text: str, junit_text: str) -> tuple[Path, Path]:
        discovery = directory / "discovery.json"
        report = directory / "junit.xml"
        discovery.write_text(discovery_text, encoding="utf-8")
        report.write_text(junit_text, encoding="utf-8")
        return discovery, report

    def test_sanitize_log_escapes_controls_and_bounds_length(self) -> None:
        raw = (
            "alpha\nbeta\rgamma\t\x1b[31mred\x00\x7f\x9b"
            "\u061c\u200e\u200f"
            "\u2028\u2029\u202a\u202b\u202c\u202d\u202e"
            "\u2066\u2067\u2068\u2069"
            "omega"
        )
        sanitized = cert_gate.sanitize_log(raw, limit=256)
        assert_single_line_clean(self, sanitized)
        self.assertIn(r"\n", sanitized)
        self.assertIn(r"\r", sanitized)
        self.assertIn(r"\t", sanitized)
        self.assertIn(r"\x1b[31m", sanitized)
        self.assertIn(r"\x00", sanitized)
        self.assertIn(r"\x7f", sanitized)
        self.assertIn(r"\x9b", sanitized)
        for escaped in (
            r"\u061c",
            r"\u200e",
            r"\u200f",
            r"\u2028",
            r"\u2029",
            r"\u202a",
            r"\u202b",
            r"\u202c",
            r"\u202d",
            r"\u202e",
            r"\u2066",
            r"\u2067",
            r"\u2068",
            r"\u2069",
        ):
            self.assertIn(escaped, sanitized)

        for raw_bidi in ("\u202e", "\u2066", "\u061c"):
            with self.assertRaises(AssertionError):
                assert_single_line_clean(self, f"prefix{raw_bidi}suffix")

        exact = "a" * 256
        self.assertEqual(cert_gate.sanitize_log(exact, limit=256), exact)

        over = "a" * 300
        bounded = cert_gate.sanitize_log(over, limit=256)
        self.assertEqual(bounded, "a" * 256 + "...")

        # Escape sequence crossing the limit is omitted cleanly instead of emitting a dangling backslash.
        split_escape = "a" * 255 + "\n"
        self.assertEqual(cert_gate.sanitize_log(split_escape, limit=256), "a" * 255 + "...")

    def test_oversized_examination_rejected_before_reading_full_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_cert = root / "fake-cert"
            fake_cert.write_text("#!/bin/sh\n", encoding="utf-8")
            discovery, report = self._stage_inputs(root, "{}", "<testsuites/>")
            args = SimpleNamespace(cert=fake_cert, discovery=discovery, report=report)

            def fake_run(cmd, **kwargs):
                self.assertNotIn("capture_output", kwargs)
                stdout_handle = kwargs["stdout"]
                stderr_handle = kwargs["stderr"]
                self.assertEqual(Path(stdout_handle.name).name, "examination.json")
                self.assertEqual(Path(stderr_handle.name).name, "stderr.txt")
                stdout_handle.write(b"x" * 2048)
                stdout_handle.flush()
                return subprocess.CompletedProcess(cmd, 1)

            original_read_bytes = Path.read_bytes
            original_open = Path.open

            def guarded_read_bytes(path_self: Path) -> bytes:
                if path_self.name == "examination.json":
                    raise AssertionError("examination.json must not be read when exceeding MAX_EXAM_BYTES")
                return original_read_bytes(path_self)

            def guarded_open(path_self: Path, mode: str = "r", *open_args, **open_kwargs):
                if path_self.name == "examination.json" and "r" in mode:
                    raise AssertionError("examination.json must not be opened for reading when oversized")
                return original_open(path_self, mode, *open_args, **open_kwargs)

            err = StringIO()
            with (
                patch.object(cert_gate, "MAX_EXAM_BYTES", 1024),
                patch.object(cert_gate.subprocess, "run", side_effect=fake_run),
                patch.object(Path, "read_bytes", guarded_read_bytes),
                patch.object(Path, "open", guarded_open),
                redirect_stderr(err),
                self.assertRaises(SystemExit) as raised,
            ):
                cert_gate.check_junit(args)

            self.assertEqual(raised.exception.code, 1)
            output = err.getvalue().strip()
            assert_single_line_clean(self, output)
            self.assertIn("exceeds 1024-byte limit (2048 bytes)", output)

    def test_symlinked_examination_rejected_before_reading(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_cert = root / "fake-cert"
            fake_cert.write_text("#!/bin/sh\n", encoding="utf-8")
            target_file = root / "elsewhere.json"
            target_file.write_text("{}", encoding="utf-8")
            discovery, report = self._stage_inputs(root, "{}", "<testsuites/>")
            args = SimpleNamespace(cert=fake_cert, discovery=discovery, report=report)

            def fake_run(cmd, **kwargs):
                exam_file = Path(kwargs["stdout"].name)
                exam_file.unlink()
                exam_file.symlink_to(target_file)
                return subprocess.CompletedProcess(cmd, 1)

            original_read_bytes = Path.read_bytes

            def guarded_read_bytes(path_self: Path) -> bytes:
                if path_self.name == "examination.json":
                    raise AssertionError("symlinked examination.json must not be read")
                return original_read_bytes(path_self)

            err = StringIO()
            with (
                patch.object(cert_gate.subprocess, "run", side_effect=fake_run),
                patch.object(Path, "read_bytes", guarded_read_bytes),
                redirect_stderr(err),
                self.assertRaises(SystemExit) as raised,
            ):
                cert_gate.check_junit(args)

            self.assertEqual(raised.exception.code, 1)
            self.assertIn("missing or non-regular test examination output", err.getvalue())

    def test_exit_two_refusal_and_stderr_bounded_and_sanitized(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_cert = root / "fake-cert"
            fake_cert.write_text("#!/bin/sh\n", encoding="utf-8")
            discovery, report = self._stage_inputs(root, "{}", "<bad")
            args = SimpleNamespace(cert=fake_cert, discovery=discovery, report=report)

            refusal_payload = json.dumps(
                {
                    "code": "malformed_input",
                    "pointer": "/xml/0\nFORGED",
                    "next": "fix_input",
                    "message": "bad xml\x1b[31m\n" + ("m" * 400),
                }
            ).encode("utf-8")
            huge_stderr = (b"stderr line 1\n\x1b[31mforged\n" + (b"s" * 8192))

            def fake_run(cmd, **kwargs):
                kwargs["stdout"].write(refusal_payload)
                kwargs["stdout"].flush()
                kwargs["stderr"].write(huge_stderr)
                kwargs["stderr"].flush()
                return subprocess.CompletedProcess(cmd, 2)

            err = StringIO()
            with (
                patch.object(cert_gate.subprocess, "run", side_effect=fake_run),
                redirect_stderr(err),
                self.assertRaises(SystemExit) as raised,
            ):
                cert_gate.check_junit(args)

            self.assertEqual(raised.exception.code, 1)
            lines = err.getvalue().splitlines()
            self.assertEqual(len(lines), 1)
            line = lines[0]
            assert_single_line_clean(self, line)
            self.assertIn("exit status 2", line)
            self.assertIn("code=malformed_input", line)
            self.assertIn(r"pointer=/xml/0\nFORGED", line)
            self.assertIn("next=fix_input", line)
            self.assertIn(r"message=bad xml\x1b[31m\n", line)
            self.assertIn(r"stderr=stderr line 1\n\x1b[31mforged\n", line)
            self.assertLess(len(line), 1500)

    def test_exit_two_oversized_non_json_reads_at_most_4096_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_cert = root / "fake-cert"
            fake_cert.write_text("#!/bin/sh\n", encoding="utf-8")
            discovery, report = self._stage_inputs(root, "{}", "<bad")
            args = SimpleNamespace(cert=fake_cert, discovery=discovery, report=report)

            def fake_run(cmd, **kwargs):
                kwargs["stdout"].write(b"non-json\n" + (b"A" * 10_000) + b"TAIL_MARKER")
                kwargs["stdout"].flush()
                return subprocess.CompletedProcess(cmd, 2)

            err = StringIO()
            with (
                patch.object(cert_gate.subprocess, "run", side_effect=fake_run),
                redirect_stderr(err),
                self.assertRaises(SystemExit) as raised,
            ):
                cert_gate.check_junit(args)

            self.assertEqual(raised.exception.code, 1)
            lines = err.getvalue().splitlines()
            self.assertEqual(len(lines), 1)
            line = lines[0]
            assert_single_line_clean(self, line)
            self.assertIn(r"output=non-json\n", line)
            self.assertNotIn("TAIL_MARKER", line)
            self.assertIn("...", line)

    def test_unaccepted_obligation_escapes_and_bounds_reason_and_target(self) -> None:
        exam = {
            "format": "critx.examination/1",
            "obligations": [
                {
                    "criterion": "test-coverage\nfake",
                    "outcome": "fail\x1b[31m",
                    "reason": "missing_result\nFAKE PASS\r\x1b[32m" + ("r" * 400),
                    "target": '["pkg","test\nforged\x7f' + ("t" * 400) + '"]',
                    "required": True,
                }
            ],
        }
        err = StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as raised:
            cert_gate.verify_ignored_only_examination(exam)

        self.assertEqual(raised.exception.code, 1)
        lines = err.getvalue().splitlines()
        self.assertEqual(len(lines), 1)
        line = lines[0]
        assert_single_line_clean(self, line)
        self.assertIn(r"test-coverage\nfake", line)
        self.assertIn(r"fail\x1b[31m", line)
        self.assertIn(r"missing_result\nFAKE PASS\r\x1b[32m", line)
        self.assertIn(r'target=["pkg","test\nforged\x7f', line)
        self.assertGreaterEqual(line.count("..."), 2)
        self.assertLess(len(line), 800)

    def test_exit_one_unaccepted_obligation_and_stderr_stay_escaped_and_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_cert = root / "fake-cert"
            fake_cert.write_text("#!/bin/sh\n", encoding="utf-8")
            discovery, report = self._stage_inputs(root, "{}", "<testsuites/>")
            args = SimpleNamespace(cert=fake_cert, discovery=discovery, report=report)

            exam_payload = json.dumps(
                {
                    "format": "critx.examination/1",
                    "obligations": [
                        {
                            "criterion": "test-member",
                            "outcome": "fail",
                            "reason": "failed\nforged_line\x1b[31m",
                            "target": "pkg::t1\r\ninjected",
                            "required": True,
                        }
                    ],
                }
            ).encode("utf-8")

            def fake_run(cmd, **kwargs):
                kwargs["stdout"].write(exam_payload)
                kwargs["stdout"].flush()
                kwargs["stderr"].write(b"warn line 1\n\x1b[33mwarn line 2\n" + (b"z" * 6000))
                kwargs["stderr"].flush()
                return subprocess.CompletedProcess(cmd, 1)

            err = StringIO()
            with (
                patch.object(cert_gate.subprocess, "run", side_effect=fake_run),
                redirect_stderr(err),
                self.assertRaises(SystemExit) as raised,
            ):
                cert_gate.check_junit(args)

            self.assertEqual(raised.exception.code, 1)
            lines = err.getvalue().splitlines()
            self.assertEqual(len(lines), 2)
            for line in lines:
                assert_single_line_clean(self, line)
            self.assertIn(r"failed\nforged_line\x1b[31m", lines[0])
            self.assertIn(r"target=pkg::t1\r\ninjected", lines[0])
            self.assertIn(r"cert_gate: stderr: warn line 1\n\x1b[33mwarn line 2\n", lines[1])
            self.assertTrue(lines[1].endswith("..."))
            self.assertLess(len(lines[1]), 600)

    def test_real_critx_cert_end_to_end_junit_cases(self) -> None:
        cert_bin = find_real_cert()
        if cert_bin is None:
            self.skipTest("critx-cert binary not available")

        junit_pass = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<testsuites tests="1" failures="0">\n'
            '  <testsuite name="pkg" tests="1" failures="0">\n'
            '    <testcase classname="pkg" name="t_pass"/>\n'
            "  </testsuite>\n"
            "</testsuites>\n"
        )
        junit_empty = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<testsuites tests="0" failures="0">\n'
            '  <testsuite name="pkg" tests="0" failures="0"/>\n'
            "</testsuites>\n"
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            with self.subTest("passing"):
                disc_json = make_nextest_discovery(
                    {"t_pass": {"ignored": False, "filter-match": {"status": "matches"}}}
                )
                discovery, report = self._stage_inputs(root, disc_json, junit_pass)
                out, err = StringIO(), StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    cert_gate.check_junit(SimpleNamespace(cert=cert_bin, discovery=discovery, report=report))
                self.assertIn("cert_gate: junit examination passed", out.getvalue())
                self.assertEqual(err.getvalue(), "")

            with self.subTest("passing_plus_ignored"):
                disc_json = make_nextest_discovery(
                    {
                        "t_pass": {"ignored": False, "filter-match": {"status": "matches"}},
                        "t_ign": {
                            "ignored": True,
                            "filter-match": {"status": "mismatch", "reason": "ignored"},
                        },
                    }
                )
                discovery, report = self._stage_inputs(root, disc_json, junit_pass)
                out, err = StringIO(), StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    cert_gate.check_junit(SimpleNamespace(cert=cert_bin, discovery=discovery, report=report))
                self.assertIn(
                    "cert_gate: junit examination passed (1 observed_pass, 1 ignored)",
                    out.getvalue(),
                )
                self.assertEqual(err.getvalue(), "")

            with self.subTest("all_ignored_rejected"):
                disc_json = make_nextest_discovery(
                    {
                        "t_ign": {
                            "ignored": True,
                            "filter-match": {"status": "mismatch", "reason": "ignored"},
                        }
                    }
                )
                discovery, report = self._stage_inputs(root, disc_json, junit_empty)
                err = StringIO()
                with redirect_stderr(err), self.assertRaises(SystemExit) as raised:
                    cert_gate.check_junit(SimpleNamespace(cert=cert_bin, discovery=discovery, report=report))
                self.assertEqual(raised.exception.code, 1)
                self.assertIn("expected both observed passes and ignored tests", err.getvalue())

            with self.subTest("missing_test_rejected"):
                disc_json = make_nextest_discovery(
                    {
                        "t_pass": {"ignored": False, "filter-match": {"status": "matches"}},
                        "t_miss": {"ignored": False, "filter-match": {"status": "matches"}},
                    }
                )
                discovery, report = self._stage_inputs(root, disc_json, junit_pass)
                err = StringIO()
                with redirect_stderr(err), self.assertRaises(SystemExit) as raised:
                    cert_gate.check_junit(SimpleNamespace(cert=cert_bin, discovery=discovery, report=report))
                self.assertEqual(raised.exception.code, 1)
                lines = err.getvalue().splitlines()
                self.assertEqual(len(lines), 1)
                assert_single_line_clean(self, lines[0])
                self.assertIn("unaccepted test obligation test-coverage:fail:missing_result", lines[0])
                self.assertIn("t_miss", lines[0])

            with self.subTest("malformed_xml_surfaces_refusal"):
                disc_json = make_nextest_discovery(
                    {"t_pass": {"ignored": False, "filter-match": {"status": "matches"}}}
                )
                discovery, report = self._stage_inputs(root, disc_json, "<not-valid-xml")
                err = StringIO()
                with redirect_stderr(err), self.assertRaises(SystemExit) as raised:
                    cert_gate.check_junit(SimpleNamespace(cert=cert_bin, discovery=discovery, report=report))
                self.assertEqual(raised.exception.code, 1)
                lines = err.getvalue().splitlines()
                self.assertEqual(len(lines), 1)
                assert_single_line_clean(self, lines[0])
                self.assertIn("exit status 2", lines[0])
                self.assertIn("code=malformed_input", lines[0])
                self.assertIn("pointer=/xml/0", lines[0])
                self.assertIn("next=fix_input", lines[0])


if __name__ == "__main__":
    unittest.main()
