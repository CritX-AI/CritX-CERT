# SPDX-License-Identifier: SUL-1.0
from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import runpy
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

first_use = runpy.run_path(str(Path(__file__).with_name('first-use.py')))


class FirstUseTests(unittest.TestCase):
    def test_candidate_check_requires_both_exact_commits_without_tags(self):
        check = first_use["check_siblings"]
        pins = {"CERT_REGEN_SHA": "a" * 40, "CERT_FOUNDATION_SHA": "b" * 40}
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            repo = workspace / "cert"
            repo.mkdir()
            for page in first_use["EXAMPLES"]:
                dest = repo / page
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes((first_use["ROOT"] / page).read_bytes())
            for name in ("ReGen", "critx-foundation"):
                sibling = workspace / name
                sibling.mkdir()
                (sibling / "Cargo.toml").touch()

            def head(step, spawn, argv, **kwargs):
                self.assertEqual(argv[3:], ["rev-parse", "HEAD"])
                commit = "a" * 40 if Path(argv[2]).name == "ReGen" else "b" * 40
                return SimpleNamespace(returncode=0, stdout=commit + "\n")

            with patch.dict(check.__globals__, ROOT=repo, launch=head), patch.dict(os.environ, pins):
                check()
                os.environ["CERT_REGEN_SHA"] = "c" * 40
                with self.assertRaisesRegex(ValueError, "expected HEAD"):
                    check()
                del os.environ["CERT_FOUNDATION_SHA"]
                with self.assertRaisesRegex(ValueError, "both siblings"):
                    check()

    def test_prepares_with_current_python_before_starting_cert(self):
        report = 'README.md: Find a test missing from a report'
        blocks = [(report, b'./missing-python prepare.py sample\nmissing-cert\n', b'')]
        clean_run = first_use['clean_run']
        for powershell in (False, True):
            with self.subTest(powershell=powershell), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / 'prepare.py').write_text(
                    'from pathlib import Path\nimport sys\n'
                    "Path(__file__).with_name('prepared').write_text(sys.argv[1])\n",
                    encoding='utf-8',
                )
                with (
                    redirect_stdout(StringIO()) as log,
                    patch.dict(os.environ, CARGO_TARGET_DIR=directory),
                    patch.dict(clean_run.__globals__, ROOT=root, run=lambda *args: True),
                    self.assertRaises(OSError) as raised,
                ):
                    clean_run(blocks, 'unused-shell', powershell)
                self.assertEqual((root / 'prepared').read_text(encoding='utf-8'), 'sample')
                self.assertIn(f'prepared sample files with {sys.executable}', log.getvalue())
                self.assertIn(f'{report}: examining sample report: could not start', str(raised.exception))
                binary = 'missing-cert.exe' if powershell else 'missing-cert'
                self.assertIn(repr(str(root.resolve() / 'debug' / binary)), str(raised.exception))

    def test_missing_shell_names_program_and_step(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = str(Path(directory) / 'missing-shell')
            for powershell, step in ((False, 'probing shell version'), (True, 'running first-use examples')):
                with self.subTest(powershell=powershell), self.assertRaises(OSError) as raised:
                    first_use['run']([], missing, powershell, Path(directory))
                self.assertIn(f'{step}: could not start {missing!r}', str(raised.exception))


if __name__ == '__main__':
    unittest.main()
