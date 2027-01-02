# SPDX-License-Identifier: SUL-1.0
from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch

first_use = runpy.run_path(str(Path(__file__).with_name('first-use.py')))


class FirstUseTests(unittest.TestCase):
    def test_both_guides_build_the_locked_cli_and_mcp_for_each_platform(self):
        for platform in first_use["PLATFORMS"]:
            with self.subTest(platform=platform):
                builds = [(location, commands.splitlines()[0])
                          for location, commands, _ in first_use["examples"](platform)
                          if location.endswith(": Build and run")]
                self.assertEqual(builds, [
                    (f"{page}: Build and run", b'cargo build --locked --features "cli,mcp"')
                    for page in first_use["EXAMPLES"]
                ])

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
