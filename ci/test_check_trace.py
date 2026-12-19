from pathlib import Path
import runpy
import unittest

trace = runpy.run_path(str(Path(__file__).with_name('check_trace.py')))


class TraceTests(unittest.TestCase):
    page = ('### DD-02 — Review\n| AC-02-3 | Check units. | `critx-cert::suite::ac02_3_check` | V2 |\n'
            '| AC-02-4 | Check a dispatch. | Not traced in this repository: no dispatch test. | V2 |')

    def test_duplicate_or_misplaced_definition(self):
        for text in (self.page + '\n' + self.page, self.page.replace('DD-02', 'DD-04')):
            with self.assertRaises(ValueError):
                trace['definitions'](text)

    def test_strength_matches_optional_gauge(self):
        rows = trace['definitions'](self.page)
        for strength in ('V1', '`V2`', '![](ranks/v3.svg) V3', '![](ranks/v5.svg) `V5`'):
            with self.subTest(strength=strength):
                self.assertEqual(trace['definitions'](self.page.replace('V2', strength)), rows)
        for strength in ('', 'V0', 'V6', 'V2 extra', '`V2', 'V2`',
                         '![](ranks/v2.svg)', '![](ranks/v1.svg) `V2`'):
            with self.subTest(strength=strength), self.assertRaises(ValueError):
                trace['definitions'](self.page.replace('V2', strength))

    def test_tags_and_names_resolve_to_the_same_record(self):
        rows = trace['definitions'](self.page)
        def check(body):
            trace['check'](rows, trace['links'](Path('tests/suite.rs'), body))
        body = '/// Verifies: AC-02-3\n#[test]\nfn ac02_3_check() {}'
        check(body)
        for invalid in (body.replace('02-3', '02-9'), body.replace('ac02_3', 'ac02_3_4'),
                        body.replace('ac02_3', 'ac02_3_ac04_1'), body.replace('check()', 'other()'),
                        body.replace('#[test]', 'fn helper() {}\n#[test]'), ''):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                check(invalid)


if __name__ == '__main__':
    unittest.main()
