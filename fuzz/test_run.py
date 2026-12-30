"""Exercise the Linux campaign scheduler without building a fuzzer."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

if __package__:
    from .run import TARGET, campaign
else:
    from run import TARGET, campaign


PREFIX = """\
import json, os, sys
from pathlib import Path
trace, *argv = sys.argv[1:]
assert argv[2] == '--worker', argv
jobs = json.loads(Path(argv[3]).read_text())
with open(trace, 'a') as output:
    print(json.dumps([[command[1].split('=', 1)[1], command[4], command[8]]
                      for _, command in jobs]), file=output)
os.execv(argv[0], argv)
"""

FUZZER = """\
#!/usr/bin/env python3
import os, sys, time
from pathlib import Path
target = os.environ['CERT_FUZZ_TARGET']
corpus = Path(sys.argv[1])
seed = int(sys.argv[2].split('=')[1])
seconds = int(sys.argv[6].split('=')[1])
print(f'stand-in: {target}', flush=True)
peers = {'archive': 'assurance_case', 'assurance_case': 'archive'}
if seed == 1 and target in peers:
    campaign = corpus.parents[1]
    (campaign / f'{target}.started').touch()
    deadline = time.monotonic() + 5
    while not (campaign / f'{peers[target]}.started').exists():
        if time.monotonic() >= deadline:
            sys.exit('batch peer did not start concurrently')
        time.sleep(0.01)
evolved = corpus / 'evolved'
assert evolved.exists() == (seed == 2)
evolved.write_bytes(b'new corpus')
if target == 'archive':
    artifacts = Path(sys.argv[7].split('=', 1)[1])
    (artifacts / 'crash').write_bytes(b'stand-in crash')
if target == 'database_manifest':
    seconds -= 1
print(f'Done 2 runs in {seconds} seconds')
sys.exit(7 if target == 'archive' else 0)
"""


class CampaignTest(unittest.TestCase):
    def test_batches_stop_only_failed_targets(self):
        targets = ['archive', 'assurance_case', 'database_manifest', 'discovery', 'examination']
        with TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / 'campaign'
            output.mkdir()
            build = root / 'build'
            binary = build / TARGET / 'release' / 'cert-fuzz'
            binary.parent.mkdir(parents=True)
            binary.write_text(FUZZER)
            binary.chmod(0o755)
            trace = root / 'prefix.jsonl'
            args = argparse.Namespace(jobs=2, seconds=1201, output=output,
                                      runner=[sys.executable, '-c', PREFIX, str(trace)])
            self.assertEqual(campaign(args, build, targets), 1)

            batches = [(targets[:2], 1, 1200), (targets[1:2], 2, 1),
                       (targets[2:4], 1, 1200), (targets[3:4], 2, 1),
                       (targets[4:], 1, 1200), (targets[4:], 2, 1)]
            self.assertEqual([json.loads(line) for line in trace.read_text().splitlines()],
                             [[[target, f'-seed={seed}', f'-max_total_time={seconds}'] for target in members]
                              for members, seed, seconds in batches])
            for target in targets:
                with self.subTest(target=target):
                    dest = output / target
                    record = json.loads((dest / 'result.json').read_text())
                    complete = target not in ('archive', 'database_manifest')
                    self.assertEqual(record['jobs'], 2)
                    self.assertEqual(record['completed'], complete)
                    self.assertEqual([s['exit'] for s in record['sessions']],
                                     [0, 0] if complete else [7 if target == 'archive' else 0])
                    self.assertEqual(record['seconds'], 1199 if target == 'database_manifest' else 1201 if complete else 1200)
                    self.assertNotIn('evolved', record['initial'])
                    self.assertEqual(record['final']['evolved'], hashlib.sha256(b'new corpus').hexdigest())
                    self.assertEqual(record['artifacts'],
                                     {'crash': hashlib.sha256(b'stand-in crash').hexdigest()} if target == 'archive' else {})
                    self.assertEqual(sorted(p.read_text().splitlines()[0] for p in dest.glob('libfuzzer-*.log')),
                                     [f'stand-in: {target}'] * (2 if complete else 1))


if __name__ == '__main__':
    unittest.main()
