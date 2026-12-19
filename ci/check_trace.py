"""Match the requirements record to criterion names and Verifies comments on Rust tests."""
from collections import defaultdict
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
ID = r"AC-\d{2}-[1-9]\d*"


def definitions(text):
    rows = {}
    group = None
    for line in text.splitlines():
        if heading := re.fullmatch(r"### DD-(\d+) — .+", line):
            group = heading[1]
        if not line.startswith('|') or line.startswith(('| ID |', '| ---')):
            continue
        ident, shall, acceptance, strength = map(str.strip, line.strip('|').split('|'))
        if not re.fullmatch(ID, ident) or ident.split('-')[1] != group or not shall:
            raise ValueError(f'invalid requirements row: {line}')
        rank = re.fullmatch(r'(?:!\[\]\(ranks/v([1-5])\.svg\)\s*)?(`?)V([1-5])\2', strength)
        if not rank or (rank[1] and rank[1] != rank[3]):
            raise ValueError(f'{ident}: invalid verification strength: {strength}')
        if ident in rows:
            raise ValueError(f'duplicate requirement {ident}')
        named = set(re.findall(r'`(critx-cert::[\w:]+)`', acceptance))
        if bool(named) == acceptance.startswith('Not traced in this repository: '):
            raise ValueError(f'{ident}: name the test or state why it is not traced')
        rows[ident] = named
    if not rows:
        raise ValueError('no requirements')
    return rows


def links(path, text):
    # CERT uses adjacent outer doc comments on top-level #[test] functions.
    declarations = re.compile(r'((?:^///[^\n]*\n|^#\[[^\n]*\]\n)+)^fn (\w+)\(', re.M)
    tags_seen = 0
    for attrs, name in declarations.findall(text):
        if '#[test]' not in attrs.splitlines():
            continue
        ids = set()
        for tag in re.findall(r'^/// Verifies: ([^\n]*)$', attrs, re.M):
            if not re.fullmatch(fr'{ID}(?:, {ID})*', tag):
                raise ValueError(f'{path}: invalid Verifies list: {tag}')
            ids.update(tag.split(', '))
            tags_seen += 1
        for group, numbers in re.findall(r'(?:^|_)ac(\d{2})((?:_\d+)+)(?=_|$)', name):
            ids.update(f'AC-{group}-{n}' for n in numbers[1:].split('_'))
        if ids:
            if path.parent == Path('tests'):
                suite = path.stem
            elif path == Path('tests/support/report_cases.rs'):
                suite = 'parity::report_cases'
            else:
                raise ValueError(f'{path}: unknown test target for {name}')
            for ident in ids:
                yield ident, f'critx-cert::{suite}::{name}'
    if text.count('Verifies:') != tags_seen:
        raise ValueError(f'{path}: Verifies comment must be attached to its test')


def check(rows, references):
    found = defaultdict(set)
    for ident, test in references:
        if ident not in rows:
            raise ValueError(f'{test}: undefined criterion {ident}')
        found[ident].add(test)
    for ident, names in rows.items():
        if names != found[ident]:
            raise ValueError(f'{ident}: test links differ: {sorted(names ^ found[ident])}')


def main():
    rows = definitions((ROOT / 'docs/requirements.md').read_text(encoding='utf-8'))
    tracked = subprocess.check_output(['git', 'ls-files', '-z', '--', '*.rs'], cwd=ROOT)
    paths = [Path(os.fsdecode(p)) for p in tracked.split(b'\0') if p]
    check(rows, (ref for p in paths for ref in links(p, (ROOT / p).read_text(encoding='utf-8'))))
    print(f'{len(rows)} criteria match the test record')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
