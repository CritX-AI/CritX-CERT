#!/usr/bin/env python3
"""Check every shipped configuration; --write emits the current source baseline."""
import argparse
from collections import defaultdict
from functools import cache
import hashlib
import json
import re
import sys
import difflib
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
RECORD = ROOT / "ci/lint-sites.toml"
FEATURES = ("", "cli", "mcp", "cli,mcp,archive,review-graph", "db-snapshots", "transformation-receipts")
MAX_TRACKED_PATH = 100


ITEM = re.compile(r"^( *)(?:(?:pub(?:\([^)]*\))?|unsafe|async|default|const|extern \"[^\"]*\") )*(?:(?:fn|struct|enum|union|trait|mod|type|static|const|macro_rules!)\s*([\w]+)|impl(?:<[^>]*>)?\s+([^{}]+))")


@cache
def source(path):
    return path.read_text(encoding="utf-8").splitlines()


@cache
def enclosing(path, line):
    # rustfmt puts enclosing items at successively smaller indentations.
    lines = source(path)
    depth = len(lines[line]) - len(lines[line].lstrip()) + 1
    items = []
    for index in range(line, -1, -1):
        text = lines[index]
        if not text.strip():
            continue
        indent = len(text) - len(text.lstrip())
        if indent >= depth:
            continue
        match = ITEM.match(text)
        if match:
            items.append((match[2] or match[3]).strip())
            depth = indent
        elif text.lstrip().startswith("}"):
            depth = indent
        if not depth:
            break
    return "::".join(reversed(items)) or "<module>"


def collect(records, sites):
    finished = False
    for record in records:
        message = json.loads(record)
        if message['reason'] == 'build-finished':
            finished = message['success']
        if message['reason'] != 'compiler-message':
            continue
        diag = message['message']
        if diag['level'] not in ('warning', 'error'):
            continue
        if diag['level'] == 'error':
            raise RuntimeError(diag['rendered'])
        manifest = Path(message['manifest_path'])
        if manifest != ROOT / 'Cargo.toml':
            continue
        lint = (diag['code'] or {}).get('code')
        if lint == 'unfulfilled_lint_expectations':
            raise RuntimeError('remove the stale expectation: ' + diag['rendered'])
        if not lint:
            raise RuntimeError(diag['rendered'])
        for span in (s for s in diag['spans'] if s['is_primary']):
            # A macro's defining span can be outside the consuming crate.
            while not (ROOT / span['file_name']).is_file() and span.get('expansion'):
                span = span['expansion']['span']
            path = (ROOT / span['file_name']).resolve()
            relative = path.relative_to(ROOT).as_posix()
            if relative in ('src/kernels.rs', 'src/attest.rs', 'src/promotion.rs'):
                raise RuntimeError(diag['rendered'])
            line = span['line_start'] - 1
            item = enclosing(path, line)
            # Bind the source spelling, not the line number. Preserve multiplicity
            # of identical expressions; coalesce a site compiled in several targets.
            spelling = '\n'.join(s['text'].strip() for s in span['text'])
            key = (lint, relative, item, hashlib.sha256(spelling.encode()).hexdigest()[:16])
            sites[key].add((line, span['column_start'], span['line_end'], span['column_end']))
    if not finished:
        raise RuntimeError('incomplete Clippy stream')


def check_tracked_paths():
    tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT)
    overlong = [
        path for raw in tracked.split(b"\0") if raw
        if len((path := os.fsdecode(raw)).encode("utf-16-le", "surrogatepass")) // 2 > MAX_TRACKED_PATH
    ]
    if overlong:
        for path in overlong:
            print(f"tracked path exceeds {MAX_TRACKED_PATH} UTF-16 code units: {path!r}", file=sys.stderr)
        raise SystemExit(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--target")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--paths-only", action="store_true", help="check tracked path lengths without running Cargo")
    args = parser.parse_args()
    check_tracked_paths()
    if args.paths_only:
        return
    opts = ["--locked", "--offline", "--no-default-features"]
    if args.target:
        opts += ["--target", args.target]
    if args.config:
        opts += ["--config", str(args.config.resolve())]
    sites = defaultdict(set)
    for features in FEATURES:
        selection = ["--features", features] if features else []
        with subprocess.Popen(["cargo", "clippy", *opts, *selection, "--all-targets", "--message-format=json"], cwd=ROOT, stdout=subprocess.PIPE, encoding="utf-8") as proc:
            collect(proc.stdout, sites)
            if proc.wait():
                raise SystemExit(proc.returncode)
    # Clippy diagnoses stale expectations. syn checks their lint, file and item,
    # including cfg-gated items that the current host may not compile.
    with tempfile.TemporaryDirectory() as directory:
        output = Path(directory) / "sites.toml"
        result = subprocess.run(["cargo", "test", *opts, "--test", "lint_sites"], cwd=ROOT,
                                env={**os.environ, "CERT_LINT_SITE_OUTPUT": str(output)})
        if not output.exists():
            raise SystemExit(result.returncode or 1)
        # Each diagnostic binds the item and source spelling, not its line number.
        current = output.read_text(encoding="utf-8") + "\n[diagnostics]\n"
        by_lint = defaultdict(list)
        for (lint, path, item, spelling), locations in sorted(sites.items()):
            by_lint[lint].append(f"{path} | {item} | {spelling} | {len(locations)}")
        for lint, rows in sorted(by_lint.items()):
            current += json.dumps(lint) + " = [\n" + "".join("    " + json.dumps(r) + ",\n" for r in rows) + "]\n"
        if args.write:
            RECORD.write_text(current, encoding="utf-8", newline="\n")
        elif current != RECORD.read_text(encoding="utf-8"):
            sys.stderr.writelines(difflib.unified_diff(RECORD.read_text(encoding="utf-8").splitlines(True), current.splitlines(True), "record", "observed"))
            raise SystemExit("lint record differs; remove fixed sites and fix new ones")
        result.check_returncode()


if __name__ == "__main__":
    main()
