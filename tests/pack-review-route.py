#!/usr/bin/env python3
"""Pack an exported UTF-8 test package without changing its keys or bytes.

For the route packages, run the fixture tests in Workflow's
examples/review-route.md. From this checkout, with the same export directory:
    for case in clean-first finding-first recovery earlier-delivery claimed-closure; do
        output=tests/fixtures/review-route/$case
        host=$WORKFLOW_REVIEW_FIXTURES/$case.decide.json
        python3 tests/pack-review-route.py "$WORKFLOW_REVIEW_FIXTURES/$case" "$output.json" --decision "$host"
        cp "$host" "$output.decide.json"
    done
"""

import argparse
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("export", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--decision", type=Path, help="keep only the review examination inputs")
    args = parser.parse_args()
    root = args.export.resolve(strict=True)
    output = args.output.resolve()
    if not root.is_dir() or output.is_relative_to(root):
        parser.error("export must be a directory and output must be outside it")
    members = {}
    for path in root.rglob("*"):
        if path.is_symlink():
            parser.error(f"symlink in export: {path}")
        if path.is_file():
            members[path.relative_to(root).as_posix()] = path.read_bytes().decode("utf-8")
    if args.decision:
        host = json.loads(args.decision.read_bytes())["result"]
        keys = {Path(host["snapshot"]["key"]).name, host["examined_review"]["key"],
                host["requirements"]["key"], "separate-inventory.json", "separate.json", "source.json"}
        for route in host.get("selected_routes", []):
            keys.update(route[field]["key"] for field in ("admission", "receipt", "run"))
            receipt = json.loads(members[route["receipt"]["key"]])
            keys.update(receipt[field]["key"] for field in ("inputs", "answer"))
        members = {k: v for k, v in members.items()
                   if k in keys or {"originals", "review-context"}.intersection(Path(k).parts)}
    output.write_bytes((json.dumps(members, sort_keys=True, indent=2) + "\n").encode("ascii"))


if __name__ == "__main__":
    main()
