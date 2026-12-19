"""From the package root: examine-dispatch.py ABSOLUTE_CERT_PATH HOST_DECISION."""

import json
from pathlib import Path
import subprocess
import sys


if len(sys.argv) != 3 or not Path(sys.argv[1]).is_absolute():
    sys.exit("Supply the absolute path to critx-cert and the separate dispatch host decision file.")
decision = json.loads(Path(sys.argv[2]).read_bytes())["result"]
args = [sys.argv[1], "analyze", decision["examined_review"]["key"],
        "--input", decision["snapshot"]["key"].rsplit("/", 1)[-1],
        "--requirements", decision["requirements"]["key"], "--independent"]
for option, member in (("examined-review", "examined_review"),
                       ("requirements-binding", "requirements"), ("snapshot-binding", "snapshot")):
    args.extend(["--" + option, json.dumps(decision[member], separators=(",", ":"))])
for route in decision.get("selected_routes", []):
    if route["witnessed"]:
        for member in ("admission", "receipt"):
            args.extend(["--route-" + member, json.dumps(route[member], separators=(",", ":"))])
sys.exit(subprocess.run(args).returncode)
