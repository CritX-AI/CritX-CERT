# CritX CERT

CritX CERT checks a delivery offline against the results you require. A CI job can report success after it skips a test suite. CERT compares the saved report with an independent test list and identifies each missing, disabled, or failed case.

For a supplier handoff, check the original files against the inventory, then follow requirements to tests, coverage, and assurance arguments. For a coding agent, return the unmet obligations through the CLI or MCP and check the next revision against the same expectations. CERT reads the supplied bytes without modifying them, contacting a service, or rerunning the producers.

CERT builds on [CritX Foundation](https://critx.ai/foundation/) ([source repository](https://github.com/CritX-AI/critx-foundation)), which provides the `critx-wire` byte-binding manifests (`critx.inventory/1`) and bounded parsers, the `critx-protocol` lifecycle and handoff schemas (`critx.add-bundle/1`), and the suite's core values and assurance-driven design philosophy. Choose the reader and policy independently of the delivery; optional readers also examine archives, ReGen transformation receipts, and typed database exports.

## Install from crates.io

Install the CLI alone from the registry.

```sh
cargo install --locked critx-cert --features cli
```

To include the `critx-cert-mcp` stdio server and all optional readers, select their features at installation.

```sh
cargo install --locked critx-cert --features cli,mcp,archive,review-graph,db-snapshots,transformation-receipts
```

To use the Rust library alone, run `cargo add critx-cert --no-default-features` in your project. Call `critx_cert::examine` with a purpose, selection, binding views and limits inside `critx_cert::on_examination_stack`. Check `Examination::complete()` for the required outcomes.

## Check a delivery

The commands below use a `critx.inventory/1` file named `inventory.json` in the current directory. Each key names a file relative to that inventory. Use the original inventory for a real delivery. With the synthetic files below, the audit exits `0` and the other four commands exit `1`.

<details>
<summary>Create a synthetic delivery in an empty directory with Python 3</summary>

```sh
python3 - <<'PY'
import hashlib, json
from pathlib import Path

case = {
    "format": "critx.assurance-case/2",
    "case": {"id": "parser", "title": "Parser checks", "subject": "Parser",
             "root_goal": "G1", "modules": [],
             "revision": {"number": 1, "predecessor_sha256": None}},
    "authority_boundary": {"domain_acceptance": False, "external_authority": False},
    "nodes": [{"id": "G1", "kind": "goal", "claim_kind": "design_goal",
               "statement": "The parser rejects truncated input.", "status": "in_progress",
               "undeveloped": True, "uninstantiated": False}],
    "links": []
}
suite = {"status": "listed", "testcases": {"valid": {}, "truncated": {}}}
files = {
    "case.json": json.dumps(case),
    "list.json": json.dumps({"rust-suites": {"parser": suite}}),
    "suite.xml": '<testsuite name="parser" tests="1"><testcase name="valid"/></testsuite>'
}
entries = []
for key, text in files.items():
    data = text.encode()
    Path(key).write_bytes(data)
    entries.append(dict(key=key, byte_len=len(data), sha256=hashlib.sha256(data).hexdigest()))
Path("inventory.json").write_text(json.dumps({"format": "critx.inventory/1", "entries": entries}))
PY
```

</details>

1. Audit the listed bytes. All three files in the sample match. If a file differs, compare it with the original before interpreting the report.

   ```sh
   critx-cert audit inventory.json --format text
   ```

2. Apply the `required-tests-passed` policy preset to the JUnit report alone. The recorded test passes, but the expected test population remains unknown.

   ```sh
   critx-cert assess suite.xml --input inventory.json --reader nextest-junit --preset required-tests-passed --format text
   ```

3. Compare the report with the saved discovery list. The sample lacks a result for `truncated`. Coverage fails and the test outcome stays unknown.

   ```sh
   critx-cert test suite.xml --input inventory.json --reader nextest-junit --preset required-tests-passed --discovery list.json --format text
   ```

4. Check the complete argument and its evidence. The sample leaves goal `G1` unsupported.

   ```sh
   critx-cert assurance-case-check case.json --input inventory.json --format text
   ```

5. Trace the open goal by its identifier. For another argument, substitute the goal or link you want to inspect.

   ```sh
   critx-cert analyze case.json --input inventory.json --reader critx.assurance-case/2 --gsn G1 --format text
   ```

## Interpret the exit code

Use `--format json` to retain the `critx.examination/1` record in CI.

| Exit | Meaning                                                                                            |
| ---- | -------------------------------------------------------------------------------------------------- |
| `0`  | All required obligations passed.                                                                   |
| `1`  | At least one required obligation is unmet or unknown. Inspect the cited evidence.                  |
| `2`  | CERT refused the input, found a usage error or could not deliver the output. Check the diagnostic. |
