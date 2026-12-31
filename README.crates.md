# CritX CERT

**Exposing theater, demonstrating rigor.** [CritX CERT 0.3.0 (Ares⁻¹)](https://critx.ai/cert/) checks a delivery offline against the results you require. A CI job can report success after it skips a test suite. CERT compares the saved report with an independent test list and identifies each missing, disabled, or failed case.

For a supplier handoff, check the original files against the inventory, then trace requirements to tests, coverage, and assurance arguments. The CLI, MCP server, and Rust library share a read-only examiner that records each obligation and its outcome in `critx.examination/1`.

[CritX Foundation 0.4.0](https://critx.ai/foundation/) defines the byte bindings in `critx.inventory/1`, the Assurance-Driven Design handoff in `critx.add-bundle/2`, and the step declarations in `critx.verification-recipe/1`. Its [Wire and Protocol readers](https://github.com/CritX-AI/CritX-Foundation) enforce the record formats and input limits.

For an [ADD handoff](https://critx.ai/cert/reference/#add-bundle), CERT resolves the observed repository graph (`critx.repo-graph/2`) and optional architectural overlay (`critx.repo-graph-overlay/1`). CERT checks the cited sources and byte ranges against the supplied inventory, including captures transported as ordered chunks. Keep earlier sealed handoffs with their original reader.

CERT checks environment floors separately from scaled channel budgets in [target measurements](https://critx.ai/cert/repeat-verification/#target-observations) (`critx.target-measurement/1`). For `critx.instrumentation-equivalence/1`, it compares behavior across paired uninstrumented and instrumented traces and checks probe overhead against any declared timing budget.

For [ReGen 2.2.0 transformation records](https://critx.ai/cert/transformation-receipts/), `report` and `assess` check the structure of `regen.transformation-metrics/2` and `regen.element-trace/2`. The `verify` command checks `regen.roundtrip/2`, `critx.workload-review/2`, and `critx.rollout-review/1` against the supplied originals bound by `critx.inventory/1`. With the `transformation-receipts` feature, `verify` also checks `critx-cert-transformation-input/1` against those originals.

[Evidence readers](https://critx.ai/cert/reference/#evidence-records) cover JUnit and Open Test Reporting results, SARIF findings, CycloneDX 1.5 and 1.6 software bills of materials, and source coverage. The [optional `db-snapshots` reader](https://critx.ai/cert/features/) checks exported database snapshots offline.

## Check C, C++ and Rust verification results

To check a recorded verification recipe, select its reader and the inventory it binds. For an independent C++ observation, select a step and the absolute path of a trusted local tool.

```sh
critx-cert verify verification.json --reader critx.verification-recipe/1 --input delivery/inventory.json
critx-cert repeat verification.json --input delivery/inventory.json --step cpp-tests --allow-exec --tool ctest=/opt/verification/bin/ctest
```

CERT reads CTest, Cppcheck, Clang-Tidy, CBMC, and Kani reports directly. [Repeat verification steps](https://critx.ai/cert/repeat-verification/) explains the expected evidence, including discovery, lint baselines, and mechanical agreement. Only the CLI’s `repeat --allow-exec` command starts a producer. It runs the selected tool on a verified copy, rechecks input digests, and compares fresh results with recorded outcomes.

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

| Exit | Meaning |
| --- | --- |
| `0` | All required obligations passed. |
| `1` | At least one required obligation failed, stayed unknown, or went unchecked. Inspect the evidence. |
| `2` | CERT refused the input, found a usage error, or could not write the output. If stderr reports an output delivery failure, discard partial output and check the destination. Otherwise, follow the refusal record's next action. |

No examination, report, policy match, or formal proof authenticates an author, certifies a system, grants domain acceptance, or confers release authority (`AoU-5`).
