<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/ares-inverse-static.svg">
  <img src="docs/assets/ares-inverse-animated.svg" alt="Ares inverse: continuous woven net" width="160" height="160">
</picture>

# CritX CERT

CritX CERT checks a delivery offline against the results you require. A CI job can report success after it skips a test suite. CERT compares the saved report with an independent test list and identifies each missing, disabled, or failed case.

For a supplier handoff, check the original files against the inventory, then follow requirements to tests, coverage and assurance arguments. The CLI, MCP server and Rust examiner check recorded evidence offline without running its producers.

[CritX Foundation](https://critx.ai/foundation/) supplies the byte bindings in `critx.inventory/1`, the Assurance-Driven Design handoff in `critx.add-bundle/2` and the step declarations in `critx.verification-recipe/1`. Its [Wire and Protocol readers](https://github.com/CritX-AI/CritX-Foundation) enforce the record formats and input limits.

CERT 0.3.0 uses Foundation 0.4.0 to resolve the observed repository graph and optional architectural overlay. For an [ADD handoff](https://critx.ai/cert/reference/#add-bundle), CERT checks the cited sources and byte ranges against the supplied inventory, including captures transported as ordered chunks. Keep earlier sealed handoffs with their original reader.

Read the documentation at [critx.ai/cert](https://critx.ai/cert/) or [build from source](#get-the-source-libraries).

![The read-only examiner checks inventory views for CLI, MCP and Rust callers. Only the CLI’s repeat command runs a trusted tool on a verified copy.](docs/assets/examination-flow-light.svg#gh-light-mode-only)
![The read-only examiner checks inventory views for CLI, MCP and Rust callers. Only the CLI’s repeat command runs a trusted tool on a verified copy.](docs/assets/examination-flow-dark.svg#gh-dark-mode-only)

## Check C, C++ and Rust verification results

To check a recorded verification recipe, select its reader and the inventory it binds. For an independent C++ observation, select a step and the absolute path of a trusted local tool.

```sh
critx-cert verify verification.json --reader critx.verification-recipe/1 --input delivery/inventory.json
critx-cert repeat verification.json --input delivery/inventory.json --step cpp-tests --allow-exec --tool ctest=/opt/verification/bin/ctest
```

CERT reads CTest, Cppcheck, Clang-Tidy, CBMC and Kani reports directly. [Repeat verification steps](https://critx.ai/cert/repeat-verification/) explains the expected evidence, including discovery, lint baselines and mechanical agreement. Only the CLI’s `repeat` command starts a producer. It runs the selected tool on a verified copy, checks input digests again and compares fresh results with recorded outcomes.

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

## Get the source libraries

To build from source, install `rustup` and your platform’s native linker. From the CERT checkout, clone the pinned releases of [CritX Foundation](https://critx.ai/foundation/) and [ReGen](https://regen.critx.ai/) into sibling directories.

```sh
git clone --branch v0.4.0 --depth 1 https://github.com/CritX-AI/CritX-Foundation ../critx-foundation
git clone --branch v2.2.0 --depth 1 https://github.com/CritX-AI/ReGen ../ReGen
```

Cargo uses [ci/cargo-siblings.toml](ci/cargo-siblings.toml) to locate both libraries and resolves the remaining dependencies from its cache or the registry.

## Build and run

Choose the commands for your shell to build the CLI and MCP server with the pinned Rust toolchain and add both binaries to your current path.

**Windows PowerShell 5.1 or PowerShell 7**

```powershell
cargo --config ci/cargo-siblings.toml build --locked --features cli,mcp
$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { "$PWD\target" }
$env:Path = "$target\debug;$env:Path"
```

**macOS or Linux**

```sh
cargo --config ci/cargo-siblings.toml build --locked --features cli,mcp
export PATH="${CARGO_TARGET_DIR:-$PWD/target}/debug:$PATH"
```

Run the following examples from the CERT checkout in the same shell.

## Check the files you received

Audit the four files in the [example inventory](examples/assurance-case/inventory.json) against their recorded byte lengths and SHA-256 digests. Expect exit `0` and four matches.

```sh
critx-cert audit examples/assurance-case/inventory.json --format text
```

```text
Audit — critx.examination/1 (sha256:40ac491d174c708066bd607925c920f7116b9bc4a1f6ff7a62e19805248aead8)
bytes [case.json] Pass: matched
bytes [evidence/index-run.txt] Pass: matched
bytes [evidence/schema-check.txt] Pass: matched
bytes [policy.json] Pass: matched
```

The audit identifies the files. To check whether the release index generator resumes an interrupted build with an identical index, examine the argument and its evidence.

## Check the claim separately

Apply the policy supplied with the example to the case.

```sh
critx-cert assess case.json --input examples/assurance-case/inventory.json --policy policy.json --format text
```

CERT exits with code `1`. Structure and evidence binding pass, but completeness remains `Unknown`. Trace the restart claim from `G-restart` through the Goal Structuring Notation (GSN) argument.

```sh
critx-cert analyze case.json --input examples/assurance-case/inventory.json --reader critx.assurance-case/2 --gsn G-restart --format text
```

At `G-fit`, the evidence covers a schema check and an uninterrupted run. Neither establishes what happens after a restart. The case also refers to a separate platform argument. Both gaps remain open (exit `1`).

## Find a test missing from a report

CERT compares the saved `cargo-nextest` discovery list (`list.json`) with the JUnit report (`suite.xml`) without running the tests. In this example, binaries `A` and `B` each define `tests::parse`. Use Python 3 to unpack the example into a new `report-inputs` directory.

**Windows PowerShell**

```powershell
py examples/report-inputs/prepare.py report-inputs
critx-cert test suite.xml --input report-inputs/reports/inventory.json --reader nextest-junit --preset required-tests-passed --discovery list.json --format text
```

**POSIX shell**

```sh
python3 examples/report-inputs/prepare.py report-inputs
critx-cert test suite.xml --input report-inputs/reports/inventory.json --reader nextest-junit --preset required-tests-passed --discovery list.json --format text
```

```text
Test — critx.examination/1 (sha256:389140709690cef2207f172fd1f937c7df16c4085591929d7cadff9b418b4074)
test-member [["A","tests::parse"]] Fail: divergent
test-coverage [["B","tests::parse"]] Fail: missing_result
test-member [["B","tests::parse"]] Unknown: missing_member
```

CERT exits with code `1`. The report records a failure and a passing retry for `A` on unchanged inputs. It omits `B`, so coverage for `B` fails and its test outcome stays `Unknown`.

## Requirements and assurance

Compare the [requirements](docs/requirements.md) with CERT’s [assurance case](assurance-case.json). A passing examination grants no certification, domain acceptance or authority to act.

See the [security policy](SECURITY.md), [Sustainable Use License 1.0](LICENSE) and [notices](NOTICE.md).
