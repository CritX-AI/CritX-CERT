<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/ares-inverse-static.svg">
  <img src="docs/assets/ares-inverse-animated.svg" alt="Ares inverse: continuous woven net" width="160" height="160">
</picture>

# CritX CERT

**Exposing theater, demonstrating rigor.** CritX CERT 0.3.0 (Ares⁻¹) examines supplied delivery evidence offline against caller-selected expectations and records required and advisory obligation outcomes in a canonical examination report. A green build can still skip a required test suite or leave a model-checking property unresolved.

CERT audits frozen transfer inventories, reconciles JUnit and CTest reports against independent discovery lists, and evaluates test reports, static-analysis outputs, and Dialectical GSN cases under bound policies or assessment presets (`assess`). Dedicated readers check Open Test Reporting event logs (`otr@1` in `test`) and CycloneDX SBOMs (`cyclonedx@1.6` in `verify`) alongside ReGen 2.2.0 transformation, workload, and rollout receipts. For C, C++, and Rust deliveries, CERT checks verification recipes, target measurements, instrumentation-equivalence traces, CritX Foundation 0.4.0 Assurance-Driven Design handoffs, and linked assurance sets. Only the CLI's opt-in `repeat --allow-exec` command invokes caller-selected tools on a verified copy; all other purposes read supplied artifacts without starting ambient producers.

Read the manual at [critx.ai/cert](https://critx.ai/cert/), [install from crates.io](#install-from-cratesio), or [build from source](#get-the-source-libraries).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/examination-flow-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/examination-flow-light.svg">
  <img alt="The read-only examiner checks inventory views for CLI, MCP and Rust callers. Only the CLI’s repeat command runs a trusted tool on a verified copy." src="docs/assets/examination-flow-light.svg">
</picture>

## Examination purposes

The `critx-cert` CLI, the `critx-cert-mcp` stdio server, and the `critx_cert` Rust library share one read-only examiner kernel (`#![forbid(unsafe_code)]`) that treats every supplied artifact as bounded, inert data.

| Purpose / command | What it examines offline | Key readers and records |
| --- | --- | --- |
| `audit` | Verifies every entry in a frozen transfer inventory against its recorded byte length and SHA-256 digest without following unselected links. | `critx.inventory/1` |
| `test`, `assess` | Reconciles JUnit, `cargo-nextest` JUnit, and CTest XML reports against `critx.test-discovery/1` manifests or checks `otr@1` event logs (`test`), and evaluates test, static-analysis, or mapped tool reports with built-in assessment presets (`required-tests-passed`, `no-error-findings`, `lint-ratchet`) and optional bound policy criteria (`assess`). | `ctest-xml`, `junit`, `nextest-junit`, `otr@1`, `critx.test-discovery/1`, `sarif@2.1.0`, `clang-tidy`, `cppcheck-xml`, `critx-cert-policy/1` |
| `verify` | Checks ReGen 2.2.0 conversion, workload, and rollout receipts; C, C++, and Rust verification recipes; target measurements and probe-equivalence traces; Foundation 0.4.0 ADD handoffs (observed graph, optional overlay, and chunked captures); linked GSN sets; CycloneDX 1.5 and 1.6 SBOMs; source coverage; requirement traces; durable handoffs; and optional archives or native receipts. | `regen.roundtrip/2`, `regen.requirement-set/1`, `critx.public-workload/1`, `critx.workload-review/2`, `critx.stack-verdict/1`, `critx.rollout-review/1`, `critx.verification-recipe/1`, `critx.target-measurement/1`, `critx.instrumentation-equivalence/1`, `critx.add-bundle/2`, `critx.assurance-set/1`, `cyclonedx@1.6`, `critx.coverage-report/1`, `critx.trace-plan/1`, `critx.durable-handoff/1`, optional `archive` and `critx-cert-transformation-input/1` |
| `assurance-case-check`, `analyze` | Enforces whole-case completeness and evidence bindings on a GSN `/2` argument, traces individual goals or challenges (`--gsn`), checks saved or delegated reviews, and inspects wire packets or optional review graphs. | `critx.assurance-case/2`, `critx.assurance-set/1`, `critx.review/1`, `critx-wire.packet/1`, optional `critx-cert.review-inspect/1` |
| `report`, `validate` | Validates standalone native schemas and ReGen `/2` metrics or traces (`report`), and checks lifecycle relationships across isolated `baseline`, `attempt`, and `delivery` views (`validate`). | `regen.transformation-metrics/2`, `regen.element-trace/2`, `critx.plan/1`, `critx.run/1`, `critx.decision/1`, optional `critx-cert-db-stream-input/1` (feature `db-snapshots`) |
| `repeat` (CLI only) | Replays selected verification-recipe steps on verified copies with explicit `--allow-exec` consent and `--tool DRIVER=/abs/path` bindings, rechecks input and tool digests, and compares fresh output with recorded results under the same readers. | `critx.verification-recipe/1` (`ctest`, `cbmc`, `kani`, `cargo-nextest`, `lean`, and caller-selected drivers) |

### Check and repeat a verification recipe

Pass a recorded C, C++, or Rust verification recipe and its bound inventory to `verify` to check CTest, Cppcheck, Clang-Tidy, CBMC, Kani, and proof receipts offline. To add an independent local observation on a verified copy, run the CLI's opt-in `repeat` command with explicit absolute executable paths:

```sh
critx-cert verify verification.json --reader critx.verification-recipe/1 --input delivery/inventory.json
critx-cert repeat verification.json --input delivery/inventory.json --step cpp-tests --allow-exec --tool ctest=/opt/verification/bin/ctest
```

See [Repeat verification steps](https://critx.ai/cert/repeat-verification/) for discovery reconciliation, lint baselines, proof witnesses, [target measurements](https://critx.ai/cert/repeat-verification/#target-observations) (`critx.target-measurement/1`), and `critx.instrumentation-equivalence/1` trace comparison, and [Verify ReGen transformations](https://critx.ai/cert/transformation-receipts/) for conversion and deployment receipts.

## Install from crates.io

Install the CLI alone from crates.io (library MSRV `1.98.1`; this checkout pins Rust `1.100.1` via [rust-toolchain.toml](rust-toolchain.toml)):

```sh
cargo install critx-cert --locked --features cli
```

To include the `critx-cert-mcp` stdio server and all optional readers, enable their features at installation:

```sh
cargo install critx-cert --locked --features cli,mcp,archive,review-graph,db-snapshots,transformation-receipts
```

To embed the Rust library alone without CLI or async dependencies, run `cargo add critx-cert --no-default-features` in your project. Call `critx_cert::examine` with a purpose, selection, binding views, and limits inside `critx_cert::on_examination_stack`, then check `Examination::complete()` for the required outcomes.

## Check a delivery

The commands below examine a `critx.inventory/1` file named `inventory.json` in the current directory, where each key names a file relative to that inventory. Use the sender's original inventory for a real delivery. With the synthetic files below, `audit` exits `0` and the remaining four commands exit `1`.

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

1. Audit the listed bytes. All three files in the sample match; if a file differs in a real transfer, recover the original before reading any report.

   ```sh
   critx-cert audit inventory.json --format text
   ```

2. Apply the `required-tests-passed` policy preset to the JUnit report alone. The recorded test passes, while the expected test population remains unknown.

   ```sh
   critx-cert assess suite.xml --input inventory.json --reader nextest-junit --preset required-tests-passed --format text
   ```

3. Reconcile the report against the saved discovery list. The sample omits a result for `truncated`, so coverage fails and the test outcome stays unknown.

   ```sh
   critx-cert test suite.xml --input inventory.json --reader nextest-junit --preset required-tests-passed --discovery list.json --format text
   ```

4. Run the strict whole-case gate on the argument and its evidence. The sample leaves goal `G1` undeveloped.

   ```sh
   critx-cert assurance-case-check case.json --input inventory.json --format text
   ```

5. Trace the open goal by its identifier; substitute any goal or link identifier from your own argument.

   ```sh
   critx-cert analyze case.json --input inventory.json --reader critx.assurance-case/2 --gsn G1 --format text
   ```

## Interpret the exit code

Use `--format json` to retain the canonical `critx.examination/1` record in CI.

| Exit | Meaning |
| --- | --- |
| `0` | All required obligations passed. |
| `1` | At least one required obligation failed, stayed unknown, or went unchecked. Inspect the cited evidence. |
| `2` | CERT refused the input, found a usage error, or could not write the output. If stderr reports an output delivery failure, discard partial output and check the destination; otherwise follow the refusal record's next action. |

## Get the source libraries

The repository's committed `Cargo.lock` resolves CritX Foundation 0.4.0 and ReGen 2.2.0 through local sibling paths (published crates.io installs resolve them from the registry instead). To build from a Git checkout, install `rustup` and your platform's native linker, then clone the pinned releases of [CritX Foundation](https://critx.ai/foundation/) and [ReGen](https://regen.critx.ai/) into sibling directories:

```sh
git clone --branch v0.4.0 --depth 1 https://github.com/CritX-AI/CritX-Foundation ../critx-foundation
git clone --branch v2.2.0 --depth 1 https://github.com/CritX-AI/ReGen ../ReGen
```

Pass `--config ci/cargo-siblings.toml` so Cargo maps both sibling libraries locally and resolves remaining dependencies from the registry or offline cache (`AoU-3`); see [ci/README.md](ci/README.md) for copying [ci/cargo-siblings.toml](ci/cargo-siblings.toml) to `.cargo/config.toml` in CI.

## Build and run

On the first build, Cargo fetches missing crates if you are online. To build offline, run `cargo --config ci/cargo-siblings.toml fetch --locked` while connected, then add `--offline` to the build command below (`AoU-3`).

Run the commands for your shell from the CERT checkout root to compile the CLI and MCP server with the pinned Rust toolchain and prepend both binaries to `PATH`.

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

Run the following examples from the CERT checkout in the same shell, or use a `critx-cert` binary installed from crates.io.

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

Because compiled reader capabilities are folded into the checker identity digest, `sha256:40ac491d...` corresponds to the default reader set (`--features cli` or `--features cli,mcp`); builds with all optional readers enabled (`archive,review-graph,db-snapshots,transformation-receipts`) produce `sha256:a6494095...` with identical obligation rows.

The audit identifies the files. Checking whether the release index generator resumes an interrupted build with an identical index requires examining the assurance argument separately.

## Check the claim separately

Apply the policy supplied with the example to the case:

```sh
critx-cert assess case.json --input examples/assurance-case/inventory.json --policy policy.json --format text
```

CERT exits with code `1`. Structure and evidence binding pass, while completeness remains `Unknown`. Trace the restart claim from `G-restart` through the Goal Structuring Notation (GSN) argument:

```sh
critx-cert analyze case.json --input examples/assurance-case/inventory.json --reader critx.assurance-case/2 --gsn G-restart --format text
```

At `G-fit`, the evidence covers a schema check and an uninterrupted run, neither of which establishes behavior after a restart; the case also cites a separate platform argument. Both gaps remain open (exit `1`).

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

CERT exits with code `1`. The report records a failure and a passing retry for `A` on unchanged inputs and omits `B`, so coverage for `B` fails while its test outcome stays `Unknown`. As above, `sha256:38914070...` reflects the default reader set (`--features cli` or `--features cli,mcp`), whereas builds with all optional readers enabled (`archive,review-graph,db-snapshots,transformation-receipts`) produce `sha256:a3dc5f0b...` with identical obligation rows.

## Role in the CritX suite

CERT occupies the receiving-side boundary of the CritX toolchain. Its only first-party Rust dependencies are [CritX Foundation](https://critx.ai/foundation/) 0.4.0 (`critx-wire`, `critx-protocol`) and [ReGen](https://regen.critx.ai/) 2.2.0 (`regen-core`, `regen-formats`, and optional `regen-db` / `regen-build`), never workflow orchestration or runner binaries.

[CritX Guidelines](https://critx.ai/guidelines/) 1.3.0 defines the `V1`–`V5` verification strengths, work profiles, and assumptions of use (`AoU-1`–`AoU-6`). [CritX Workflow](https://critx.ai/workflow/) 0.2.0 stages frozen plans, verification recipes, reviews, and `critx.add-bundle/2` handoffs with observed `critx.repo-graph/2` snapshots, optional `critx.repo-graph-overlay/1` notes, and chunked captures. CERT evaluates those originals offline across isolated `baseline`, `attempt`, and `delivery` views; keep historical sealed deliveries paired with their matching reader version rather than translating them to pass a newer contract.

Teams producing transformations or staged handoffs upstream can install ReGen 2.2.0 (`cargo install regen-cli --locked` or the container image `ghcr.io/critx-ai/regen:v2.2.0`) and CritX Workflow 0.2.0 (`cargo install critx-workflow critx-runners --locked`); assessing hosts need only `critx-cert`. Teams can adopt CERT incrementally: audit frozen inventories, reconcile JUnit or CTest suites against discovery lists, and check SARIF or CycloneDX reports; add policy-backed CI gates and ReGen transformation or workload checks; then examine complete `critx.add-bundle/2` handoffs and linked `critx.assurance-set/1` arguments. The [manual's system-change reconstructions](https://critx.ai/cert/examples/) and [open-source integration handoffs](https://critx.ai/cert/integrations/) demonstrate how those checks separate host observations from open target or system obligations.

## Requirements and assurance

Compare [docs/requirements.md](docs/requirements.md) with revision 33 of CERT's [assurance case](assurance-case.json). Each verification strength below applies strictly within its stated test or proof domain.

| Strength | Verified in this repository | Reference |
| --- | --- | --- |
| <img src="docs/ranks/v2.svg" alt="" width="24" height="14"> `V2` | Acceptance, parity, compliance, recipe, ADD v2, target-measurement, and instrumentation-equivalence tests exercise CLI, MCP, and library paths over synthetic originals; [parity tests](tests/parity.rs) compare canonical CLI and MCP output byte for byte. | [docs/requirements.md](docs/requirements.md), [tests/](tests/), [verify_examples.py](examples/verify_examples.py) |
| <img src="docs/ranks/v3.svg" alt="" width="24" height="14"> `V3` | Systematic boundary suites test malformed packets, inventories, and reports across limits, and libFuzzer harnesses ([`fuzz/run.py`](fuzz/run.py)) mutate ADD citation intervals and capture or graph inputs (`AC-13-2`); [CI](.github/workflows/ci.yml) exercises six Cargo feature configurations across Linux, macOS, and Windows alongside the [Clippy lint ratchet](ci/lint-sites.py). | [docs/requirements.md](docs/requirements.md), [fuzz/run.py](fuzz/run.py), [ci.yml](.github/workflows/ci.yml), [lint-sites.py](ci/lint-sites.py) |
| <img src="docs/ranks/v4.svg" alt="" width="24" height="14"> `V4` | Kani 0.68.0 verified 29 bounded harnesses and found reachability witnesses for all 45 `kani::cover!` properties across [`src/attest.rs`](src/attest.rs) (14), [`src/kernels.rs`](src/kernels.rs) (8, including ADD v2 outcome precedence, chunk ranges, and crossing-span byte preservation), and [`src/promotion.rs`](src/promotion.rs) (7); [`tests/proof_digests.rs`](tests/proof_digests.rs) checks recorded source digests and cover counts against this checkout. | [proofs/results.md](proofs/results.md), [tests/proof_digests.rs](tests/proof_digests.rs) |

**Verification strengths:** <img src="docs/ranks/v2.svg" alt="" width="24" height="14"> `V2` — Example-tested; <img src="docs/ranks/v3.svg" alt="" width="24" height="14"> `V3` — Systematically tested; <img src="docs/ranks/v4.svg" alt="" width="24" height="14"> `V4` — Bounded proof ([CritX Guidelines](https://critx.ai/guidelines/assurance/#verification-strength)).

Audit, Report and Assess use the admission predicate in [examination completion](src/examination.rs). The [agreement test](tests/lean_agreement.rs) compares the Rust kernels with 518 results generated by [Lean 4.33.0](proofs/lean/README.md). Agreement covers every mode and gate combination, logical lists up to four operands, negation, and ADD findings with observed and declared stale counts up to two, including an absent observation. Each Kani result holds only for its harness assertions, input domain, and unwind bound.

<details>
<summary>Local repository checks</summary>

From the repository root with the pinned sibling checkouts from [Get the source libraries](#get-the-source-libraries) in place, run the core test, traceability, first-use, assurance-case, and worked-example checks:

```sh
cargo --config ci/cargo-siblings.toml test --locked --no-default-features
cargo --config ci/cargo-siblings.toml test --locked --all-features
python3 -B ci/test_check_trace.py && python3 ci/check_trace.py
python3 -B ci/test_first_use.py && python3 ci/first-use.py
cargo --config ci/cargo-siblings.toml build --locked --all-features --bin critx-cert
python3 -B ci/cert_gate.py case --repo . --cert target/debug/critx-cert
python3 examples/verify_examples.py --cert target/debug/critx-cert
```

See [ci/README.md](ci/README.md) for activating `.cargo/config.toml` in CI and [Verification and formal bounds](https://critx.ai/cert/testing/) for the full six-configuration feature matrix and manual verification steps.

</details>

No examination, report, policy match, or formal proof authenticates an author, certifies a system, grants domain acceptance, or confers release authority (`AoU-5`).

See the [security policy](SECURITY.md), [Sustainable Use License 1.0](LICENSE), and [notices](NOTICE.md).
