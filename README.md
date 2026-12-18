<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/ares-inverse-static.svg">
  <img src="docs/assets/ares-inverse-animated.svg" alt="Ares inverse: continuous woven net" width="160" height="160">
</picture>

# CritX CERT

CritX CERT **Ares⁻¹** checks a project’s original evidence against expectations you select independently. Use it on the desktop or in CI to audit a delivery, find omissions in test results and assess the argument for a safety-related change. CERT reads the files without running their producers, contacting a database or requiring a Workflow installation.

Install from crates.io with `cargo install --locked critx-cert --features cli`, [build from source](#get-the-source-libraries), or use `critx-cert-mcp` over stdio or `critx_cert` in Rust. CERT 0.2.0 reads Workflow **Hephaestus** records through the Foundation libraries.

## Set the scope of the assessment

- **New project:** Before the first run, identify the claims, target configurations, required tests and evidence for each claim. Keep the selection separately. Have the team [record the work](https://critx.ai/workflow/getting-started/#new-project) and deliver the case, cited files and inventory together.
- **Existing project:** Keep each baseline, attempt and delivery intact. Compare the inventory with the transfer record, then [select the originals](docs/content/en/pages/inputs.md) for the claim. If all you have is a report, check it against retained discovery; you need no case or project migration.

## Check a complete argument in CI

From the parent of a delivery containing `inventory.json` and `case.json`, run:

```sh
critx-cert assurance-case-check case.json --input delivery/inventory.json --format json
```

`--input` is required. `case.json` is a key relative to the inventory directory. The [read-only case check](https://critx.ai/cert/assurance-cases/#case-check) examines one `critx.assurance-case/2` argument, including evidence bindings and dependencies. A valid draft can still fail this check. For support from other cases, [examine the linked set](https://critx.ai/cert/reference/#assurance-set).

Keep the `critx.examination/1` JSON on exit `0` (complete, all required rows passed) or `1` (unmet or unknown requirements). On exit `2` correct the refusal or usage error. [Preserve the status in CI](docs/content/en/pages/integrate.md). A pass establishes support under the selected checks; the assessor still judges whether the evidence is sufficient.

## Check the files you received

Run these examples from the CERT checkout after you [get the source libraries](#get-the-source-libraries) and [build the CLI](#build-and-run). In PowerShell or a POSIX shell, audit this four-file inventory against the recorded byte lengths and SHA-256 digests:

```sh
critx-cert audit examples/assurance-case/inventory.json --format text
```

```text
Audit — critx.examination/1 (sha256:6f8e5ca0d3b2ff2b1cb62ae103e1cdc61c2e5776a2208d334da9d0fd5371a49e)
bytes [case.json] Pass: matched
bytes [evidence/index-run.txt] Pass: matched
bytes [evidence/schema-check.txt] Pass: matched
bytes [policy.json] Pass: matched
```

These matches identify the four files. The audit never checks the release index generator’s claim that an interrupted build resumes to an identical index.

## Check the claim separately

```sh
critx-cert assess case.json --input examples/assurance-case/inventory.json --policy policy.json --format text
```

Expect exit `1`: structure and evidence binding pass, but completeness is `Unknown`. If CERT refuses the input, follow the diagnostic’s `next` action instead.

Trace [restart safety](docs/content/en/pages/examine.md) from `G-restart` through the Goal Structuring Notation (GSN) argument:

```sh
critx-cert analyze case.json --input examples/assurance-case/inventory.json --reader critx.assurance-case/2 --gsn G-restart --format text
```

Follow the gap to `G-fit`. Neither a schema check nor an uninterrupted run establishes what happens after a restart. The case also refers to a separate platform argument. Focus preserves both gaps (exit `1`).

## Find a test missing from a report

Two binaries, `A` and `B`, each define `tests::parse`. Use Python 3 once to unpack the synthetic example into a new `report-inputs` directory. CERT compares the saved `cargo-nextest` discovery list (`list.json`) with the JUnit report (`suite.xml`); it runs neither binary.

In Windows PowerShell:

```powershell
py examples/report-inputs/prepare.py report-inputs
critx-cert test suite.xml --input report-inputs/reports/inventory.json --reader nextest-junit --preset required-tests-passed --discovery list.json --format text
```

In a POSIX shell:

```sh
python3 examples/report-inputs/prepare.py report-inputs
critx-cert test suite.xml --input report-inputs/reports/inventory.json --reader nextest-junit --preset required-tests-passed --discovery list.json --format text
```

```text
Test — critx.examination/1 (sha256:dc7231218d1f1b2a3cceb2d042d8fef7b656e35d42b028df6fa44e09e49dd007)
test-member [["A","tests::parse"]] Fail: divergent
test-coverage [["B","tests::parse"]] Fail: missing_result
test-member [["B","tests::parse"]] Unknown: missing_member
```

CERT exits with code 1 because `suite.xml` records both a failure and a passing retry for `A` on unchanged inputs, while omitting `B` completely; coverage for `B` fails and its test outcome stays `Unknown`.

## Get the source libraries

A source build needs `rustup`, the native linker for your [supported system](https://critx.ai/cert/getting-started/#supported-systems) and the two pinned sibling libraries. From the CERT checkout, use Git to clone the matching release tags. The installed examiner reads a handoff without Git.

```sh
git clone --branch v0.3.0 --depth 1 https://github.com/CritX-AI/critx-foundation ../critx-foundation
git clone --branch v2.1.1 --depth 1 https://github.com/CritX-AI/ReGen ../regen
```

Cargo reads `ci/cargo-siblings.toml` to resolve Foundation and ReGen and gets the remaining crates from its local cache or registry. CERT uses Foundation’s `critx-protocol` to read saved reviews and dispatch records. You do not need a Workflow checkout or executable to build CERT or examine a handoff.

## Build and run

Build the CLI and MCP server with the pinned Rust toolchain. Choose one block; it puts both binaries on this shell’s path. See the [platform prerequisites](https://critx.ai/cert/getting-started/#supported-systems) for the native linker and target.

Windows PowerShell 5.1 or PowerShell 7:

```powershell
cargo --config ci/cargo-siblings.toml build --locked --features cli,mcp
$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { "$PWD\target" }
$env:Path = "$target\debug;$env:Path"
```

macOS or Linux:

```sh
cargo --config ci/cargo-siblings.toml build --locked --features cli,mcp
export PATH="${CARGO_TARGET_DIR:-$PWD/target}/debug:$PATH"
```

Run the [file audit](#check-the-files-you-received) in that shell. Expect exit `0` and four matches. For a different result, compare the selected inventory and original files before interpreting the case.

You can run `critx-cert-mcp` directly in either shell or register it as a stdio command in your MCP host; it waits silently for an initialize request, replies with the negotiated protocol version and tool capabilities, and exits when stdin closes. A default package build emits a feature-selection diagnostic; pass `--features cli` for the CLI alone, `--no-default-features --features mcp` for the server alone, or `--lib` for the library without frontend dependencies.

Follow an examination through the [architecture](docs/content/en/pages/architecture.md), choose [optional readers](docs/content/en/pages/features.md) or inspect the [library API](docs/content/en/pages/library.md).

## Choose an examination

| Task | Start with | What to keep |
| --- | --- | --- |
| CI | [Reconcile discovery and attempts](docs/content/en/pages/scenarios.md) | Required members, retries, omissions and original reports |
| Independent assessment | [Trace the monitor change](docs/content/en/pages/setup.md) | Compare [Workflow’s spacecraft fix](https://critx.ai/workflow/examples/satellite/) with `SAT-R01`, the C assertion, driver model and missing flight observation |
| Audit | [Compare original bytes](docs/content/en/pages/inputs.md) | Separate inventories for the baseline, attempts and delivery |
| Release preparation | [Examine an argument](docs/content/en/pages/assurance-cases.md) | Unsupported goals alongside policy results for this revision |
| Durable handoff | [Compare saved attempts](docs/content/en/pages/workflows.md) | The original plan, run records, environments and outputs before and after interruption |

The [command reference](docs/content/en/pages/reference.md) covers all seven purposes, including independent review bindings and archive inspection. Text and JUnit cite the digest of the canonical examination. [Interpret the findings](docs/content/en/pages/integration.md) against the original selection before counting coverage.

## Assess CERT itself

Inspect the [product case](assurance-case.json) and [check its sources](docs/content/en/pages/product-case.md). The design evidence leaves native execution and suitability for the intended use open. The [decision boundary](docs/content/en/pages/assumptions.md) separates technical findings from human judgment, Domain Acceptance and authorization to act.

License: [Sustainable Use License 1.0](LICENSE). See [NOTICE.md](NOTICE.md).
