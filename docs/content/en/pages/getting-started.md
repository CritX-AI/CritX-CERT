+++
title = "Set up an assessment"
description = "Establish an offline assessment baseline for a new or existing delivery, and build the CERT CLI and MCP server on Windows, macOS, or Linux."
template = "page.html"
slug = "getting-started"
nav = "getting-started"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Getting started"
assurance = ["critx-cert:G1", "critx-cert:G3", "critx-cert:G12", "assurance:DocCert"]
+++

Begin an assessment by fixing the claims, target configurations, and expected check populations independently of the producer's reports. You can [define the handoff contract before implementation starts](#new-project), [audit an existing artifact bundle](#existing-project), or [scale adoption incrementally](#stepwise-adoption). Once `critx-cert` is installed, you need only the delivered originals and their [`critx.inventory/1`](term:inventory) manifest; neither a Git repository nor a Workflow runtime is required on the assessing machine.

If you need to compile the binaries from source, start at [Supported systems](#supported-systems). With an installed binary, run `critx-cert capabilities` to inspect compiled [purposes and readers](/cert/library/#readers). Unless noted otherwise, commands run identically in PowerShell and POSIX shells.

:::note
Optional harness and environment integrations are available in [CritX Integrations](https://github.com/CritX-AI/CritX-Integrations) for Antigravity, Claude Code, OMP, Codex, Mistral Vibe, and `herdr` shell panes (stdio `critx-cert-mcp` catalogs, cross-family review delegation presets, and artifact-review helpers). Every integration is optional; `critx-cert` and `critx-cert-mcp` examine frozen inventories standalone.
:::

:::heading level=2 id=stepwise-adoption
Adopt offline examination in three steps
:::

Solo engineers and engineering organizations can adopt CERT progressively as verification maturity grows:

1. **Step 1 — Day-one report and byte auditing:** Seal existing JUnit XML, SARIF 2.1.0, Open Test Reporting XML (`otr@1`), or CycloneDX 1.6 SBOMs into a `critx.inventory/1` manifest and pair JUnit reports with a `critx.test-discovery/1` list so skipped or exit-77 suites fail explicitly offline.
2. **Step 2 — Generated policy and deployment gates in CI:** Use `critx-workflow add policy` (powered by ReGen conversions across ReqIF, Sphinx-Needs, SysML v2, and ten deployment formats) to generate deterministic `critx-cert-policy/1` and `critx.inventory/1` bundles, pin the policy SHA-256 in CI, and verify `critx.workload-review/2` projections alongside `critx-cert assess`.
3. **Step 3 — Full Assurance-Driven Design handoffs and GSN `/2` sets:** Examine complete `critx.add-bundle/1` deliveries, single-case `critx.assurance-case/2` arguments (`assurance-case-check`), and multi-module `critx.assurance-set/1` packages across independent review and release gates.

:::heading level=2 id=new-project
Prepare a new project handoff
:::

1. Record every required observation alongside the requirement, target platform, and acceptance criterion it must satisfy. Freeze expected test suites and case names independently of test outputs, and note which GSN claims require target measurements, formal proofs, or witnessed human review.
2. Specify the delivery format with the [authoring team](https://critx.ai/workflow/getting-started/#new-project): request a `critx.assurance-case/2` file (`case.json`), all cited evidence originals at their relative paths, and a `critx.inventory/1` manifest (`inventory.json`), keeping baseline and attempt editions in [distinct views](/cert/inputs/).
3. On the producer workspace, after `critx-workflow` finishes running checks and capturing reviews, stage the portable case inventory into a clean handoff directory and confirm that every cited solution file is listed before transfer:

```sh
critx-workflow gsn inventory case.json --output inventory.json
```

4. Retain the inventory SHA-256 digest through an independent channel, compare it on the assessing host, and run the [strict whole-case gate](/cert/assurance-cases/#case-check) from the handoff directory. Expect exit `0` only when the GSN `/2` graph is complete and every bound check passes; on exit `1`, return the non-passing obligation rows, and on exit `2`, fix the malformed request or path reported in the refusal:

```sh
critx-cert assurance-case-check case.json --input inventory.json --format text
```

Even when `assurance-case-check` exits `0`, compare the case's goals against your independent baseline register; graph closure checks the supplied argument rather than requirements omitted from the graph altogether.

:::heading level=2 id=existing-project
Examine an existing artifact collection
:::

1. Select the target revision and governing requirements from your independent baseline, then gather the original reports, discovery manifests, and transfer inventory for that exact revision. If no transfer inventory was recorded, [create a local inventory](/cert/inputs/#local-inventory) and document that it binds held bytes rather than sender intent.
2. From the directory containing `inventory.json`, audit every listed member. Expect exit `0` with one passing `bytes` row per entry; if `missing_body` or `binding_mismatch` appears (exit `1`), recover the unaltered file before interpreting any report content:

```sh
critx-cert audit inventory.json --format text
```

3. Reconcile saved test outputs (`suite.xml`) against an independently bound discovery manifest (`list.json`) for the same target and attempt. Expect exit `0` only when every discovered test ran without divergent retries; on exit `1`, inspect missing binaries and skipped suites separately from test failures:

```sh
critx-cert test suite.xml --input inventory.json --reader nextest-junit --preset required-tests-passed --discovery list.json --format text
```

You can examine saved reviews, wire packets, SBOMs, ReGen transformation receipts, and durable journals directly by [selecting the matching examination purpose](/cert/workflows/).

:::heading level=2 id=supported-systems
Supported systems
:::

CERT 0.3.0 builds offline against pinned Foundation 0.3.0 (`critx-wire`, `critx-protocol`) and ReGen 2.2.0 libraries using `rustup` and Rust 1.100.1. Qualification claims in CERT's CI matrix cover the three native configurations below; compiling on another target triple does not qualify that platform automatically.

| System | Shell and native toolchain | Rust target |
| --- | --- | --- |
| Windows 11 x64, build 26200 | Windows PowerShell 5.1 or PowerShell 7, MSVC C++ build tools, Windows SDK | `x86_64-pc-windows-msvc` |
| macOS 27, Apple silicon | Terminal (`zsh`) and Xcode Command Line Tools | `aarch64-apple-darwin` |
| Linux x86_64, kernel 7.3, glibc 2.44 | POSIX shell, C compiler, and native linker | `x86_64-unknown-linux-gnu` |

## Get the source libraries

1. From the root of the CERT checkout, clone the pinned sibling tags for Foundation and ReGen. Expect two sibling directories (`../critx-foundation` and `../ReGen`); if either directory already exists, verify its checked-out tag matches the pin rather than overwriting local work:

```sh
git clone --branch v0.3.0 --depth 1 https://github.com/CritX-AI/CritX-Foundation ../critx-foundation
git clone --branch v2.2.0 --depth 1 https://github.com/CritX-AI/ReGen ../ReGen
```

2. Confirm that `rustup` activates the repository's pinned toolchain inside the CERT directory. Expect `rustc 1.100.1` and the `host` triple matching your row above; if either differs, install the pinned toolchain before building:

```sh
rustc -vV
```

`ci/cargo-siblings.toml` maps both first-party siblings locally; pass `--offline` once the Cargo registry cache is populated (`AoU-3`).

## Build and run

1. Run the block matching your shell to compile `critx-cert` and `critx-cert-mcp` and prepend the debug binary directory to `PATH` for the current session. Expect exit `0` and both executables under `target/debug` (with `.exe` on Windows); if linking fails, verify the native platform tools listed above.

### Windows PowerShell

```powershell
cargo --config ci/cargo-siblings.toml build --locked --features cli,mcp
$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { "$PWD\target" }
$env:Path = "$target\debug;$env:Path"
```

### macOS and Linux

```sh
cargo --config ci/cargo-siblings.toml build --locked --features cli,mcp
export PATH="${CARGO_TARGET_DIR:-$PWD/target}/debug:$PATH"
```

:::heading level=2 id=check-the-files-you-received
Check the files you received
:::

2. Audit the shipped release-index fixture from the CERT checkout root in the same shell. Expect exit `0` and the four `Pass: matched` byte rows below; if any row differs, restore the unmodified fixture under `examples/assurance-case/` before checking the argument.

```sh
critx-cert audit examples/assurance-case/inventory.json --format text
```

```text
Audit — critx.examination/1 (sha256:4f16f4e0188b4424953509820263d136ccc4236bd6327aec9d8ed1209a7fe471)
bytes [case.json] Pass: matched
bytes [evidence/index-run.txt] Pass: matched
bytes [evidence/schema-check.txt] Pass: matched
bytes [policy.json] Pass: matched
```

The header prints the canonical `critx.examination/1` SHA-256 digest regardless of presentation format. Matching all four files confirms byte integrity while saying nothing yet about whether an interrupted build resumes cleanly.

## Evaluate the restart claim

3. Apply the bound assessment policy (`policy.json`) to `case.json`. Expect exit `1` (`$LASTEXITCODE` in PowerShell, `$?` in POSIX shells): `case-valid`, `structure`, and `evidence-binding` pass, while `completeness` is `Unknown`; on exit `2`, follow the refusal's `next` action to repair the invocation.

```sh
critx-cert assess case.json --input examples/assurance-case/inventory.json --policy policy.json --format text
```

Continue to [Trace claims to observations](/cert/examine/) to isolate `G-restart`, or run the [strict case check](/cert/assurance-cases/#case-check) to uncover the external platform-module dependency as well.

:::heading level=2 id=files
Keep local originals readable
:::

The CLI confines relative inventory keys below the directory holding `inventory.json`, and `critx-cert-mcp --root DIR` confines reads below `DIR`. Both frontends refuse symbolic links and Windows name-surrogate reparse points (such as directory junctions) beneath their root, and assume a single writer (`AoU-4`) so examined files do not mutate mid-read.

:::details summary="Windows WOF compression, Cloud Files placeholders, and open root handles"
CERT's Windows integration fixtures test Windows Overlay Filter LZX compression (`compact /exe:LZX`) and fully hydrated Cloud Files placeholders. Hydrate online-only placeholders before offline examination so reads neither trigger network fetches nor fail disconnected.

While `critx-cert-mcp` runs with `--root DIR`, Windows holds a handle on `DIR` that prevents renaming, moving, or deleting the root directory itself, while ordinary files inside `DIR` remain replaceable between requests.
:::
