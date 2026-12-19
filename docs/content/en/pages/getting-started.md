+++
title = "Set up an assessment"
description = "Define the evidence for a new project or check an existing collection. Build the CLI and MCP server on Windows, macOS or Linux."
template = "page.html"
slug = "getting-started"
nav = "getting-started"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Getting started"
+++

Start with the claim and the revision it concerns. You can [define the evidence before development](#new-project) or [examine an existing collection](#existing-project). With the CERT CLI installed, you need the selected originals and inventory. You do not need a Git checkout or a Workflow installation.

If you need the executable, [build CERT](#supported-systems) first. With an installed CLI, run `critx-cert capabilities` and check `purposes` for your [reader](/cert/library/#readers). The commands below work in PowerShell and POSIX shells.

:::heading level=2 id=new-project
Prepare a new project
:::

1. Record each required observation with the requirement, target and criterion it must satisfy. For tests, keep the expected binaries, features and test names. For an assurance case, identify which claims need measurements, proofs or review. Retain this baseline separately from the results.
2. Agree on the handoff with the [implementation team](https://critx.ai/workflow/getting-started/#new-project). Ask for a `critx.assurance-case/2` argument as `case.json`, the originals at their cited paths and a `critx.inventory/1` file named `inventory.json`. Keep earlier attempts in [separate views](/cert/inputs/).
3. On the authoring side, after recording the evidence, create the inventory beside the case in a fresh delivery directory. With Workflow, run the following from that directory. Check that the entries include the case and cited files. Resolve missing citations in the working project before handing it over.

```sh
critx-workflow gsn inventory case.json --output inventory.json
```

4. Retain the inventory’s identity through the agreed transfer channel. On the assessing machine, compare it with the received inventory, then run the [whole-case check](/cert/assurance-cases/#case-check) from the delivery directory. Only a complete argument with all required checks passing exits `0`.

```sh
critx-cert assurance-case-check case.json --input inventory.json --format text
```

On exit `1`, return the open obligations with the revision and the evidence needed to resolve them. On exit `2`, correct the request. Compare even a passing case with your original list of claims: the graph cannot reveal a requirement omitted from the argument entirely.

:::heading level=2 id=existing-project
Examine an existing collection
:::

1. Choose the revision and applicable requirements from the project history. Locate the original reports, discovery records and transfer inventory for that revision. Keep a replacement or rerun separate. If the inventory is missing, [distinguish a local inventory from a transfer record](/cert/inputs/#local-inventory).
2. From the directory holding `inventory.json`, audit the [inventory](term:inventory). Expect a `bytes` row per entry. Investigate changed digests and recover missing originals before relying on them.

```sh
critx-cert audit inventory.json --format text
```

3. Select a comparison the originals support. For a saved nextest JUnit report `suite.xml` and discovery list `list.json` in that inventory, compare both with the selection for the same target and attempt, then run:

```sh
critx-cert test suite.xml --input inventory.json --reader nextest-junit --preset required-tests-passed --discovery list.json --format text
```

4. Check coverage by binary and test name. A missing result leaves the test outcome unknown. Without discovery, request the original selection rather than deriving it from the reported passes. If the delivery includes an assurance case, [select the check for its version](/cert/assurance-cases/#case-check) instead of inferring argument support from the test count.

A saved review, packet or run can also be [examined directly](/cert/workflows/). To record future work in the existing checkout, see [Workflow’s existing project setup](https://critx.ai/workflow/getting-started/#existing-project). CERT needs neither a Workflow session nor a running producer.

:::heading level=2 id=supported-systems
Supported systems
:::

Build CERT with Foundation 0.3.0 and ReGen 2.1.1. Foundation supplies the shared review reader; a Workflow checkout is unnecessary.

For a source build, use `rustup` with the pinned Rust 1.100.1 toolchain. The native configurations below bound the platform claims; a successful build on another target does not qualify it.

| System | Shell and native build tools | Rust target |
| --- | --- | --- |
| Windows 11 x64, build 26200 | Windows PowerShell 5.1 or PowerShell 7, MSVC C++ build tools and Windows SDK | `x86_64-pc-windows-msvc` |
| macOS 27, Apple silicon | Terminal with zsh and Xcode Command Line Tools | `aarch64-apple-darwin` |
| Linux x86_64, kernel 7.3 and glibc 2.44 | POSIX shell, C compiler and linker | `x86_64-unknown-linux-gnu` |

## Get the source libraries

1. From the CERT checkout root, use Git to clone the matching release tags into sibling directories. The commands work in all three shells. If a directory already exists, compare its revision with the pin instead of overwriting it.

```sh
git clone --branch v0.3.0 --depth 1 https://github.com/CritX-AI/critx-foundation ../critx-foundation
git clone --branch v2.1.1 --depth 1 https://github.com/CritX-AI/ReGen ../regen
```

2. Check the compiler selected inside the checkout. Expect `rustc 1.100.1` and the `host` triple in your row. If either differs, check your rustup toolchain and host before building.

```sh
rustc -vV
```

`ci/cargo-siblings.toml` resolves the local libraries. Cargo may need registry access to populate an empty cache. For an offline build, provision the pinned toolchain and locked crates first and add `--offline` to `build`.

## Build and run

1. Run **one** block. Expect `critx-cert` and `critx-cert-mcp` in the debug directory, with `.exe` on Windows. The path change lasts for this shell. If linking fails, check the native tools above. If Cargo reports a missing package, check the sibling names and pins.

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

2. From the CERT checkout in the same shell, audit the supplied release index example. Expect exit `0` and four matching files. For a missing or changed member, recover the original under its recorded key before assessing the case.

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

The header identifies the examination. Each row compares one original with its recorded length and SHA-256. None of those rows checks whether an interrupted build resumes to produce an identical index.

## Check the restart claim

3. Apply the bound policy. Expect exit `1`: `structure` and `evidence-binding` pass, but `completeness` is `Unknown`. If CERT refuses the request (exit `2`), follow its `next` action. Use `$LASTEXITCODE` in PowerShell or `$?` in a POSIX shell immediately after the command.

```sh
critx-cert assess case.json --input examples/assurance-case/inventory.json --policy policy.json --format text
```

[Trace the gap to `G-restart`](/cert/examine/). The policy exposes the missing support; the [strict case check](/cert/assurance-cases/#case-check) also exposes a dependency on a separate platform argument.

:::heading level=2 id=files
Keep local originals readable
:::

The CLI resolves keys below the inventory’s directory. A rooted MCP server uses its `--root` directory. CERT refuses symbolic links and Windows name-surrogate reparse points such as junctions below those roots. Use a stable working tree while CERT reads it.

:::details summary="Windows compression, cloud files and directory handles"
The Windows fixtures cover WOF LZX compression (`compact /exe:LZX`) and fully local Cloud Files placeholders. Hydrate online-only files before examining them; a read can trigger a download or fail offline. Online-only placeholders are outside that fixture coverage.

The MCP server holds `--root` open until it stops. Windows prevents moving, renaming or deleting that directory and may report an ancestor as in use. Files inside remain editable and replaceable.
:::
