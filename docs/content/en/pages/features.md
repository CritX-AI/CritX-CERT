+++
title = "Crate features and limits"
description = "Select CERT's library, CLI, or MCP targets, enable optional archive, review-graph, database, and transformation-receipt readers, and verify compiled capabilities."
template = "page.html"
slug = "features"
nav = "features"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Crate features and limits"
assurance = ["critx-cert:G2", "critx-cert:G10", "critx-cert:G18", "critx-cert:G20", "assurance:Archive", "assurance:Receipt"]
+++

Enabling `cli` builds `critx-cert` with the [strict GSN `/2` case gate](/cert/assurance-cases/#case-check), inventory audits, wire-packet and review analyzers, CycloneDX SBOM and Open Test Reporting verifiers, and [verification recipe checks](/cert/repeat-verification/). Enable optional reader features only for the additional artifact formats your assessment examines; standard `critx.review/1` analysis requires zero extra features beyond the core library.

## Select binary and library targets

`critx-cert` ships one Cargo package containing the `critx_cert` library and two binaries (`critx-cert` and `critx-cert-mcp`). After [cloning the pinned sibling repositories](/cert/getting-started/), compile with `cargo --config ci/cargo-siblings.toml build --locked`:

| Target | Cargo feature flags | Included surface |
| --- | --- | --- |
| Rust library (`critx_cert`) | `--no-default-features --lib` | Pure in-memory examiner with zero CLI, filesystem, or async runtime dependencies. |
| CLI (`critx-cert`) | `--features cli` | Confined directory reads and a separate `repeat` command for caller-selected tools. |
| MCP server (`critx-cert-mcp`) | `--no-default-features --features mcp` | JSON-RPC stdio server (`rmcp`, `tokio`, `base64`) supporting `--root` and inline `artifacts`. |
| Combined CLI and MCP | `--features cli,mcp` | Both frontends backed by the identical examination kernel. |

The default feature `command` exposes the `critx-cert` binary target so a bare `cargo build` prints actionable feature instructions and exits `2` rather than pulling CLI dependencies into library consumers.

## Match optional features to specialized readers

| Feature flag | Enabled purpose and reader ID | Capabilities added |
| --- | --- | --- |
| `review-graph` | `analyze` with `critx-cert.review-inspect/1` | Graph traversal and risk inspection over `critx-protocol` without extra third-party crates. |
| `archive` | `verify` with `archive` | Bounded in-memory inspection of `.tar` and `.tar.zst` regular members (`tar`, `zstd`, `sha2`) without filesystem extraction. |
| `db-snapshots` | `report`, `assess`, `analyze`, `validate` with `critx-cert-db-stream-input/1` | Offline validation of exported `regen-db` snapshot streams against schemas and policies without database sockets. |
| `transformation-receipts` | `verify` with `critx-cert-transformation-input/1` | Offline verification of [native `regen-build` / `regen-db` receipts](/cert/transformation-receipts/) against manifest, invocation, and artifact bytes. |

## Verify the compiled reader set on your binary

1. Build `critx-cert` with native transformation-receipt verification enabled. Expect exit `0` and the compiled binary in your target directory; if dependency resolution fails, check `../critx-foundation` and `../ReGen` tags against `ci/cargo-siblings.toml`:

```sh
cargo --config ci/cargo-siblings.toml build --locked --features cli,transformation-receipts
```

2. Query `capabilities` on that binary (or call `critx_cert_capabilities` over MCP) and confirm `critx-cert-transformation-input/1` is listed under `purposes.verify`. Note that `examination.checker` records the active reader feature set, so enabling extra features changes the canonical `checker` metadata even when obligation outcomes match:

```sh
critx-cert capabilities
```

The [measurement and instrumentation readers](/cert/repeat-verification/#target-observations) ship in the core library. Check `limits.examination.target_measurement` and `limits.examination.instrumentation_equivalence` for their declaration size and population limits.

## Pinned first-party contract crates

| Crate pin | Role inside `critx-cert` |
| --- | --- |
| `critx-wire = 0.4.0` | Portable keys, `SealedArtifact` byte bindings, `critx.inventory/1` and `critx-wire.packet/1` parsing, bounded JSON limits, and canonical JSON encoding. |
| `critx-protocol = 0.4.0` (`review`) | ADD v2, repository graphs, overlays, byte citations, multi-view lifecycle validation (`plan`, `run`, `decision`, `release`), `critx.review/1` disposition rules, packet review sets, and delegated dispatch witnesses. |
| `regen-{core,formats,db,build} = 2.2.0` | Artifact limit contracts, `/2` transformation metric and element-trace schemas, JSON/JSONL/TOML/YAML report mappings, and optional stream/receipt verifiers. |

Remaining locked direct dependencies (`serde`, `serde_json`, `quick-xml`, `toml`, `jsonschema`, `thiserror`) are pinned in `Cargo.lock` under `#![forbid(unsafe_code)]`. The `critx-regen` documentation publisher [renders this manual](/cert/testing/#build-the-manual) and is never linked into `critx-cert`.

## Reader compatibility

| Selection | Scope |
| --- | --- |
| Workflow Hephaestus | The existing policy and saved review fixtures retain their named release. |
| Recorded CERT runs | Contract 1 accepts matching CERT reader and build identifiers in the 0.2.x and 0.3.x series. |
| ADD handoffs | Select `critx.add-bundle/2` with the supplied inventory. Foundation 0.4.0 defines the graph and overlay formats. |

The ADD checks exercise sealed originals independently of a Workflow executable. Keep historical bundles and their reader versions together.
