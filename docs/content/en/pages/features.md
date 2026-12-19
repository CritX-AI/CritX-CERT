+++
title = "Dependencies and feature selection"
description = "Choose the CERT binary or library, match optional readers to their formats and check what the installed build supports."
template = "page.html"
slug = "features"
nav = "features"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Dependencies and features"
+++

The `cli` feature includes the [case check](/cert/assurance-cases/#case-check), inventory audits and test report comparisons. Add optional readers to match the originals you intend to examine. A saved `critx.review/1` needs no `review-graph` feature; a review graph does.

## Choose a target

CERT ships one Rust package, `critx-cert`, with a library and two binary targets. After [resolving the pinned sources](/cert/getting-started/), use the flags below with `cargo --config ci/cargo-siblings.toml build --locked`.

| Target | Flags | What the build includes |
| --- | --- | --- |
| Rust library | `--no-default-features --lib` | The examiner without either frontend. Import it as `critx_cert`. |
| `critx-cert` | `--features cli` | Command parsing with Clap and confined filesystem reads. |
| `critx-cert-mcp` | `--no-default-features --features mcp` | Stdio service using `rmcp`, Tokio and Base64 for binary input. |
| Both programs | `--features cli,mcp` | Both transports over the same library. |

The default feature `command` selects the `critx-cert` binary target. Without `cli`, that binary prints the build choices and exits `2`. `cli` enables `command`; `mcp` does not. Both frontends use `rustix` on Unix, additional `libc` bindings on Apple platforms, FreeBSD and NetBSD, and `winapi-util` on Windows. Dependency availability does not extend the [target matrix](/cert/getting-started/).

## Match optional readers to originals

| Feature | Purpose and reader | What it adds |
| --- | --- | --- |
| `review-graph` | `analyze` with `critx-cert.review-inspect/1` | Graph traversal and risk inspection via `critx-protocol`. No additional Cargo dependency or independent attribution. |
| `archive` | `verify` with `archive` | `tar`, `zstd` and `sha2` for regular members in tar or Zstandard-compressed tar. Compare selected bindings without extracting or restoring members. |
| `db-snapshots` | `report`, `assess`, `analyze` or `validate` with `critx-cert-db-stream-input/1` | `regen-db` examines supplied streams and manifests without opening a database connection. |
| `transformation-receipts` | `verify` with `critx-cert-transformation-input/1` | `regen-build` and `regen-db` check [native receipts](/cert/transformation-receipts/) against original inputs. This does not enable `db-snapshots`. |

## Check the executable you will use

1. Build the CLI with receipt verification. Expect the debug binary under the selected Cargo target directory. If Cargo cannot resolve a package, check the sibling paths and revisions before changing any lockfile.

```sh
cargo --config ci/cargo-siblings.toml build --locked --features cli,transformation-receipts
```

2. In the shell configured during [setup](/cert/getting-started/), query that binary. Expect `critx-cert-transformation-input/1` in `purposes.verify`. If it is absent, check which executable your shell found. For an MCP host, query `critx_cert_capabilities` on that server instead.

```sh
critx-cert capabilities
```

A tool reader listed in `tool_readers` is not necessarily a `report` reader. Check the array for your purpose, then select the [reader and policy](/cert/library/#readers). The `checker` field of an examination identifies the reader build; adding readers can change the canonical digest even when the findings agree.

## Match a record to its reader

| Dependency | Contract |
| --- | --- |
| `critx-wire` 0.3.0 | Logical keys, sealed bytes, inventory and packet bindings, bounded JSON and canonical encoding. |
| `critx-protocol` 0.3.0 with `review` | Lifecycle records across the selected views, saved judgments, review requirements, packet coverage and dispatch witnesses. |
| ReGen 2.1.1 | `regen-core` supplies artifact and limit contracts and the [measurement and trace schemas](/cert/transformation-receipts/). `regen-formats` supplies JSON, JSON Lines, TOML, YAML and report mappings. Optional ReGen libraries use the same release. |

CERT also uses Serde and `serde_json` for records, `quick-xml` for XML, `toml` for configuration, `jsonschema` for schema checks and `thiserror` for typed errors. `Cargo.toml` selects the direct dependencies; `Cargo.lock` fixes the resolved versions. `ci/cargo-siblings.toml` points Cargo at the source checkouts. The standalone `critx-regen` publisher [renders the manual](/cert/testing/). The examiner does not depend on it.
