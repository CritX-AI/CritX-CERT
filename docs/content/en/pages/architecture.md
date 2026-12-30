+++
title = "Architecture and data flow"
description = "Understand CERT's producer-free examination boundary inside the CritX ecosystem, its three caller interfaces, and its crate composition."
template = "page.html"
slug = "architecture"
nav = "architecture"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Architecture"
assurance = ["critx-cert:G1", "critx-cert:G2", "critx-cert:G5", "critx-cert:G9", "assurance:Archive", "assurance:CrossView"]
+++

CERT enforces a strict receiving-side boundary: the caller supplies the examination purpose, expected population, policy, and sealed [`critx.inventory/1`](term:inventory) views, and one shared Rust library evaluates them into canonical `critx.examination/1` obligations or a structured refusal. Supplied artifacts are inert data (`AoU-6`); no input record can select a reader, override a policy, open a network socket, or start a producer executable.

[Independent repetition](/cert/repeat-verification/) is a separate CLI operation. It verifies all inventory entries, stages each selected step in a clean directory and passes recorded and fresh outputs through the same offline readers. The caller supplies both the opt-in and each executable path.

All three caller surfaces feed the same examiner core, which delegates byte bindings, protocol contracts, and report parsing to Foundation and ReGen before emitting canonical obligations.

```regen-diagram
{
  "format": "regen.diagram/1",
  "interactive": false,
  "id": "cert-examination",
  "title": "One examiner, three entry points",
  "description": "CLI, MCP, and Rust callers invoke the same offline examiner, which delegates bindings, protocol rules, and format parsing to Foundation and ReGen.",
  "root": "interfaces",
  "views": [
    {
      "id": "interfaces",
      "title": "Caller surfaces, examiner core, and shared contracts",
      "description": "The caller supplies the question, policy, and originals; the offline examiner reads them through shared Foundation and ReGen contracts without starting a producer.",
      "layout": {
        "kind": "architecture",
        "direction": "down",
        "groups": [
          {"id": "entry", "label": "Caller"},
          {"id": "library", "label": "critx-cert"},
          {"id": "contracts", "label": "Shared contracts"}
        ]
      },
      "size": "fit",
      "nodes": [
        {"id": "cli", "group": "entry", "label": "CLI", "technical": "critx-cert", "description": "Reads inventories relative to each inventory directory and audits only the listed files."},
        {"id": "mcp", "group": "entry", "label": "MCP host", "technical": "critx_cert_evaluate", "description": "Accepts inline artifacts over stdio or reads beneath a single absolute root."},
        {"id": "rust", "group": "entry", "label": "Rust caller", "technical": "BindingViews", "description": "Supplies sealed artifacts in memory across distinct delivery, baseline, and attempt views."},
        {"id": "examine", "group": "library", "label": "Examine", "technical": "examine", "focal": true, "description": "Applies caller-chosen Purpose, Selection, and Limits to the supplied views."},
        {"id": "readers", "group": "library", "label": "Readers", "technical": "examine_selected", "description": "Dispatches only readers permitted for the selected examination purpose."},
        {"id": "result", "group": "library", "label": "Obligations", "technical": "critx.examination/1", "description": "Emits canonical criterion, target, required, outcome, reason, and evidence rows, or a refusal."},
        {"id": "wire", "group": "contracts", "label": "critx-wire", "technical": "Bytes & limits", "description": "Verifies keys, byte lengths, SHA-256 digests, input budgets, and canonical JSON."},
        {"id": "protocol", "group": "contracts", "label": "critx-protocol", "technical": "Lifecycle & ADD", "description": "Checks multi-view lifecycle records, saved reviews, recipes, and ADD v2 handoffs."},
        {"id": "regen", "group": "contracts", "label": "ReGen", "technical": "Formats & receipts", "description": "Provides artifact contracts, report mappings, and optional stream or receipt verifiers."}
      ],
      "edges": [
        {"id": "disk", "from": "cli", "to": "examine", "label": "Files"},
        {"id": "stdio", "from": "mcp", "to": "examine", "label": "Request"},
        {"id": "memory", "from": "rust", "to": "examine", "label": "Views"},
        {"id": "dispatch", "from": "examine", "to": "readers", "label": "Reader ID"},
        {"id": "evaluate", "from": "examine", "to": "result", "label": "Findings"},
        {"id": "bind", "from": "readers", "to": "wire", "label": "Bytes"},
        {"id": "validate", "from": "readers", "to": "protocol", "label": "Records"},
        {"id": "map", "from": "readers", "to": "regen", "label": "Formats"}
      ]
    }
  ]
}
```

## Division of responsibilities across the CritX ecosystem

- **ReGen 2.2** performs deterministic two-way format conversions and multi-hop chains across documents, requirements, and deployment, IaC, or configuration-management formats, models startup waves statically, and renders four-depth trace and architecture diagrams.
- **CritX Workflow 0.2** orchestrates runner and verification-infrastructure setup (`critx-workflow infra`, consuming ReGen's deployment transformations), executes frozen plans via `critx-runners`, dispatches isolated cross-family critics (`critx-workflow delegate`), records line-bound Review Studio judgments and lossless conversation context, and packages `critx-workflow handoff` directories.
- **CritX CERT 0.3** depends only on `critx-wire`, `critx-protocol`, and ReGen's format/verification crates, never on Workflow or runner binaries. It evaluates inventories, packets, GSN `/2` cases and `/1` sets, test/coverage/SARIF/SBOM reports, durable handoff journals, and ReGen conversion or deployment receipts completely offline.

## Separate byte identity, population coverage, and view isolation

1. **Byte identity vs content coverage.** `audit` confirms that `list.json` and `suite.xml` match their sealed digests without parsing test cases; `test --preset required-tests-passed` then joins `suite.xml` against the independent population in `list.json` so omitted binary `B` cannot vanish from both sides ([see the ground-tool challenge](/cert/setup/#tool)).
2. **Multi-view isolation.** When a reviewer judges revision 1 of `src/lib.rs` while CI tests revision 2, [separate `BindingViews`](/cert/inputs/) (`Delivery`, `Baseline`, `Attempt`, and `Inputs`) keep logical keys stable while binding each stage to its exact bytes. CERT refuses missing baseline originals rather than substituting delivery files (`AC-04-3`).
3. **In-memory archive and stream inspection.** Optional `archive` verification hashes regular tar or `.tar.zst` members directly in memory without extracting files or following links, and `db-snapshots` validates exported ReGen streams without opening database connections.

## Choose an integration surface

| Environment | Entry point | Artifacts to archive together |
| --- | --- | --- |
| CI runners and auditor workstations | [CLI (`critx-cert`)](/cert/integrate/) | Each view's `inventory.json`, caller selection flags, canonical JSON output, and originals |
| Coding agents and MCP harnesses | [Stdio server (`critx-cert-mcp`)](/cert/integrate/#case-check-mcp) | `structuredContent` canonical examination or refusal JSON (`<= 8 MiB` incoming stdio frame limit and `64 MiB` response ceiling) |
| Native Rust verifiers | [Library crate (`critx_cert`)](/cert/library/) | `Examination::canonical_bytes()` and the `BindingViews` digests used to evaluate them |

Check [Crate features and limits](/cert/features/) to configure your build, and review [CERT's own assurance case](/cert/product-case/) alongside [Verification and formal bounds](/cert/testing/) before qualifying a reader for safety-critical decisions.
