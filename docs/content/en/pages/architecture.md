+++
title = "Architecture and data flow"
description = "Understand CERT's producer-free examination boundary inside the White Rabbit suite, its three caller interfaces, and its crate composition."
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

Select **Examine** below (or focus it and press **Shift+Enter**) to trace how discovery reconciliation catches a skipped binary, or open **Readers** to inspect the Foundation and ReGen crates behind each check.

```regen-diagram
{
  "format":"regen.diagram/1", "id":"cert-examination", "title":"One examiner, three entry points",
  "description":"Select an interface for its input contract. Open Examine for a test report or Readers for the libraries behind a check.",
  "root":"interfaces",
  "views":[
    {
      "id":"interfaces", "title":"Who selects the evidence?",
      "description":"The caller supplies both the question and the originals. The offline examiner never runs a producer.",
      "layout":{"kind":"architecture","direction":"down","groups":[
        {"id":"entry","label":"Caller"}, {"id":"library","label":"critx-cert"}
      ]}, "size":"fit",
      "nodes":[
        {"id":"cli","group":"entry","label":"CLI","technical":"critx-cert","description":"Name the inventory on disk. Each view reads keys below its own inventory directory. Audit stops at the listed files."},
        {"id":"mcp","group":"entry","label":"MCP host","technical":"critx_cert_evaluate","description":"Send inline artifacts over stdio or launch the server with an absolute root. Do not mix the two sources."},
        {"id":"rust","group":"entry","label":"Rust caller","technical":"BindingViews","description":"Supply sealed artifacts in memory. Keep the delivery, baseline and each attempt distinct even when their logical keys coincide."},
        {"id":"examine","group":"library","label":"Examine","technical":"examine","focal":true,"child":"tests","description":"Purpose, Selection and Limits determine the checks on the supplied views. Open this node to see why a retry cannot account for another binary."},
        {"id":"readers","group":"library","label":"Readers","technical":"capabilities::record","child":"dependencies","description":"The purpose limits the available interpretations. Open this node to see which dependency handles each kind of original."},
        {"id":"result","group":"library","label":"Obligations","technical":"critx.examination/1","description":"Keep each criterion, target, required flag, outcome, reason and evidence binding. A refusal returns a diagnostic instead of this record."}
      ],
      "edges":[
        {"id":"disk","from":"cli","to":"examine","label":"Files"},
        {"id":"stdio","from":"mcp","to":"examine","label":"Request"},
        {"id":"memory","from":"rust","to":"examine","label":"Views"},
        {"id":"dispatch","from":"examine","to":"readers","label":"Reader ID"},
        {"id":"evaluate","from":"examine","to":"result","label":"Findings"}
      ]
    },
    {
      "id":"tests", "title":"Which tests ran?",
      "description":"The required-tests-passed preset compares discovery with observed results. Both files have independent inventory bindings.",
      "layout":{"kind":"architecture","direction":"down","groups":[
        {"id":"inputs","label":"Bound originals"}, {"id":"comparison","label":"Comparison"}
      ]}, "size":"fit",
      "nodes":[
        {"id":"list","group":"inputs","label":"Discovery","technical":"list.json","description":"Both A and B define tests::parse. Each binary and test name pair contributes one expected member."},
        {"id":"xml","group":"inputs","label":"JUnit report","technical":"suite.xml","description":"A failed and passed on retry without an input change. The report contains no result for B."},
        {"id":"match","group":"comparison","label":"Match by pair","technical":"nextest-junit","focal":true,"description":"Compare the observations with the expected population. Counting names alone would mistake two attempts at A for two distinct tests."},
        {"id":"a","group":"comparison","label":"A: divergent","description":"The test-member row fails. Keep both observations and investigate the difference before relying on the retry."},
        {"id":"b","group":"comparison","label":"B: missing","description":"The test-coverage row fails with missing_result. The test-member row stays unknown with missing_member. Obtain B’s actual result."}
      ],
      "edges":[
        {"id":"expected","from":"list","to":"match","label":"Expected"},
        {"id":"observed","from":"xml","to":"match","label":"Observed"},
        {"id":"retry","from":"match","to":"a","label":"Two attempts"},
        {"id":"absent","from":"match","to":"b","label":"No attempt"}
      ]
    },
    {
      "id":"dependencies", "title":"Which library reads the bytes?",
      "description":"Arrows point to direct dependencies. The ReGen node groups core and formats with two optional libraries.",
      "layout":{"kind":"architecture","direction":"down","groups":[
        {"id":"product","label":"Examiner"}, {"id":"contracts","label":"Shared contracts"}
      ]}, "size":"fit",
      "nodes":[
        {"id":"cert","group":"product","label":"critx-cert","description":"Owns the policy, assurance-case checks, comparison of report members and canonical examination record."},
        {"id":"wire","group":"contracts","label":"critx-wire","description":"Binds keys, byte lengths and SHA-256 digests, bounds input and encodes canonical JSON. A match does not establish authorship."},
        {"id":"protocol","group":"contracts","label":"critx-protocol","description":"Checks lifecycle records across selected views and reads saved review judgments. Dispatch credit requires separately supplied host bindings."},
        {"id":"regen","group":"contracts","label":"ReGen","description":"regen-core and regen-formats supply artifact contracts and report maps. Optional regen-db reads supplied streams; regen-build verifies transformation receipts."}
      ],
      "edges":[
        {"id":"bind","from":"cert","to":"wire","label":"Bytes"},
        {"id":"validate","from":"cert","to":"protocol","label":"Records"},
        {"id":"map","from":"cert","to":"regen","label":"Formats"}
      ]
    }
  ]
}
```

## Division of responsibilities across the White Rabbit suite

- **ReGen 2.2** performs deterministic two-way format conversions and multi-hop chains across documents, requirements, and ten deployment/IaC/CM formats, models startup waves statically, and renders four-depth trace and architecture diagrams.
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
