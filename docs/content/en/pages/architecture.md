+++
title = "Architecture: from originals to obligations"
description = "Follow an inventory through the CLI, MCP server or Rust library and see which dependency interprets each record."
template = "page.html"
slug = "architecture"
nav = "architecture"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Architecture"
+++

The caller selects the purpose, reader, expected population and originals. The CLI, MCP server and Rust applications use the same examination library. It resolves file bindings within the selected views, applies the reader’s checks and returns obligations or a refusal. Supplied files cannot choose a policy or start a producer.

Open **Examine** to trace a missing test through the comparison, or **Readers** to identify the library responsible for each contract.

```regen-diagram
{
  "format":"regen.diagram/1", "id":"cert-examination", "title":"One examiner, three entry points",
  "description":"Select an interface for its input contract. Open Examine for a test report or Readers for the libraries behind a check.",
  "root":"interfaces",
  "views":[
    {
      "id":"interfaces", "title":"Who selects the evidence?",
      "description":"The caller supplies both the question and the originals. No path runs a producer.",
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

## Separate production from assessment

Workflow can inspect a draft in its workspace and prepare the files for delivery. CERT has its own assurance-case reader. The [single-case command](/cert/assurance-cases/#case-check) evaluates the delivered graph against inventoried originals. It takes no credit from the author’s inspection result. A [set](/cert/reference/#assurance-set) adds explicit bindings between independently maintained cases.

The seven [examination purposes](/cert/reference/) share `critx.examination/1`. A text view or JUnit report presents that examination; changing the presentation cannot supply a missing observation.

## Compare file identity and coverage separately

An [inventory](term:inventory) answers which bytes arrived. `audit` can match `list.json` and `suite.xml` without reading a test name. If the reader built its expected population from the report, any omitted binary would disappear from both sides of the comparison. [Compare the saved list with the report](/cert/setup/#tool) and inspect both rows for B.

## Bind each revision in its own view

A reviewer may judge the first fix while CI checks its successor. A single directory would let the newer file replace the judged revision. [Separate views](/cert/inputs/) keep the logical key stable and bind each occurrence to its own bytes. Missing baseline input stops validation. A valid binding without a selected content reader can instead leave a required row unchecked.

## Preserve the original attempt

Running the producer again would answer a new question about a different attempt. Workflow records plans, distributed runs and recovery; ReGen transforms artifacts and renders records. CERT compares supplied originals and reports what remains unknown. [Compare two recorded attempts](/cert/workflows/#durable) to see how a missing environment observation limits that comparison.

Foundation’s `critx-protocol` library interprets saved judgments. You can build and run CERT without Workflow. Optional archive inspection reads regular members without restoring them; the database reader takes exported streams, never a connection. A refused input returns a diagnostic instead of a partial examination.

## Choose an integration boundary

| If you have | Start here | Keep with the result |
| --- | --- | --- |
| Original files in a checkout | [CLI and MCP](/cert/integrate/) | Each view’s inventory, the selection and the originals |
| An agent with a bounded artifact set | [MCP request limits](/cert/integrate/#limits) | The structured examination or the refusal, not just displayed text |
| A Rust application holding the bytes | [Library API](/cert/library/) | Canonical bytes and the bindings used to read them |

See [dependencies and features](/cert/features/) to choose a build. Compare the [product argument](/cert/product-case/) with the [verification scope](/cert/testing/) before relying on a reader for a safety-related decision.
