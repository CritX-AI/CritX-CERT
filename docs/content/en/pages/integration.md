+++
title = "Interpret obligations and refusals"
description = "Distinguish input refusals from failed, unknown, and unchecked obligations, and trace an Isolette finding back to its SHA-256-bound report."
template = "page.html"
slug = "integration"
nav = "integration"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Obligations and refusals"
assurance = ["critx-cert:G3", "critx-cert:G4", "critx-cert:G5", "critx-cert:G12"]
+++

Check what kind of record CERT returned before acting on a nonzero exit status (`CX-DOC-DIAG-EXIT`). An exit-`2` refusal means CERT rejected the request or input without producing an examination; an exit-`0` or exit-`1` `critx.examination/1` record lists every evaluated obligation with its `criterion`, `target`, `required`, `outcome`, `reason`, and `evidence` bindings.

When reading a GSN examination, trace upward propagation from leaves to root: one undeveloped leaf goal leaves its parent strategy and ancestor goals unsupported (`support_beneath_incomplete`), so counting non-passing rows never counts independent root causes.

## Four outcomes that demand distinct engineering actions

1. **Refused input (exit `2`).** Pass a plain-text log to `audit` in place of a JSON inventory from the CERT checkout. Expect exit `2` with `code: "malformed_input"`, line 1 column 1 `position`, and `next: "fix_input"`; repair the caller's path (`examples/assurance-case/inventory.json`) rather than filing a defect against the subject:

```sh
critx-cert audit examples/assurance-case/evidence/schema-check.txt
```

2. **Failed or missing test coverage (exit `1`).** In [Test against discovery](/cert/scenarios/#test-against-discovery), omitted binary `B` yields `test-coverage` `Fail: missing_result` alongside `test-member` `Unknown: missing_member`. Run binary `B` on the pinned revision rather than treating absence as either a pass or an assertion failure.
3. **Unexamined required content (`not_checked`, exit `1`).** In the [Eclipse S-CORE packet workbench](/cert/examples/score-delivery/), `plan.json` matches its packet digest, yet no independent `--native` plan reader was selected; that required `not_checked` row blocks exit `0`, whereas the optional missing signature receipt stays `not_checked` without blocking on its own.
4. **Undeveloped assurance goal (`Unknown`, exit `1`).** In the [Isolette analysis](/cert/artifacts/explore/isolette-analysis/), `G5` and `G6` carry reason `undeveloped`, leaving `G1` at `support_beneath_incomplete`. Supplying target sensor-fault and clinical-timing evidence — never reformatting JSON — is what resolves those rows.

## Preserve exit, diagnostic, and canonical byte contracts

| CLI exit | Result on stdout | Pipeline handling (`CX-DOC-DIAG-*`) |
| --- | --- | --- |
| `0` | Canonical `critx.examination/1` (all required rows `pass`) | Archive the exact stdout bytes and verify that your chosen purpose and discovery list cover the intended scope. |
| `1` | Canonical `critx.examination/1` (`fail`, `unknown`, or `not_checked` on `>= 1` required row) | Archive the examination; route `fail`, `unknown`, and `not_checked` rows to separate remediation steps (`CX-DOC-DIAG-WARNING`). |
| `2` | Refusal JSON (or partial stream on stdout write failure) | If stderr reports a write/flush failure, discard stdout; otherwise archive the refusal JSON and execute its `next` remedy (`CX-DOC-DIAG-ERROR`). |

Read `code`, `pointer`, `key`, `inventory_key`, and `next` together in every refusal: `fix_input` points to a malformed argument or schema violation, `supply_artifact` names a missing original, `needs_feature` indicates an uncompiled optional reader in `critx-cert capabilities`, and `select_less` flags an exceeded [transport or parser limit](/cert/integrate/#limits). Diagnostic keys and pointers are bounded (4,096-byte pointer cap, control-character escaping in text mode) so untrusted inputs cannot forge log lines or leak unbounded payloads (`CX-DOC-DIAG-LOG`).

:::heading level=2 id=trace-a-non-pass-to-its-source
Trace a non-pass to its source
:::

In the [Isolette workbench](/cert/examples/isolette/), `assess` exits `1` even though every software proof, test report, and Clippy log matches its SHA-256 digest. Select **Report binding** and choose **Open** below to trace how `Sn2` connects `G3` (`REQ_MA_3`) to `evidence/nextest.xml` while `G1` remains unresolved.

```regen-diagram
{
  "format":"regen.diagram/1", "id":"alarm-obligations", "title":"One report, two policy questions",
  "description":"Selected required rows from the Isolette assessment and the separate analysis. Open Report binding for the regression record.",
  "root":"obligations",
  "views":[
    {
      "id":"obligations", "title":"Why did assess exit 1?", "size":"fit",
      "description":"The policy applies both checks to case.json. A match for every cited file still leaves the root claim open.",
      "layout":{"kind":"architecture","direction":"down"},
      "nodes":[
        {"id":"case","label":"Alarm case","technical":"case.json","data":{"kind":"component","role":"input"},"description":"G3 cites a regression run. G1 asks whether the incubator protects the infant against overheating and cooling without warning."},
        {"id":"policy","label":"Policy","technical":"policy.json","data":{"kind":"component","role":"input"},"description":"The receiver requires both evidence-binding and completeness, alongside case-valid and structure."},
        {"id":"assess","label":"Assessment","technical":"assess.json","focal":true,"description":"Compare the target, required flag and evidence entries on the two obligations. Both are required for case.json."},
        {"id":"binding","label":"Report binding","technical":"pass","child":"regression","data":{"kind":"component","role":"store"},"description":"evidence-binding passes for all cited solutions. Open this example to check the report cited by Sn2."},
        {"id":"incomplete","label":"Completeness","technical":"unknown","data":{"kind":"component","role":"store"},"description":"The required completeness row leaves the case unresolved. Its general reason does not name a particular goal."},
        {"id":"reason","label":"G1 unsupported","technical":"analyze.json","data":{"kind":"component","role":"store"},"description":"The separate unsupported-goal row for G1 gives support_beneath_incomplete. G5 and G6 each have reason undeveloped."}
      ],
      "edges":[
        {"id":"subject","from":"case","to":"assess","label":"Target"},
        {"id":"criteria","from":"policy","to":"assess","label":"Criteria"},
        {"id":"match","from":"assess","to":"binding","label":"Files"},
        {"id":"support","from":"assess","to":"incomplete","label":"Support"},
        {"id":"locate","from":"incomplete","to":"reason","label":"Analyze"}
      ]
    },
    {
      "id":"regression", "title":"What backs G3?", "size":"fit",
      "description":"Compare the report digest in Sn2 and the mapped test event with the bytes obligation for evidence/nextest.xml.",
      "layout":{"kind":"architecture","direction":"down"},
      "nodes":[
        {"id":"goal","label":"G3 regression","technical":"REQ_MA_3","data":{"kind":"component","role":"input"},"description":"G3 includes a regression at the upper limit. The case marks G3 supported; that status is the case author’s claim."},
        {"id":"solution","label":"Sn2 citation","technical":"case.json","description":"Read the evidence path and SHA-256 on the solution. Sn2 cites the whole JUnit report, not a separate file for the endpoint."},
        {"id":"event","label":"Test passed","technical":"findings.json","description":"The corrected event for tests::req_ma_3 names nextest.xml and gives the report digest. It describes the same run."},
        {"id":"original","label":"JUnit report","technical":"nextest.xml","focal":true,"data":{"kind":"component","role":"store"},"description":"Find tests::req_ma_3 in the isolette-decisions suite. The report names the test; it does not list the temperatures the test exercised."},
        {"id":"bytes","label":"Bytes matched","technical":"assess.json","data":{"kind":"component","role":"store"},"description":"The bytes obligation for evidence/nextest.xml passes with reason matched. Compare its evidence digest with both references."}
      ],
      "edges":[
        {"id":"cites","from":"goal","to":"solution","label":"Cites"},
        {"id":"lookup","from":"goal","to":"event","label":"Find test"},
        {"id":"path","from":"solution","to":"original","label":"File digest"},
        {"id":"report","from":"event","to":"original","label":"Report digest"},
        {"id":"row","from":"original","to":"bytes","label":"Check key"}
      ]
    }
  ]
}
```

1. Inspect [`isolette-assessment.json`](/cert/artifacts/isolette-assessment.json) and match the `sha256` of `evidence/nextest.xml` across [`rows[2]` of `findings.json`](/cert/artifacts/explore/isolette-findings/part-3/#artifact-isolette-findings-p-2f726f77732f32), [`Sn2` in `case.json`](/cert/artifacts/explore/isolette-case/#artifact-isolette-case-p-2f6e6f6465732f37), and [`obligations[7]` of `assess.json`](/cert/artifacts/explore/isolette-assessment/part-2/#artifact-isolette-assessment-p-2f6f626c69676174696f6e732f37).
2. Compare [`obligations[14]` (`completeness: unknown`)](/cert/artifacts/explore/isolette-assessment/part-2/#artifact-isolette-assessment-p-2f6f626c69676174696f6e732f3134) with [`obligations[15]` (`evidence-binding: pass`)](/cert/artifacts/explore/isolette-assessment/part-2/#artifact-isolette-assessment-p-2f6f626c69676174696f6e732f3135).
3. Locate [`G1`'s `support_beneath_incomplete` row](/cert/artifacts/explore/isolette-analysis/#artifact-isolette-analysis-p-2f6f626c69676174696f6e732f33) in [`isolette-analysis.json`](/cert/artifacts/isolette-analysis.json) to pinpoint undeveloped goals `G5` and `G6`.

Keep canonical `critx.examination/1` JSON bytes verbatim without trailing-newline edits or key reordering, and compare the [examination schema](/cert/artifacts/cert-examination-schema.json) against the [empty-inventory audit fixture](/cert/artifacts/cert-examination-example.json); an empty `obligations` list contains zero failures and zero test coverage alike.
