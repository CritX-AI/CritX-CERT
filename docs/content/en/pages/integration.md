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

In the [Isolette workbench](/cert/examples/isolette/), `assess` exits `1` even though every software proof, test report, and Clippy log matches its SHA-256 digest. `evidence-binding` passes because the argument structure is sound and all four solution originals match both their `inventory.json` entries and their `case.json`-declared SHA-256 digests (including `Sn2` -> `evidence/nextest.xml`), while undeveloped system goals `G5` and `G6` leave `completeness` and `G1` open.

```regen-diagram
{
  "format": "regen.diagram/1",
  "interactive": false,
  "id": "alarm-obligations",
  "title": "One report, two policy questions",
  "description": "Sound structure and all four solution originals matching both their inventory.json entries and their case.json-declared SHA-256 digests (including Sn2 -> evidence/nextest.xml) satisfy evidence-binding while undeveloped system goals G5 and G6 keep completeness and G1 open.",
  "root": "obligations",
  "views": [
    {
      "id": "obligations",
      "title": "Why assess exits 1 even when every solution original matches",
      "size": "fit",
      "description": "The policy evaluates evidence-binding and completeness separately on case.json; sound structure and all four solution originals matching both their inventory.json entries and their case.json-declared SHA-256 digests (including Sn2 -> evidence/nextest.xml) satisfy evidence-binding, yet cannot close undeveloped goals G5 and G6.",
      "layout": {"kind": "architecture", "direction": "down"},
      "nodes": [
        {"id": "case", "label": "Alarm case", "technical": "case.json", "data": {"kind": "component", "role": "input"}, "description": "Sn2 cites evidence/nextest.xml for G3 (REQ_MA_3); G1 asks whether the incubator protects against overheating and cooling."},
        {"id": "policy", "label": "Policy", "technical": "policy.json", "data": {"kind": "component", "role": "input"}, "description": "Requires case-valid, structure, evidence-binding, and completeness on case.json."},
        {"id": "original", "label": "JUnit report", "technical": "nextest.xml", "data": {"kind": "component", "role": "input"}, "description": "Records tests::req_ma_3 for G3; its SHA-256 matches Sn2, findings.json, and the bytes row in assess.json."},
        {"id": "assess", "label": "Assessment", "technical": "assess.json", "focal": true, "description": "Evaluates every required criterion on case.json and exits 1 while any required obligation stays unknown."},
        {"id": "binding", "label": "Evidence binding", "technical": "pass", "data": {"kind": "component", "role": "store"}, "description": "Argument structure is sound and all four solution originals match both their inventory.json entries and their case.json-declared SHA-256 digests, including Sn2 -> evidence/nextest.xml."},
        {"id": "incomplete", "label": "Completeness", "technical": "unknown", "data": {"kind": "component", "role": "store"}, "description": "Remains unknown because the argument still contains undeveloped goals."},
        {"id": "reason", "label": "G1 unsupported", "technical": "analyze.json", "data": {"kind": "component", "role": "store"}, "description": "Separate analysis reports support_beneath_incomplete at G1 and undeveloped at G5 and G6."}
      ],
      "edges": [
        {"id": "subject", "from": "case", "to": "assess", "label": "Target & Sn2"},
        {"id": "criteria", "from": "policy", "to": "assess", "label": "Criteria"},
        {"id": "digest", "from": "original", "to": "binding", "label": "File digest"},
        {"id": "match", "from": "assess", "to": "binding", "label": "Files"},
        {"id": "support", "from": "assess", "to": "incomplete", "label": "Support"},
        {"id": "locate", "from": "incomplete", "to": "reason", "label": "Analyze"}
      ]
    }
  ]
}
```

1. Inspect [`isolette-assessment.json`](/cert/artifacts/isolette-assessment.json) and match the `sha256` of `evidence/nextest.xml` across [`rows[2]` of `findings.json`](/cert/artifacts/explore/isolette-findings/part-3/#artifact-isolette-findings-p-2f726f77732f32), [`Sn2` in `case.json`](/cert/artifacts/explore/isolette-case/#artifact-isolette-case-p-2f6e6f6465732f37), and [`obligations[7]` of `assess.json`](/cert/artifacts/explore/isolette-assessment/part-2/#artifact-isolette-assessment-p-2f6f626c69676174696f6e732f37).
2. Compare [`obligations[14]` (`completeness: unknown`)](/cert/artifacts/explore/isolette-assessment/part-2/#artifact-isolette-assessment-p-2f6f626c69676174696f6e732f3134) with [`obligations[15]` (`evidence-binding: pass`)](/cert/artifacts/explore/isolette-assessment/part-2/#artifact-isolette-assessment-p-2f6f626c69676174696f6e732f3135).
3. Locate [`G1`'s `support_beneath_incomplete` row](/cert/artifacts/explore/isolette-analysis/#artifact-isolette-analysis-p-2f6f626c69676174696f6e732f33) in [`isolette-analysis.json`](/cert/artifacts/isolette-analysis.json) to pinpoint undeveloped goals `G5` and `G6`.

Keep canonical `critx.examination/1` JSON bytes verbatim without trailing-newline edits or key reordering, and compare the [examination schema](/cert/artifacts/cert-examination-schema.json) against the [empty-inventory audit fixture](/cert/artifacts/cert-examination-example.json); an empty `obligations` list contains zero failures and zero test coverage alike.
