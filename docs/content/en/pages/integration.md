+++
title = "Interpret findings before acting on an exit code"
description = "Separate malformed input, unmet obligations, unexamined content and unsupported goals. Trace an alarm finding back to the original report."
template = "page.html"
slug = "integration"
nav = "integration"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Examination results"
+++

Start with the record type. A refusal identifies a request CERT could not examine. In an examination, check the selected purpose, inventory, reader build and policy before interpreting the obligations.

Read each row’s `criterion`, `target`, `required`, `outcome`, `reason` and `evidence` together. For a [whole-case check](/cert/assurance-cases/#case-check), follow an unsupported goal down to the first missing dependency. An open child can leave several parents unsupported; counting those rows does not count distinct faults.

## Four findings that need different responses

1. **Malformed input.** From the checkout, give `audit` a plain-text check log instead of a JSON inventory. Expect exit `2` with `malformed_input` at line 1, column 1 and `next` set to `fix_input`. Supply `examples/assurance-case/inventory.json` instead. The refusal describes the request, not the result of the logged check.

```sh
critx-cert audit examples/assurance-case/evidence/schema-check.txt
```

2. **Unmet obligation.** In the [CI report](/cert/scenarios/#test-against-discovery), `missing_result` fails coverage for B. The member outcome is `unknown`: the report gives no evidence that B passed or failed. Request B’s observation on those inputs.
3. **Unexamined content.** In the [supplier packet](/cert/integrations/#score), the plan bytes match. No independent reader checks their contents. Both that required row and the optional signature receipt are `not_checked`; only the required row prevents a pass. A [Linux lint scan](/cert/scenarios/#assess-a-lint-baseline) likewise leaves the Windows-only site unexamined.
4. **Unsupported claim.** In the [alarm analysis](/cert/artifacts/explore/isolette-analysis/), G5 and G6 are undeveloped. G1 has reason `support_beneath_incomplete`. The assessor needs evidence for the installed alarm path and clinical timing, not a corrected file format.

## Decide what to retain

| CLI exit | What happened | Pipeline action |
| --- | --- | --- |
| `0` | Every required obligation passed. | Keep the examination. Check that the selected population and purpose actually cover your question. |
| `1` | At least one required obligation did not pass. | Keep the examination and every non-passing row. Distinguish `fail`, `unknown` and `not_checked`. |
| `2` | Refusal, usage error or failed output. | Keep a complete refusal. If stderr reports a write failure, discard the partial output and check the destination. |

Read `code`, `pointer` and `next` together. `key` names a logical artifact; `inventory_key` can identify the inventory that cites it. For a syntax error, `position` gives the line and byte column. For a limit, `pointer` can name the budget and `node_pointer` the input site. CERT omits keys longer than the examination key limit and reports an enclosing location when a pointer exceeds 4,096 bytes.

For `fix_input`, check the named field against the selected format or use `critx-cert COMMAND --help` for `/arguments` errors. For `supply_artifact`, locate the original bytes named by the binding. For `needs_feature`, compare the selected purpose and reader with `critx-cert capabilities`. For `select_less`, check the [transport and examination limits](/cert/integrate/#limits) before reducing the selection. A narrower check cannot establish coverage of omitted inputs.

:::heading level=2 id=trace-a-non-pass-to-its-source
Trace a non-pass to its source
:::

In the [Isolette model](https://critx.ai/workflow/examples/isolette/#start), lower the temperature from 103 to 102 °F. The alarm stays on. `REQ_MA_3` requires the previous command at either limit in Normal mode. Trace the upper endpoint to the recorded regression test, then compare its scope with the system claim.

Select **Report binding** and choose **Open** to compare the original citations. The arrows show which record to inspect next. The [evidence-binding obligation](/cert/artifacts/explore/isolette-assessment/part-2/#artifact-isolette-assessment-p-2f6f626c69676174696f6e732f3135) covers all cited solutions; the diagram follows one of them.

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

Find `tests::req_ma_3` in the [mapped findings](/cert/artifacts/explore/isolette-findings/part-3/#artifact-isolette-findings-p-2f726f77732f32). Compare the report’s `sha256` in `rows[2]` with [Sn2 in the case](/cert/artifacts/explore/isolette-case/#artifact-isolette-case-p-2f6e6f6465732f37) and the [bytes obligation](/cert/artifacts/explore/isolette-assessment/part-2/#artifact-isolette-assessment-p-2f6f626c69676174696f6e732f37) for [`evidence/nextest.xml`](https://critx.ai/workflow/examples/records/isolette/delivery/nextest.xml.txt). All three identify the same report under `examples/isolette-assurance/` in the CERT checkout. If the digests differ, separate the editions before counting results.

1. Open the [recorded assessment](/cert/artifacts/isolette-assessment.json). Check `purpose`, `checker`, `inventory` and `policy` before comparing results. If the bindings differ, identify which edition each run used.
2. Compare the [policy](/cert/artifacts/isolette-policy.json) with the [completeness obligation](/cert/artifacts/explore/isolette-assessment/part-2/#artifact-isolette-assessment-p-2f6f626c69676174696f6e732f3134). Inspect `target`, `required`, `outcome`, `reason` and `evidence` together. The required row is `unknown`; counting the passing rows cannot resolve it.
3. Find [G1’s reason](/cert/artifacts/explore/isolette-analysis/#artifact-isolette-analysis-p-2f6f626c69676174696f6e732f33) in the [analysis](/cert/artifacts/isolette-analysis.json). Follow G1 to [goals G5 and G6](/cert/integrations/#g5) for the missing evidence on the alarm path and clinical timing. [Reproduce the examinations](/cert/#first-case) with the same originals.

## Preserve canonical bytes

The default CLI output is a `critx.examination/1` record. Text and JUnit display its digest, not a digest of the presentation. Keep the original JSON bytes, without adding a newline, changing encoding or reordering fields.

For native stdout redirection, use [PowerShell 7.4 or newer](/cert/integrate/). Windows PowerShell 5.1 and PowerShell 7.0 through 7.3 can change the bytes. On those versions, capture the native stream directly or use the [library encoder](/cert/library/).

[Compare the schema](/cert/artifacts/cert-examination-schema.json) with the [empty audit](/cert/artifacts/cert-examination-example.json). An empty `obligations` array has no failing required row. It also has no test result. Check the expected population before [making a decision](/cert/assumptions/).
