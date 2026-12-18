+++
title = "Choose an examination"
description = "Choose the originals, baseline and next action for CI, independent assessment, audit, release preparation or durable recovery."
template = "page.html"
slug = "workflows"
nav = "workflows"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Examination paths"
+++

Choose the comparison that could expose the fault you care about. An [audit](#audit) can detect a changed report, a [test comparison](#ci) can detect an omitted test, and a [case check](/cert/assurance-cases/#case-check) can detect a claim that depends on missing evidence. These checks use different expectations.

Use `critx-cert capabilities` to identify the readers in your build. Supply your own [originals and baseline](/cert/inputs/) or run the worked commands from the CERT checkout. No examination contacts a runner or connects to a database.

:::heading level=2 id=ci
CI: check the argument and test coverage
:::

For a complete single-case argument, [run the case gate in CI](/cert/integrate/). For a required test population, compare discovery with the report independently of the case. You can run that comparison on any existing project with both records.

1. Keep the discovery list for the selected binary, target and features before reading the result. For the sample, [prepare the reports](/cert/scenarios/#prepare-the-report-examples) once. A real job supplies its originals directly.
2. Reconcile discovery with JUnit. Expect exit `1` for the sample. Preserve the canonical JSON even when the job reports a non-pass.

```sh
critx-cert test suite.xml --input report-inputs/reports/inventory.json --reader nextest-junit --preset required-tests-passed --discovery list.json
```

3. Inspect the [member and coverage rows](/cert/setup/#tool). Investigate the divergent retry in A and request the missing result for B. If discovery also omitted B, only comparison with the frozen selection can reveal that gap.

:::heading level=2 id=assessor
Independent assessment: check the reviewed revisions
:::

1. Select the requirements and [review units](term:review-unit) from your baseline. For the [spacecraft monitor](/cert/setup/), include the adapter that supplies acquisition time. A review of the monitor alone cannot settle which clock the adapter uses.
2. Obtain the saved review, each judged revision and the originals behind any claimed fix. [Compare the saved review with requirements](/cert/scenarios/#analyze-a-saved-review). In the worked example two required units are missing despite a verified edit.
3. For delegated work, compare the dispatch host’s [separate decision bindings](/cert/reference/#examine-a-delegated-review) in one invocation. Without those pins, report attributed judgments and open findings without independent credit.

:::heading level=2 id=audit
Audit: compare the transfer with the inventory
:::

1. Obtain the [inventory](term:inventory) through the agreed handoff channel. Compare its identity with the retained transfer record. Never derive the expected set from the receiving directory.
2. Audit the release index example. Expect four matches. For `missing_body`, recover the absent original. For `binding_mismatch`, separate the replacement and establish its revision.

```sh
critx-cert audit examples/assurance-case/inventory.json --format text
```

3. Keep the inventory and the examination together. If the question includes internal references, use the [supplier packet example](/cert/integrations/#score). A flat audit stops at listed files.

:::heading level=2 id=release
Release preparation: identify unsupported claims
:::

1. Match the candidate’s plan revision, required [cells](term:cell), features and evidence policy against your release baseline. A hosted job on another platform cannot fill a native cell.
2. Check the [single case](/cert/assurance-cases/#case-check) or [linked argument](/cert/reference/#assurance-set). If structure fails, resolve the format or graph defect first. In the [alarm example](/cert/#first-case), the receiver’s policy finds matching evidence files but unknown completeness.
3. Attach the [open alarm path and timing questions](/cert/integrations/#g5) to this candidate. Identify the affected target configuration and the observation each needs. A later report belongs with the revision it actually exercised.

:::heading level=2 id=durable
Durable handoff: distinguish interrupted and resumed attempts
:::

Workflow can distribute tests to enrolled runners and use Duroxide for restartable orchestration. A recovered worker can finish a different attempt. Its current status cannot supply a missing result from the interrupted one.

1. Obtain the frozen plan, cell and stage IDs, both [run records](term:run-record), their input inventories, requested and observed environments, tool receipts and raw outputs. Keep the original and resumed attempts in [separate views](/cert/inputs/).
2. [Compare two recorded runs](/cert/scenarios/#compare-two-recorded-runs) with `--relation member-outcomes`. The synthetic fixture uses one inventory containing both records. Expect a passing `receipt-comparison` for `run-1.json`. It demonstrates comparison, not a recovery run.
3. Repeat with the environment observation missing an OS field. Use the same prepared example. Expect exit `1`: `environment [os]` is unknown with reason `missing_constraint`. The report still matches. Obtain the actual environment observation before crediting the resumed attempt.

```sh
critx-cert verify run-1.json --input report-inputs/missing-env/inventory.json --reader critx.run/1 --view baseline:plan.json=report-inputs/baseline/inventory.json --view attempt:run-1.json=report-inputs/missing-env/inventory.json --view attempt:original.json=report-inputs/runs/inventory.json --original original.json --relation member-outcomes --output report=suite.xml=nextest-junit --format text
```

4. Return the comparison and unresolved cells to the campaign coordinator. An absent observation remains missing. CERT does not resume a worker or change a round.

:::details summary="What if the handoff also includes a snapshot or a conversation?"
The optional [database reader](/cert/features/) examines exported streams with a mapped snapshot, schema, policy and selected tables. The [archive reader](/cert/reference/) inspects regular members without restoring a database. Neither demonstrates a successful recovery.

Workflow’s [lossless context management](https://critx.ai/workflow/context/) retains canonical host-normalized messages, not uncaptured turns or provider wire bytes. A retrieved passage may explain why a check was chosen. It cannot replace the original selection or a runner’s observation.
:::

## Check the journal against the reported status

An [inventory](term:inventory) can match every file even when `status.json` claims a scan that `journal.jsonl` never recorded. From the retained handoff directory, run:

```sh
critx-cert verify status.json --reader critx.durable-handoff/1 --input inventory.json --format json
```

Check `durable-journal-status` first. A pass means the [checked fields and evidence bindings](/cert/reference/#verify-a-durable-handoff) agree. Read the scan step's `observed` field in that status to distinguish a recorded read from a claim with no result. If the next step never ran and the journal has no verified closure, `durable-recorded-completion` stays unknown and CERT exits 1. No Workflow installation or database connection is needed.

See the [seven command contracts](/cert/reference/) for reader, view and output options. Use the [findings guide](/cert/integration/) to distinguish a refusal from an incomplete result.
