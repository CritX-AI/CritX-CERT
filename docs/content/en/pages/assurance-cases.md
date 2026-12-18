+++
title = "Check an assurance case"
description = "Run the read-only whole-case check, trace a disputed inference and distinguish local evidence from support in another case."
template = "page.html"
slug = "assurance-cases"
nav = "assurance-cases"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Examine an assurance case"
+++

An assurance case connects a claim to the evidence offered in its support. Before checking the graph, compare its root goal, revision, scope and assumptions with the change you need to assess. A complete argument about a different configuration cannot answer your question.

:::heading level=2 id=case-check
Check the whole case in CI
:::

Use `critx-cert assurance-case-check` when a job requires a complete argument. The command performs a strict, read-only examination of one Goal Structuring Notation (GSN) case. It needs the original files, not a diagram, a Workflow installation or access to the tools that produced the evidence.

The check accepts only `critx.assurance-case/2` and takes no `--reader` option. For a `/1` case, use `report`, `assess` or `analyze` with `--reader critx.assurance-case/1` and no `--gsn`.

1. Select the [inventory](term:inventory) independently. It must include the case and every cited original. Pass its filesystem path to the required `--input` option. The case key resolves relative to the inventory directory; evidence paths start at the case’s own directory. For `delivery/case.json` listed as `case.json` in `delivery/inventory.json`, run from the parent of `delivery`:

```sh
critx-cert assurance-case-check case.json --input delivery/inventory.json --format json
```

2. Check the exit status before parsing the output. Save the `critx.examination/1` record on both `0` and `1`. For a refusal or usage error (`2`), correct the request rather than reporting a failed claim.

| Exit | Interpretation | Next action |
| --- | --- | --- |
| `0` | The argument is complete under the graph rules and all required obligations passed. | Read the originals for relevance, applicability and sufficiency. |
| `1` | A required obligation did not pass, for example because a cited file is missing or changed. | Trace the affected claim and request the missing evidence or argument. |
| `2` | No examination, for example because the case itself is missing or changed. | Check the diagnostic, case binding, inventory path and selector. |

3. Follow support from the root through strategies to bound Solutions. Check Context citations and the confidence arguments named by Assurance Claim Points. Look for open elements, challenges, defeated dependencies and cycles. An observed claim needs observed evidence; a design record alone cannot support it. Read the [findings](/cert/integration/) even if the author marked the goal `supported`.

Use `--format text` for inspection or `--format junit` for a test viewer. The [CI scripts](/cert/integrate/) retain JSON and the exit code. To run the same check without a shell, use the [MCP request](/cert/integrate/#case-check-mcp) or the [Rust selection](/cert/library/#case-check-rust).

### Resolve dependencies on other cases

An Away Goal or Module can name support outside the single case. The check cannot establish that support, even if a file with the right name sits beside the case. An unresolved dependency prevents a pass. Select the original `critx.assurance-set/1` descriptor and all pinned member cases instead:

```sh
critx-cert verify set.json --input delivery/inventory.json --reader critx.assurance-set/1 --format json
```

Check the [set bindings and reachability](/cert/reference/#assurance-set) before crediting an imported goal. The referenced case must itself be complete. Its other open goals still matter.

### Inspect a draft during development

On the author’s machine, `critx-workflow assurance-case-inspect case.json` inspects workspace structure, evidence and whether the case can be projected. A valid incomplete draft can succeed there. Use [Workflow’s case commands](https://critx.ai/workflow/assurance-driven-development/#case-commands) to edit, challenge and inventory the argument. Use CERT on the delivered originals to require completeness.

## Apply an independent policy

`assess` accepts both case versions and defaults to `critx.assurance-case/2`. The shipped example uses `/2`, which adds Assurance Claim Points and Context citations and requires every Solution to declare an evidence class. A `technical_check` Solution must also state the property checked. The `/1` reader rejects these fields.

Use `assess` for named criteria, not as a substitute for the whole-case gate. Both `policies/assurance-case-assessment.json` and the release index example’s `policy.json` declare these four `critx-cert-policy/1` criteria:

| Criterion | What CERT checks |
| --- | --- |
| `case-valid` (`artifact_valid`) | The case file matches its inventory SHA-256 digest and passes native structural validation for the selected format. |
| `structure` (`assurance_case_structure`) | The GSN graph is structurally valid: unique identifiers, permitted GSN relationships, no support cycles, and no claim of Domain Acceptance or external authority. |
| `evidence-binding` (`assurance_case_evidence_binding`) | The case is structurally valid and the supplied bytes for every Solution and every `/2` Context citation match the SHA-256 digest recorded in the case. |
| `completeness` (`assurance_case_completeness`) | Evidence bindings pass, every Goal in the main argument is supported down to bound Solutions, no counter-argument Goal is left undeveloped, and no challenge stays open. Away Goals are argued in their own modules and require no local Solution. |

Read the cited originals before judging their [relevance to the intended use](/cert/assumptions/). A test source and a run record can each match their digest while answering different questions.

## Challenge one inference

Use `--gsn ID` to inspect a local node or link without narrowing the examination. From the CERT checkout, focus the gate on the restart claim in the release index example:

```sh
critx-cert assurance-case-check case.json --input examples/assurance-case/inventory.json --gsn G-restart --format text
```

Expect exit `1`. `G-restart` remains undeveloped; `AG-platform` and `M-platform` also refer to the separate platform argument. Closing the restart goal alone would not establish platform support.

For explicit analysis, trace `G-behaviour` and isolate its link to the schema check:

```sh
critx-cert analyze case.json --input examples/assurance-case/inventory.json --reader critx.assurance-case/2 --gsn G-behaviour --format text
critx-cert analyze case.json --input examples/assurance-case/inventory.json --reader critx.assurance-case/2 --gsn L-9 --format json
```

`L-9` leads to `Sn-schema`, which checks conformance. Compare its stated property with `Sn-run` on `L-10`, which checks for the entry itself. Both files match their digests. The goal has structural support, but `G-restart` remains undeveloped elsewhere in the argument. Both commands return the whole examination and exit `1`.

For a [linked set](/cert/reference/#assurance-set), qualify the selector with its owning case ID, even when only one member uses that name. From a delivery containing `set.json` and a `sensor` case with goal `G1`, run:

```sh
critx-cert analyze set.json --input inventory.json --reader critx.assurance-set/1 --gsn sensor:G1 --format json
```

For focused `analyze` over MCP, call `critx_cert_evaluate` with `operation: "analyze"`, the same `entry`, `options.input` and `options.reader`, and the selector string in `options.gsn`. In Rust, set `Selection::gsn` to `Some("sensor:G1".parse()?)`. Inspect `gsn_selection` and `limits.examination.gsn` in `capabilities`.

In the returned `critx.examination/1`, start at `options.gsn.items[selector]`. Follow `dependencies` toward evidence and objections, and `affected` back toward `root`. Both lists visit each ID once, nearest first. Use the links’ `from` and `to` to reconstruct branches. `items` also includes inherited context, assumptions and objections to those inferences. A `challenges` link points **from** the counterargument **to** the disputed element or link, including another challenge. Read `challenge_status` (`open`, `defeating` or `defeated`) separately from the source’s `bindings`.

Compare the declared `status` with `structural_support` and any `gap`. Check `claim_point.confidence`, each Solution’s `evidence` and each citation’s declared and observed digests. Focused analysis retains the local checks and applies the set reader’s dependency checks, including open elements and confidence cycles. External support remains unexamined in a single case. In a set, `reference` names the imported goal; its entire case must be complete.

An invalid structure or unresolved set leaves the selection `unexamined`; inspect `obligations` for the cause. A malformed selector, incompatible reader or exceeded limit returns refusal JSON (exit `2`). Structural support establishes neither truth nor sufficiency.

## Assess the shipped example

Run `assess` from the CERT checkout against the shipped GSN assurance-case fixture:

```sh
critx-cert assess case.json --input examples/assurance-case/inventory.json --policy policy.json --format text
```

Pass the inventory file path to `--input`; `case.json` and `policy.json` are logical keys inside that inventory, and CERT resolves their files relative to the inventory's directory rather than your current working directory.

The four policy criteria report independently:

```text
case-valid [case.json] Pass: artifact_valid : artifact digest and native validation passed
completeness [case.json] Unknown: assurance_case_completeness : a Goal is undeveloped, defeated or not supported down to bound Solutions, or a challenge is open
evidence-binding [case.json] Pass: assurance_case_evidence_binding : every Solution's file is sealed with its stated SHA-256
structure [case.json] Pass: assurance_case_structure : no structural defect in the case
```

`G-restart` is undeveloped, so `completeness` is `Unknown` and CERT exits `1`. Compare the [Isolette alarm argument](/cert/integrations/#isolette), where the missing support concerns the installed system, or [examine CERT’s own case](/cert/product-case/).
