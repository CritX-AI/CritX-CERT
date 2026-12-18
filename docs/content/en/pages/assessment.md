+++
title = "Choose an assessment policy"
description = "Choose criteria independently and interpret structure, declarations, evidence bindings and completeness on the same release index."
template = "page.html"
slug = "assessment"
nav = "assessment"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Assessment policy"
+++

Use `assess` when you need a result for each criterion you specify. Select the requirements and acceptable evidence independently, then compare the policy’s target keys and checks with that selection. A policy can travel in the same inventory as its subject; compare its bytes with the policy you chose before relying on it.

For a CI job that requires complete support throughout a single argument, use the [whole-case check](/cert/assurance-cases/#case-check). A policy that asks only about structure can pass on an incomplete case.

## Match the question to the criterion

| Question | Check | Limit |
| --- | --- | --- |
| Is the record valid for this reader? | `artifact_valid` | A valid record can declare a gap. |
| Does it declare the expected value? | `binding_field_equals` | A missing pointer differs from JSON `null`. A declaration is not an observation. |
| Is the graph well formed? | `assurance_case_structure` | An undeveloped goal can be structurally valid. |
| Are all cited files present and unchanged? | `assurance_case_evidence_binding` | A digest match does not establish relevance. |
| Does the argument reach bound solutions? | `assurance_case_completeness` | Inspect the [case rules](/cert/assurance-cases/) for open goals and challenges. |

## Apply the selected criteria

1. Compare `examples/assurance-case/policy.json` with the intended criteria. This `critx-cert-policy/1` policy selects case validity, structure, evidence binding and completeness for `case.json`. If another project uses a different key, select its corresponding policy instead.
2. From the checkout root, apply the policy. `--input` names a file; `--policy` names a key in that inventory. Expect exit `1` with `Unknown` completeness. For a refusal, use its location and `next` action to correct the request.

```sh
critx-cert assess case.json --input examples/assurance-case/inventory.json --policy policy.json --format text
```

3. Follow [the open restart goal](/cert/examine/). Read every required row, including any validity obligation outside the chosen criteria. For a test population, use the [discovery preset](/cert/scenarios/#test-against-discovery) instead of treating a field declaration as a result.
