+++
title = "Check a claim against the evidence"
description = "Select a comparison, trace the supporting records and identify what a passing check leaves open."
template = "page.html"
slug = "examine"
nav = "examine"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Bind and examine evidence"
+++

State the behavior, conditions and revision the claim covers. Identify an observation that would distinguish the claimed behavior from a plausible failure. Use that distinction to choose the records you request.

## Separate file checks from claim checks

| To establish | Use | Inspect |
| --- | --- | --- |
| The originals match the transfer record | `audit` | Length and digest for every expected key |
| A record meets its format rules | `report` | Native validation for the selected version |
| A criterion holds for those originals | `assess` | The [policy](/cert/assessment/), each criterion and its target |
| A single argument is complete | [Whole-case check](/cert/assurance-cases/#case-check) | All required obligations, including dependencies outside the focused branch |

Follow a goal to the stated property of each supporting check. Read the actual assertion or observation, including its inputs and limits. If the check could pass while the claim is false, describe that gap separately from any observed failure.

## Example: compare interrupted and uninterrupted builds

The release index case claims that an interrupted build resumes to an identical index. To test that claim, compare outputs from the same inputs with and without interruption. First establish which parts of that comparison the delivery contains.

Use the [CLI](/cert/getting-started/) from the checkout root. The [inventory](term:inventory) names the files and their expected byte lengths and SHA-256 digests. The directory containing it supplies the root for those keys.

1. Compare every listed original. Expect four matches. Restore any missing file or investigate a changed digest before reading the claims.

```sh
critx-cert audit examples/assurance-case/inventory.json --format text
```

2. Read the case as `critx.assurance-case/2`. Expect exit `0` for the supplied graph. If the reader rejects the record, check which version the sender used. Changing a version field would change the original.

```sh
critx-cert report case.json --input examples/assurance-case/inventory.json --reader critx.assurance-case/2 --format text
```

3. Apply the policy. Expect exit `1` for the incomplete argument. If CERT refuses the request, check that `policy.json` is a key in this inventory, not a path relative to the shell.

```sh
critx-cert assess case.json --input examples/assurance-case/inventory.json --policy policy.json --format text
```

## Follow the open obligation

4. Focus on `G-restart` in the Goal Structuring Notation (GSN) argument. Follow its parents through `S-aspects` to `G-fit`. Expect exit `1` and reason `undeveloped`. If a solution is unbound instead, compare its path and digest with the retained original.

```sh
critx-cert analyze case.json --input examples/assurance-case/inventory.json --reader critx.assurance-case/2 --gsn G-restart --format text
```

The supplied records describe an index build and a schema check. Neither records a restart. Ask for both outputs on identical inputs, the interruption point and the recovery record. The analysis also identifies the separate platform dependency. Keep both gaps with this revision and [report the limits of the finding](/cert/assumptions/).

For a different question, [choose a purpose](/cert/workflows/). To compare revisions, [separate the input views](/cert/inputs/) before checking relationships. A baseline key must resolve to the original baseline bytes even if the delivery contains the same key.
