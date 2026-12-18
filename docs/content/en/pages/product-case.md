+++
title = "The CERT assurance case"
description = "Inspect the examiner’s own argument, check the exact files behind its solutions and identify the missing execution evidence."
template = "page.html"
slug = "product-case"
nav = "product-case"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "CERT assurance case"
+++

Assess the examiner against a fault it must detect in your project. For a test report reader, one such fault is crediting two passes for the same target when a different target has no result.

The [original product case](/cert/artifacts/cert-product-case.json) is `assurance-case.json` at the root of the CERT repository. It concerns the examiner itself. The [release index](/cert/examine/) and [alarm case](/cert/integrations/#isolette) are examples of other arguments CERT can read.

## Follow one citation

1. [Explore the case](/cert/artifacts/explore/cert-product-case/). Find `Sn4` and compare its path and SHA-256 with the [synthetic examination](/cert/artifacts/explore/cert-check-targets/). If the digests differ, identify the matching revision before reading the example.
2. Compare the two `AC-1` obligations in the [original fixture](/cert/artifacts/cert-check-targets.json). A cites `report.json`. B has no evidence. Both refer to the same frozen check.
3. In `tests/examination.rs`, find `duplicate_success_cannot_cover_another_required_member_or_changed_inputs`. Inspect what happens to the expected support when the test duplicates A’s row. This is a test specification. To credit its execution, obtain the result for the [selected build and target](/cert/testing/).

## Challenge the expected population

`XPopulation` challenges assumption `A1`. Suppose discovery and the report share a filter that skips B. Every reported result could match, yet the plan could still require B. Compare the planned targets with the discovery records before you use either to judge completeness.

Use the [CERT CLI](/cert/getting-started/) with the case, the cited originals at their recorded keys and an independently retained [inventory](term:inventory). From the inventory directory, follow that objection into the claims that rely on the assumption:

```sh
critx-cert analyze assurance-case.json --input inventory.json --reader critx.assurance-case/2 --gsn A1 --format text
```

Compare `A1` with `G4`. Rejecting two passes for A in place of B helps only if the examiner knows that B is required. Focus changes which relationships you inspect. CERT still examines the whole case without running the tests. Expect exit `1` while required goals remain open. A refusal instead names an input to correct.

## Try it in a checkout

To bind a local copy, use [Workflow’s case commands](https://critx.ai/workflow/assurance-driven-development/#case-commands). Start at the root of a fresh CERT checkout. Review the paths and use a new output file:

```sh
critx-workflow gsn inventory assurance-case.json --output inventory.json
```

Compare the entries with the original case and its five solution files. If a digest differs, recover the matching revision. This inventory describes your copy. It cannot establish that the sender supplied every required file.

Run the [whole-case check](/cert/assurance-cases/#case-check) without selecting an individual claim. Expect exit `1` for the open argument. Use the focused analysis above to investigate the population assumption.

```sh
critx-cert assurance-case-check assurance-case.json --input inventory.json --format text
```

Even when all five files match, `G5` and `G6` still need native observations and an independent evaluation for the intended use. Keep the [technical findings](/cert/integration/) with the case revision before [judging suitability](/cert/assumptions/).
