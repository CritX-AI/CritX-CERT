+++
title = "CritX CERT"
description = "Plan an assessment or examine an existing collection. Audit original files, check an assurance case in CI and report gaps in verification and validation."
template = "page.html"
slug = ""
nav = "overview"
parent_url = ""
parent_title = "CERT"
crumb = "CERT"
+++

:::lead
CritX CERT checks the claims made about a system change against the original files and the evidence you require.
:::

For a new project, define the required tests, target configurations and review scope before the first run. For an existing project, start with the requirements and records you already hold. In either case, keep your expectations independent of the report you examine.

:::actions primary
- [Set up an assessment](/cert/getting-started/)
- [Check an assurance case](/cert/assurance-cases/#case-check)
:::

## Choose the finding you need

- [Audit a delivery](/cert/workflows/#audit) against the retained inventory. A match identifies the bytes, even if a report omits an entire suite.
- [Check CI coverage](/cert/workflows/#ci) against the selected tests and keep retries distinct from missing results.
- [Assess a claim](/cert/examine/) by tracing it to the revision, operating conditions and observations it needs. [Check review coverage](/cert/workflows/#assessor) against the same baseline.

[CritX Workflow](https://critx.ai/workflow/) helps developers plan, implement and record checks. CERT reads the originals independently, without a Workflow session or producer rerun. [Run it in CI or over MCP](/cert/integrate/) or [embed the Rust library](/cert/library/).

## Assess a system change

Compare [four system changes](/cert/examples/). Follow each requirement to the test input, the assertion and the result. Identify which claims still depend on the target hardware or its operating conditions.

:::native-projects engineering=true
:::

## Examine open-source integrations

[Examine the open-source examples](/cert/integrations/) from the receiving side. Check a [cFS counter rollover](/cert/integrations/#cfs-monitor), a [passing F Prime test](/cert/integrations/#fprime-health), an [Isolette alarm threshold](/cert/integrations/#isolette) or a [supplier’s default in an S-CORE exchange](/cert/integrations/#score).

:::native-projects integrations=true
:::

:::heading level=2 id=first-case
Trace the gap in an incubator alarm case
:::

An incubator alarm must stay on when the temperature returns to the upper limit. With the [CERT CLI](/cert/getting-started/), examine the saved Isolette argument from the checkout root.

1. Audit the [inventory](term:inventory). Expect exit `0` and twelve matching files. For a missing or changed file, recover the original before interpreting the case.

```sh
critx-cert audit examples/isolette-assurance/inventory.json --format text
```

2. Apply the assessment policy. Expect exit `1`: structure and evidence binding pass, but completeness is `Unknown`. If CERT refuses the request (exit `2`), follow its `next` action.

```sh
critx-cert assess case.json --input examples/isolette-assurance/inventory.json --policy policy.json --format text
```

3. Find the unsupported goals. Expect exit `1` with G5 and G6 undeveloped and their parent G1 unsupported. If the goals differ, compare your case with the [original case](/cert/artifacts/isolette-case.json).

```sh
critx-cert analyze case.json --input examples/isolette-assurance/inventory.json --reader critx.assurance-case/2 --format text
```

The proof covers an alarm command. Whether the warning reaches a caregiver in time depends on [two assumptions](/cert/integrations/#g5). Neither the command nor its proof settles that question.

## Report the remaining gaps

For a [release candidate](/cert/workflows/#release), identify the target configuration and the observation each open claim needs. After an [interrupted campaign](/cert/workflows/#durable), check which attempt produced each result. [Report the limits of the finding](/cert/assumptions/) separately from the decision to act.

## Check the examiner

[Follow the inputs through CERT](/cert/architecture/) or inspect [CERT’s own assurance case](/cert/product-case/). For a pipeline, compare the [required findings](/cert/integration/) before relying on an exit code.
