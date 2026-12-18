+++
title = "Explore the evidence"
description = "Inspect the original case, policy, packet and examination records alongside their SHA-256 digests."
template = "page.html"
slug = "explore"
nav = "explore"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Evidence"
+++

Select a record to see its source path and SHA-256 digest. Use **Explore every field** to locate the goal, file or obligation a finding cites. Use **Download exact source** for byte comparisons; copying the displayed fields can change the encoding.

Follow the [Isolette alarm](/cert/integrations/#isolette) from a goal to a regression result, or compare the baseline and delivery in the [supplier exchange](/cert/integrations/#score).

:::artifacts family=cert
:::

## Inspect an original

In the CERT checkout, [compare the release index files](/cert/examine/) under `examples/assurance-case/`. The inventory binds the case, policy and two evidence files. All four match in `audit`, while `assess` reports `Unknown` for completeness. [Focus on the open goal](/cert/assurance-cases/#case-check) to see which claim depends on it.
