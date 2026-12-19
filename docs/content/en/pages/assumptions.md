+++
title = "Report what remains open"
description = "Write a finding against the examined revision, identify counterevidence and separate technical support from the decision to act."
template = "page.html"
slug = "assumptions"
nav = "assumptions"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Decision boundary"
+++

Report the narrowest conclusion the originals support. Cite the requirement, revision, target and [examination](/cert/integration/). State which observation supports the conclusion and which assumption connects it to the intended use.

Separate a contradiction from an absence of evidence. A failed assertion is counterevidence on those inputs. An omitted test leaves its result unknown. Name the missing observation and the claims that depend on it. If the team supplies a new run, preserve the earlier finding and reassess the affected claims against the new revision.

## Example: report a spacecraft handover

The [monitor test](/cert/setup/#system) rejects a repeated acquisition. The flight team needs to establish that the spacecraft keeps pointing during handover.

1. Cite the requirement and exact originals. For `SAT-R01`, identify the adapter and monitor revision, the host test input and the observed transition to the secondary tracker. Include the [canonical examination](/cert/integration/) for any bindings you checked.
2. State the counterevidence. The test repeats sequence 3, not acquisition 4102 from telemetry. The descriptor model reproduces a possible cause. Neither establishes that the flight driver followed that schedule.
3. Identify the observation that would change the judgment. Request time-correlated acquisition and driver traces with reset epochs and clock uncertainty, plus a closed-loop hold and handover test on the intended configuration.

## Make the engineering judgment explicit

In [Time Out of Orbit](/cert/examples/#satellite), the team keeps activation on hold. The host result supports replay rejection for the exercised inputs. Target timing, stability and recovery remain open. A passing run after a limit change would apply to the new inputs; it would not rewrite the earlier observation.

For a safety-related tool, ask what defect the tool could conceal. If discovery and reporting both drop a binary, even perfect agreement misses the omission. Compare the selected population against the independent plan and inspect [CERT’s own evidence](/cert/product-case/) for the reader in use.

## Keep authority separate from technical findings

CERT reports technical findings. A digest identifies bytes without authenticating the sender. The assessor judges whether the evidence is relevant and sufficient for the intended use. The responsible people retain [Domain Acceptance](term:domain-acceptance) and [release authorization](term:release-authorization) as separate decisions. No examination certifies a system, activates a patch or grants permission to publish.

:::details summary="Operating assumptions"
Use a trusted machine, account, filesystem and pinned tools. Examine a stable handoff. If you extract originals from a checkout, trust the Git installation and keep one writer per working tree. Distributed observations depend on the enrolled runner and selected environment. Treat supplied records as bounded data: they cannot install a reader, select an executable or lower the policy you chose. See the [CritX guidelines](https://critx.ai/guidelines/).
:::
