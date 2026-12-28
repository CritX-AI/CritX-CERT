+++
title = "CritX CERT"
description = "Examine frozen inventories, GSN assurance arguments, ReGen transformations, and test or compliance reports offline without invoking any producer."
template = "page.html"
slug = ""
nav = "overview"
parent_url = ""
parent_title = "CERT"
crumb = "CERT"
assurance = ["critx-cert:G1", "critx-cert:G12", "assurance:DocCert"]
+++

:::lead
A successful build can omit a required test suite or leave a model-checking property unresolved. CritX CERT examines supplied evidence offline and reports open obligations; it does not certify a system or replace human release authority.
:::

For a C++ build, compare the CTest dashboard report with the independently selected discovery list. Then examine the recorded verification steps across the delivery.

```sh
critx-cert test reports/ctest.xml --reader ctest-xml --input delivery/inventory.json --discovery discovery.json
critx-cert verify verification.json --reader critx.verification-recipe/1 --input delivery/inventory.json
```

[CritX Guidelines](https://critx.ai/guidelines/) define verification strengths V1 through V5. [CritX Workflow](https://critx.ai/workflow/) records the selected work and its evidence. [CritX Foundation](https://critx.ai/foundation/) supplies inventory, handoff and recipe contracts. CERT uses those contracts and ReGen’s report readers to examine the original files offline.

For dependable tools, check that the implementation handles both valid and rejected inputs. For safety-critical systems, track the evidence still needed on the target hardware. You can [repeat a selected verification step](/cert/repeat-verification/) on a local copy and retain both examinations.

:::actions primary
- [Set up an offline assessment](/cert/getting-started/)
- [Run the GSN case gate in CI](/cert/assurance-cases/#case-check)
- [Choose a task on the map](/cert/map/)
:::

## Match your question to an examination purpose

- [Audit a transfer](/cert/workflows/#audit) against a retained `critx.inventory/1` or tar archive before reading any report inside the delivery.
- [Reconcile CI test and compliance reports](/cert/workflows/#ci) against independent discovery lists (`critx.test-discovery/1`), Open Test Reporting histories (`otr@1`), source-bound coverage (`critx.coverage-report/1`), SARIF baselines, and CycloneDX SBOMs (`cyclonedx@1.6`).
- [Verify ReGen transformations and deployment reviews](/cert/transformation-receipts/) across ReqIF, Sphinx-Needs, SysML v2, and workload or rollout manifests (`critx.workload-review/2`, `critx.rollout-review/1`).
- [Trace claims and technical reviews](/cert/examine/) across GSN `/2` assurance cases, linked `critx.assurance-set/1` arguments, and witnessed [Review Studio packages](/cert/workflows/#assessor).

Integrate the examiner through [CI scripts and MCP](/cert/integrate/) or [embed the Rust crate](/cert/library/), and check [obligation outcomes vs refusals](/cert/integration/) before acting on an exit code.

## Assess four cyber-physical system changes

Use the [incident reconstructions](/cert/examples/) to compare host results with missing target observations and trace the affected requirements across ReqIF and SysML v2.

:::native-projects engineering=true
:::

## Assess four open-source integrations

Inspect [four pinned open-source handoffs](/cert/integrations/) to check alarm thresholds, counter wrap, control-flow coverage and packet integrity.

:::native-projects integrations=true
:::

:::heading level=2 id=first-case
Check an alarm controller’s software and system evidence
:::

A controller must retain an active alarm when the temperature falls exactly to the upper limit. A Kani proof covers this software transition. The system argument also needs evidence for sensor fault tolerance and clinical response timing.

From the CERT checkout, audit the [alarm controller delivery](/cert/examples/isolette/), apply its receiver policy and trace the two unresolved system goals.

```sh
critx-cert audit examples/isolette-assurance/inventory.json --format text
critx-cert assess case.json --input examples/isolette-assurance/inventory.json --policy policy.json --format text
critx-cert analyze case.json --input examples/isolette-assurance/inventory.json --reader critx.assurance-case/2 --format text
```

The audit matches all twelve originals and exits `0`. Assessment and analysis exit `1`. The [system argument](/cert/integrations/#g5) leaves two goals undeveloped even though the software evidence matches its bindings.

## Inspect the examiner itself

Follow [how CERT isolates views and readers](/cert/architecture/), state [residual gaps and authority boundaries](/cert/assumptions/), or examine [CERT's own GSN `/2` assurance case](/cert/product-case/) and [bounded Kani proof records](/cert/testing/).

CritX CERT is source available under the Sustainable Use License 1.0 (SUL-1.0).
