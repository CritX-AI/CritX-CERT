+++
title = "CritX CERT"
description = "Examine frozen inventories, GSN assurance arguments, ReGen transformations, and test or compliance reports offline without invoking any producer."
template = "page.html"
slug = ""
nav = "overview"
parent_url = ""
parent_title = "CERT"
crumb = "CERT"
+++

:::lead
CritX CERT lets CI pipelines, receiving integrators, and independent assessors verify original evidence bundles offline. You compare delivered bytes against independently chosen baselines, policies, and test populations without running compilers, test harnesses, or producer workspaces.
:::

Inside the White Rabbit lifecycle, each tool holds one distinct responsibility:

- **[CritX Foundation](https://critx.ai/foundation/) ([source](https://github.com/CritX-AI/critx-foundation)) and Guidelines** define the suite's core values and assurance-driven design philosophy, fix normative rules and risk floors (`policy_sha256`), and provide `critx-wire` byte-binding manifests ([`critx.inventory/1`](term:inventory)), bounded parsers, and `critx-protocol` lifecycle and handoff schemas (`critx.add-bundle/1`).
- **ReGen 2.2** executes deterministic two-way conversions and multi-hop chains across documents, requirements, and ten deployment or configuration formats, emitting typed metrics, element traces, round-trip verdicts, and static rollout projections.
- **CritX Workflow 0.2** synthesizes `critx-cert-policy/1` bundles (`critx-workflow add policy`), provisions runner and verification infrastructure (`critx-workflow infra`), runs pinned checks (`critx-runners`), dispatches isolated cross-family reviews (`critx-workflow delegate`), captures Review Studio judgments, and packages `critx-workflow handoff` bundles.
- **CritX CERT 0.3** examines those frozen originals completely offline; it flags skipped test suites, altered bytes, unresolved SARIF or SBOM gaps, blocked workload dispositions, and undeveloped GSN goals without executing ReGen, Workflow, or any target runner.

:::actions primary
- [Set up an offline assessment](/cert/getting-started/)
- [Run the GSN case gate in CI](/cert/assurance-cases/#case-check)
:::

## Match your question to an examination purpose

- [Audit a transfer](/cert/workflows/#audit) against a retained `critx.inventory/1` or tar archive before reading any report inside the delivery.
- [Reconcile CI test and compliance reports](/cert/workflows/#ci) against independent discovery lists (`critx.test-discovery/1`), Open Test Reporting histories (`otr@1`), source-bound coverage (`critx.coverage-report/1`), SARIF baselines, and CycloneDX SBOMs (`cyclonedx@1.6`).
- [Verify ReGen transformations and deployment reviews](/cert/transformation-receipts/) across ReqIF, Sphinx-Needs, SysML v2, and workload or rollout manifests (`critx.workload-review/2`, `critx.rollout-review/1`).
- [Trace claims and technical reviews](/cert/examine/) across GSN `/2` assurance cases, linked `critx.assurance-set/1` arguments, and witnessed [Review Studio packages](/cert/workflows/#assessor).

Integrate the examiner through [CI scripts and MCP](/cert/integrate/) or [embed the Rust crate](/cert/library/), and check [obligation outcomes vs refusals](/cert/integration/) before acting on an exit code.

## Assess four cyber-physical system changes

Step through [four interactive incident reconstructions](/cert/examples/): exercise each fault or telemetry slider, trace requirements across ReqIF and SysML v2, and identify which target or site observations remain open under `critx-cert`.

:::native-projects engineering=true
:::

## Assess four open-source integrations

Inspect [four pinned open-source handoffs](/cert/integrations/) from the receiving side: test the [Isolette alarm boundary](/cert/examples/isolette/), trace a [NASA cFS counter wrap](/cert/examples/cfs-monitor/), audit an [early return in NASA F Prime Health](/cert/examples/fprime-health/), and verify a [45-occurrence Eclipse S-CORE wire packet](/cert/examples/score-delivery/).

:::native-projects integrations=true
:::

:::heading level=2 id=first-case
Quickstart: expose two undeveloped goals in an alarm argument
:::

In the [Isolette thermostat workbench](/cert/examples/isolette/), a formal Kani proof verifies that cooling onto the 102 °F upper limit retains an active alarm. With the [CERT CLI](/cert/getting-started/) on your `PATH`, examine the shipped bundle from the CERT repository root.

1. Audit the twelve files listed in `examples/isolette-assurance/inventory.json`. Expect exit `0` and twelve `bytes` `Pass: matched` rows; if any file fails with `missing_body` or `binding_mismatch`, restore the pinned original before evaluating claims.

```sh
critx-cert audit examples/isolette-assurance/inventory.json --format text
```

2. Evaluate the receiver's four-criterion policy against `case.json`. Expect exit `1`: `case-valid`, `structure`, and `evidence-binding` pass, while `completeness` reports `Unknown`; if CERT exits `2`, follow the JSON refusal's `next` remedy.

```sh
critx-cert assess case.json --input examples/isolette-assurance/inventory.json --policy policy.json --format text
```

3. Analyze the GSN `/2` graph to locate every unsupported goal. Expect exit `1` with `G5` and `G6` reported as `undeveloped` and root goal `G1` marked `support_beneath_incomplete`; compare your output against [`analyze.json`](/cert/artifacts/isolette-analysis.json) if the rows differ.

```sh
critx-cert analyze case.json --input examples/isolette-assurance/inventory.json --reader critx.assurance-case/2 --format text
```

Software proofs and regression tests establish the local alarm command; [installed sensor fault tolerance and clinical response timing](/cert/integrations/#g5) remain open engineering obligations.

## Inspect the examiner itself

Follow [how CERT isolates views and readers](/cert/architecture/), state [residual gaps and authority boundaries](/cert/assumptions/), or examine [CERT's own GSN `/2` assurance case](/cert/product-case/) and [bounded Kani proof records](/cert/testing/).
