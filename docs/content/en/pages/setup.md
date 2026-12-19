+++
title = "Assess a spacecraft monitor fix"
description = "Trace SAT-R01 from a repeated spacecraft acquisition to the host assertion, the driver model and the missing flight evidence."
template = "page.html"
slug = "setup"
nav = "examples"
parent_url = "/cert/examples/"
parent_title = "System changes"
crumb = "Stale samples"
+++

:::lead
Trace a requirement from the flight record to the test input and assertion. Separate what the monitor demonstrated on the host from what the driver might have done in flight.
:::

In the [spacecraft handoff](/cert/examples/#satellite), the vehicle drifts near eclipse while the primary star tracker reports a steady attitude. Every packet passes its integrity check. The linked originals let you examine the proposed fix without installing a build system.

:::heading level=2 id=scope
Establish the baseline before opening the report
:::

In the [monitor exercise](https://critx.ai/workflow/demo/), `REQ-SAT-1` refers to `SAT-R01`: reject repeated or backward acquisitions even when the packet is intact. The team allocates 50 ms between invocations and a 100 ms age limit. A repeated acquisition can still fall within that limit. Check progress and age separately.

1. Obtain the controlled requirement, counter and reset contract, clock error allowance and intended flight configuration. Check these against the [frozen selection](term:selection), not the file names in the report. An unspecified target leaves the target claim open.
2. Request the original frames, decoder, monitor and driver revisions, build options, test source, input vectors and raw output. For a planned change, include the plan, attempt records and [reviewed originals](/cert/inputs/). Preserve the earlier version of any changed limit.
3. Compare the expected checks with the ones the team selected. Include the fallback transition, recovery after three accepted primary frames and the safe-mode request after 500 ms of continuous hold. A replay check alone cannot establish recovery.

:::heading level=2 id=system
Trace one acquisition through the evidence
:::

:::flow
1. **Telemetry** Between 100 and 300 ms, the transport counter advances from 8102 to 8106. Acquisition 4102 recurs. A valid CRC covers the packet, not the age of its contents.
2. **Host check** At 150 ms in the C test, the primary repeats sequence 3. The monitor selects the secondary. The test constructs that input; it does not replay the flight log.
3. **Driver hypothesis** A model reproduces a poll before a DMA transfer completes. To attribute the flight event to that interleaving, compare descriptor ownership and completion times on the target.
:::

1. Read the [telemetry rows](https://critx.ai/workflow/examples/records/safety-workflows/satellite/telemetry.csv.txt) in acquisition order. If a reset could explain the repeated number, obtain the boot epoch before classifying it as replay.
2. Locate `test_replay_failover_recovery` in the [C assertions](https://critx.ai/workflow/examples/records/safety-workflows/satellite/test_monitor.c.txt). Check the transition against the [monitor source](https://critx.ai/workflow/examples/records/safety-workflows/satellite/monitor.c.txt). If the adapter supplies transport sequence instead, the test input no longer represents that interface.
3. Compare the [host output](https://critx.ai/workflow/examples/records/safety-workflows/evidence/satellite.stdout.txt.txt) with the [driver model](https://critx.ai/workflow/examples/records/safety-workflows/satellite/dma_model.py.txt). Six C groups and one model group passed. None measures flight scheduling, proves the cause of the replay or establishes closed-loop pointing stability during hold.

These are host observations from the example project. CERT can audit their bytes against a supplied [inventory](term:inventory); it cannot infer a test population from console prose. [Open the replay trace](/cert/examples/#host-evidence) to compare the two claims.

:::heading level=2 id=tool
Challenge the evidence tool
:::

`REQ-TOOL-1` concerns a separate ground tool. Change one limit in its [dependency example](https://critx.ai/workflow/examples/records/safety-workflows/shared/fixtures/trace_graph.json.txt) and the [test oracle](https://critx.ai/workflow/examples/records/safety-workflows/shared/tests/test_engine.py.txt) expects the dependent source, architecture, test and result to go stale. Inspect the edges as well: no traversal can find a dependency the model omitted.

A reader that counts names alone could credit a retry in place of a test in another binary. Use this separate fixture to challenge that behavior; it contains no spacecraft logs.

1. [Prepare the report examples](/cert/scenarios/#prepare-the-report-examples) once. Use a fresh directory if you already have results there.
2. From the CERT checkout, compare the original report with discovery. Expect exit `1`. If the result differs, check the selected list, reader and preset.

```sh
critx-cert test suite.xml --input report-inputs/reports/inventory.json --reader nextest-junit --preset required-tests-passed --discovery list.json --format text
```

| Discovered test | Report | Finding |
| --- | --- | --- |
| A: `tests::parse` | Failure and passing retry on unchanged inputs | `divergent`: retain both attempts. |
| B: `tests::parse` | No entry | Coverage fails with `missing_result`. The outcome stays unknown. |

## Return a bounded finding

For `SAT-R01`, cite the monitor revision and host assertion. Record the missing flight observations separately from the demonstrated rejection. [Decide what to request next](/cert/assumptions/) or [examine a saved review](/cert/scenarios/#analyze-a-saved-review) for coverage of the proposed fix.

:::details summary="Apply the same method to an alarm controller"
`examples/scope.md` pairs `REQ-ALARM-1` with `REQ-REPORT-1`. Check the alarm command at both endpoints with both previous states. Then ask whether the reader would catch a missing result. The [Isolette examination](/cert/#first-case) uses a separate saved argument. Its proof covers a dispatch; the [installed alarm path](/cert/integrations/#g5) and clinical response still need observations.
:::
