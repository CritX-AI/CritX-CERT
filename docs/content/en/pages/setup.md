+++
title = "Assess a spacecraft monitor fix"
description = "Walk through a receiving-side handover audit: trace SAT-R01 from repeated spacecraft acquisitions to C assertions, a Python DMA model, and a missing-binary challenge."
template = "page.html"
slug = "setup"
nav = "examples"
parent_url = "/cert/examples/"
parent_title = "Assess system changes"
crumb = "Spacecraft handover audit"
assurance = ["critx-cert:G3", "critx-cert:G4", "critx-cert:G9", "assurance:CrossView"]
+++

:::lead
Trace `SAT-R01` from flight telemetry rows to host test inputs and assertions, then test whether your report verification setup catches an omitted test binary.
:::

In [Time Out of Orbit](/cert/examples/satellite/), a geostationary satellite drifts at eclipse entry while its primary star tracker reports steady attitude across intact transport packets. Use this companion walkthrough alongside the interactive spacecraft workbench to structure an offline handover review and challenge your own report checks.

:::heading level=2 id=scope
Establish the baseline before opening the report
:::

Requirement `SAT-R01` obligates the attitude monitor to reject repeated or backward acquisition counters even when packet CRCs pass. With a 50 ms monitor period and 100 ms freshness ceiling, a repeated acquisition can still appear fresh by transport timestamp alone, so progress and age require distinct checks.

1. Collect the controlled requirement text, acquisition counter and reboot-epoch contract, clock-skew budget, and target flight configuration from your independent [selection](term:selection) rather than reading expected scope out of the producer's report.
2. Obtain the raw telemetry frames, decoder, monitor and driver sources, compiler flags, test vectors, and unedited console or JUnit outputs; for a Workflow handoff, request the frozen plan, attempt views, and [bound originals](/cert/inputs/).
3. Verify that the selected test suite covers failover to the secondary tracker, recovery after three consecutive fresh primary frames (`SAT-R03`), and latched safe-mode escalation at 500 ms (`SAT-R04`).

:::heading level=2 id=system
Trace one acquisition through the evidence
:::

:::flow
1. **Orbital telemetry** Between 100 and 300 ms, transport packet counters advance from 8102 to 8106 while acquisition 4102 repeats; passing CRCs protect transport framing rather than sensor sample age.
2. **Host C assertion** At 150 ms in `test_replay_failover_recovery`, the primary channel repeats synthetic sequence 3 and the monitor switches to Tracker B without replaying the flight CSV.
3. **Modeled DMA schedule** `dma_model.py` reproduces a stale sample when a poll lands before DMA transfer completion, leaving target flight-driver ownership unmeasured.
:::

1. Inspect the [ten telemetry rows](../examples/records/safety-workflows/satellite/telemetry.csv.txt) in capture order; if an unannounced tracker reset could repeat counter values legitimately, require boot-epoch telemetry before classifying the event.
2. Compare `test_replay_failover_recovery` in [test_monitor.c](../examples/records/safety-workflows/satellite/test_monitor.c.txt) against [monitor.c](../examples/records/safety-workflows/satellite/monitor.c.txt); if the flight adapter wires transport sequence numbers into the acquisition parameter, the host unit test bypasses the actual fault interface.
3. Cross-check [satellite.stdout.txt](../examples/records/safety-workflows/evidence/satellite.stdout.txt.txt) against [dma_model.py](../examples/records/safety-workflows/satellite/dma_model.py.txt): six C groups and one Python group pass on the host, while flight ISR scheduling and closed-loop pointing hold remain open.

:::heading level=2 id=tool
Challenge the evidence reader against a missing binary
:::

A report gate that counts test names without joining on suite or binary identity can let a retry in binary `A` mask an omitted binary `B`. Exercise that failure mode directly in the CERT checkout using the disposable report fixture.

1. Unpack the synthetic report originals into a new `report-inputs` directory from the CERT repository root. Expect exit `0`; if `report-inputs` already exists, pick a fresh directory name:

```sh
python3 examples/report-inputs/prepare.py report-inputs
```

2. Reconcile `suite.xml` against the independent `cargo-nextest` discovery manifest (`list.json`). Expect exit `1` with three non-passing rows; on exit `2`, check the `--input` path and `--reader nextest-junit` flags:

```sh
critx-cert test suite.xml --input report-inputs/reports/inventory.json --reader nextest-junit --preset required-tests-passed --discovery list.json --format text
```

| Discovered target | Observed in `suite.xml` | CERT obligation finding |
| --- | --- | --- |
| `["A", "tests::parse"]` | Failure followed by passing retry on identical inputs | `test-member` `Fail: divergent`; both attempts stay visible. |
| `["B", "tests::parse"]` | Omitted completely from JUnit output | `test-coverage` `Fail: missing_result`; `test-member` `Unknown: missing_member`. |

## Return a bounded handover finding

Credit `SAT-R01` replay failover only on the exercised host monitor revision, and list missing flight-driver ISR traces and closed-loop hold evidence as explicit open obligations. Next, [state the decision boundary](/cert/assumptions/) or [analyze a saved code review](/cert/scenarios/#analyze-a-saved-review) for the proposed fix.

:::details summary="Parallel boundary pattern in the Isolette alarm controller"
`examples/scope.md` pairs `REQ-ALARM-1` (retaining the active alarm at both temperature endpoints) with `REQ-REPORT-1` (detecting omitted test cases). In the [Isolette workbench](/cert/examples/isolette/), a formal proof closes single-dispatch alarm logic while [installed sensor and clinical response goals](/cert/integrations/#g5) hold system release.
:::
