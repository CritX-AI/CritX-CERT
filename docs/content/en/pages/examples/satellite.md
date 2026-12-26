+++
title = "Time Out of Orbit"
description = "Four months into service, a satellite loses pointing accuracy at eclipse entry. Packet counters advance and every CRC passes, yet acquisition 4102 repeats. Separate demonstrated replay rejection on the host from an unverified flight-driver hypothesis."
template = "page.html"
slug = "examples/satellite"
nav = "examples"
parent_title = "Assess system changes"
parent_url = "/cert/examples/"
flagship = "satellite"
figure = "Two star trackers observe the sky while the satellite maintains its link to Earth."
assurance = ["critx-cert:G4", "critx-cert:G12", "critx-cert:G20", "assurance:DocCert"]
+++

## Separate packet integrity from acquisition freshness

Step the telemetry slider above across packets 8103 through 8106. Every transport packet arrives on schedule with a valid CRC, yet Tracker A repeats acquisition 4102 at 2 millidegrees while Tracker B advances from 5 to 14 millidegrees. Resetting the primary tracker before preserving the stream would erase the observations needed to distinguish an optical fault from a stale buffer.

In the [ten telemetry samples](../records/safety-workflows/satellite/telemetry.csv.txt), transport sequence numbers advance independently of sensor capture. Requirement `SAT-R01` obligates the [attitude monitor](../records/safety-workflows/satellite/monitor.c.txt) to reject repeated or backward acquisition counters even when transport checksums pass. `SAT-R03` requires three consecutive valid primary acquisitions before restoring primary control, and `SAT-R04` latches a safe-mode request if neither tracker qualifies within 500 ms of inertial hold.

:::project-note kind=measurement
**Recorded host observations.** The [host test output](../records/safety-workflows/evidence/satellite.stdout.txt.txt) and [execution manifest](../records/safety-workflows/evidence/manifest.json.txt) record six passing C groups in [test_monitor.c](../records/safety-workflows/satellite/test_monitor.c.txt) and one passing Python group in [dma_model.py](../records/safety-workflows/satellite/dma_model.py.txt). `test_replay_failover_recovery` exercises synthetic sequence 3 rather than telemetry acquisition 4102; no flight driver binary, target interrupt trace, or closed-loop pointing measurement appears in the [mission dossier](../records/safety-workflows/satellite/scenario.md.txt).
:::

:::details summary="Why the Python DMA simulation does not diagnose the flight incident"
In the [executable Python DMA model](../records/safety-workflows/satellite/dma_model.py.txt), polling a descriptor ring between a transfer request and completion exposes the previous frame (`SAT-R09`). Enforcing explicit descriptor ownership eliminates that schedule in the simulation. That test demonstrates one plausible replay mechanism; attributing the orbital anomaly to a descriptor race still requires flight-driver source code, reset-epoch records, clock-skew bounds, and time-correlated ISR and DMA completion traces against the [proposed ECSS baseline](../records/safety-workflows/satellite/sources.json.txt).
:::

## What host evidence establishes vs what CERT leaves open

When an assessor evaluates this handoff offline, passing host assertions support the monitor's local state machine while leaving flight causation and closed-loop pointing open. Inspect the boundary between supported software goals and undeveloped target goals in the argument below.

```regen-diagram
{
  "format": "regen.diagram/1",
  "id": "satellite-cert-assessment",
  "title": "Spacecraft handover argument under offline assessment",
  "description": "Host C and Python checks support G2 and G3; target driver ownership and pointing margin remain undeveloped.",
  "root": "case",
  "views": [
    {
      "id": "case",
      "title": "Monitor mitigation vs flight diagnosis",
      "description": "Follow S1 to see why six C groups and one Python model leave G1 incomplete.",
      "size": "fit",
      "layout": {"kind": "assurance_case"},
      "nodes": [
        {"id": "G1", "label": "Approve flight monitor patch", "data": {"kind": "goal", "statement": "The attitude monitor patch safely mitigates stale star-tracker acquisitions on the flight spacecraft during eclipse entry.", "status": "in_progress", "undeveloped": false}},
        {"id": "S1", "label": "Separate monitor logic from flight path", "data": {"kind": "strategy", "statement": "Argue host replay rejection, plausible driver cause, target ISR descriptor ownership, and closed-loop hold stability separately."}},
        {"id": "G2", "label": "Host replay failover", "data": {"kind": "goal", "statement": "The C monitor rejects repeated acquisitions, requires three fresh frames to recover, and latches safe mode at 500 ms (SAT-R01, SAT-R03, SAT-R04).", "status": "supported", "undeveloped": false}},
        {"id": "Sn1", "label": "C monitor suite", "data": {"kind": "solution", "statement": "Six host C test groups passed, including test_replay_failover_recovery and test_wrap_and_latched_safe.", "status": "supported", "evidence": {"path": "safety-workflows/evidence/satellite.stdout.txt", "sha256": "714a4f3e5a546d0c66f35f2b74fb9f88f364bb21af9a9c2801b95859bab0ef02", "kind": "test"}}},
        {"id": "G3", "label": "Modeled DMA race", "data": {"kind": "goal", "statement": "An interleaved poll before DMA completion reproduces a stale acquisition with a valid CRC in the host model (SAT-R09).", "status": "supported", "undeveloped": false}},
        {"id": "Sn2", "label": "Python DMA model", "data": {"kind": "solution", "statement": "test_descriptor_interleaving passed in dma_model.py.", "status": "supported", "evidence": {"path": "safety-workflows/satellite/dma_model.py", "sha256": "c138bfe85eca5d2fd7deee82c55cde4592fb1dc19c536f9e275896d908aa3711", "kind": "analysis"}}},
        {"id": "G4", "label": "Flight driver ownership", "data": {"kind": "goal", "statement": "The flight tracker driver and ISR schedule prevent stale descriptor reads or expose them within the 100 ms age budget.", "status": "planned", "undeveloped": true}},
        {"id": "G5", "label": "Closed-loop hold margin", "data": {"kind": "goal", "statement": "Inertial gyro hold preserves pointing within eclipse disturbance bounds across the 500 ms failover window.", "status": "planned", "undeveloped": true}}
      ],
      "edges": [
        {"id": "L1", "from": "G1", "to": "S1", "relation": "supported_by"},
        {"id": "L2", "from": "S1", "to": "G2", "relation": "supported_by"},
        {"id": "L3", "from": "G2", "to": "Sn1", "relation": "supported_by"},
        {"id": "L4", "from": "S1", "to": "G3", "relation": "supported_by"},
        {"id": "L5", "from": "G3", "to": "Sn2", "relation": "supported_by"},
        {"id": "L6", "from": "S1", "to": "G4", "relation": "supported_by"},
        {"id": "L7", "from": "S1", "to": "G5", "relation": "supported_by"}
      ]
    }
  ]
}
```

## How the White Rabbit suite connects on this handoff

**Guidelines** fixes a `severe` risk floor and requires independent plan criticism and delivery review before flight activation. **Foundation** binds telemetry frames, C monitor sources, and host outputs into a flat [`critx.inventory/1`](term:inventory) manifest so no post-run edit can alter the examined bytes undetected.

**ReGen** transforms `SAT-R01` through `SAT-R09` across ReqIF, SysML v2, and Sphinx-Needs while recording exact value carriage and format exclusions in `regen.transformation-metrics/2` and `regen.element-trace/2`. **Workflow** provisions the verification runners, records the pinned C and Python check attempts, and uses `gsn challenge` to question whether the flight driver shares the modeled DMA race.

**CERT** examines the delivered inventory, requirement trace plan, and GSN `/2` case completely offline without invoking a C compiler, Python interpreter, or flight simulator. Passing host rows remain credited to `G2` and `G3`, while undeveloped flight goals `G4` and `G5` keep uplink activation blocked.

## Examine the spacecraft handoff offline with CERT

Run these checks from a staged delivery directory containing `inventory.json`, `trace.json`, and `case.json` (or walk through the [disposable ground-tool fixture](/cert/setup/#tool) in a CERT checkout).

1. Verify every delivered byte binding against the retained transfer inventory. Expect exit `0` with `bytes` `Pass: matched` rows for the telemetry log, monitor source, and reports; if CERT reports `missing_body` or `binding_mismatch` (exit `1`), recover the exact revision before reading test outcomes.

```sh
critx-cert audit inventory.json --format text
```

2. Reconcile recorded requirement-to-test links against the independent requirement set. Expect exit `1` when flight-driver or target-timing requirements lack recorded target passes; if a link fails with `inferred_link_unverified`, replace prefix-matched guesses with reviewed correspondences in `trace.json`.

```sh
critx-cert verify trace.json --reader critx.trace-plan/1 --input inventory.json --format text
```

3. Run the strict whole-case gate focused on the flight-driver goal `G4`. Expect exit `1` with `unsupported-goal` rows for `G4` (`undeveloped`), `G5` (`undeveloped`), and `G1` (`support_beneath_incomplete`); on exit `2`, inspect the refusal `code`, `pointer`, and `next` field to fix a malformed path or missing inventory entry.

```sh
critx-cert assurance-case-check case.json --input inventory.json --gsn G4 --format text
```

:::project-note kind=judgment
**Assessor disposition: hold uplink activation.** Credit `SAT-R01`, `SAT-R03`, and `SAT-R04` on the host monitor inputs, and request target ISR/DMA traces, tracker reset-epoch contracts, and hardware-in-the-loop hold trials before approving flight upload. Compare the [step-by-step handover audit](/cert/setup/#system).
:::

## Trace `SAT-R01` across ReqIF, SysML v2, and Sphinx-Needs

Select **Model** below to compare the incoming ReqIF specification with its SysML v2 projection, or switch to the Sphinx-Needs export to inspect preserved requirement identifiers and loss boundaries.

:::project-chain id=satellite
:::
