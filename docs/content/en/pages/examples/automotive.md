+++
title = "The Minority Retort"
description = "During an update rehearsal, a motorway driving supervisor receives two authenticated trajectories that disagree about the road. Trace capture-age limits, latched survivor transitions, and the unmeasured authentication-queue assumption."
template = "page.html"
slug = "examples/automotive"
nav = "examples"
parent_title = "Assess system changes"
parent_url = "/cert/examples/"
flagship = "automotive"
figure = "A primary planner and a fallback channel describe the same moving traffic to the supervisor."
assurance = ["critx-cert:G3", "critx-cert:G20", "assurance:DocCert"]
+++

## Separate capture age from transport freshness

Trigger **Lose B** and **Restore B** in the planner instrument above: the minimum-risk maneuver on Planner A stays latched even after Planner B returns. Now select **Age A to 90 ms** and compare that emergency request against a fresh run where you age Planner A first. An identical 90 ms trajectory reaches the supervisor in two distinct hazard states depending on which channel failed first.

Gateway middleware refreshes transport timestamps every 10 ms, concealing sensor capture latency behind valid message authentication codes. Requirement `AUTO-SW-002` obligates the [arbitration supervisor](../records/safety-workflows/automotive/supervisor.c.txt) to accept a 30 ms capture age and reject 31 ms without advancing its replay counter. Under `AUTO-SW-006` and `AUTO-SW-007`, losing one channel latches a minimum-risk maneuver on the qualified survivor, and losing that survivor triggers an immediate emergency-stop request.

:::project-note kind=measurement
**Recorded host observations.** The [recorded run](../records/safety-workflows/evidence/automotive.stdout.txt.txt) passed all eight host groups in [test_supervisor.c](../records/safety-workflows/automotive/test_supervisor.c.txt), including `freshness_boundary`, `fallback_loss_with_good_primary`, and a sweep of 1,024 fault histories. The [integration contracts](../records/safety-workflows/automotive/integration_contracts.json.txt) assume a 3 ms hardware-security-module queue bound (`HSM-SM-02`), which the host suite never measures.
:::

:::details summary="How a shared authentication queue consumes the 100 ms fault-tolerant interval"
The [motorway scenario](../records/safety-workflows/automotive/scenario.md.txt) allocates 30 ms to sensor capture age, 10 ms to polling, 10 ms to arbitration, and 30 ms to actuator response, leaving 20 ms of margin inside a 100 ms fault-tolerant time interval. If background over-the-air update verification stalls a shared authentication queue by 21 ms, both planners breach the deadline together despite passing cryptographic verification. The [standards register](../records/safety-workflows/automotive/sources.json.txt) separates malfunction (ISO 26262), functional insufficiency (ISO 21448), cybersecurity (ISO/SAE 21434), and software update engineering (ISO 24089).
:::

## What host evidence establishes vs what CERT leaves open

Exhaustive host transition sweeps establish deterministic state-machine transitions for supplied timestamps; they provide zero evidence that the two channels fail independently or meet the 3 ms authentication queue budget on target ECUs.

```regen-diagram
{
  "format": "regen.diagram/1",
  "id": "automotive-cert-assessment",
  "title": "Motorway supervisor argument under offline assessment",
  "description": "Host C sweeps support G2 and G3; target HSM queue latency and channel independence remain open.",
  "root": "case",
  "views": [
    {
      "id": "case",
      "title": "State-machine sweeps vs target timing",
      "description": "Inspect G4 and G5 to see why 1,024 passing host histories cannot release the update.",
      "size": "fit",
      "layout": {"kind": "assurance_case"},
      "nodes": [
        {"id": "G1", "label": "Release supervisor update", "data": {"kind": "goal", "statement": "The motorway arbitration update preserves trajectory freshness and bounded fallback transitions within the 100 ms fault-tolerant interval.", "status": "in_progress", "undeveloped": false}},
        {"id": "S1", "label": "Combine logic, timing, independence", "data": {"kind": "strategy", "statement": "Verify capture-age and latch rules on the host, measure HSM verification latency under update load on target hardware, and confirm common-cause channel separation."}},
        {"id": "G2", "label": "30 ms capture-age gate", "data": {"kind": "goal", "statement": "The supervisor accepts 30 ms capture age and rejects 31 ms without advancing replay state (AUTO-SW-002).", "status": "supported", "undeveloped": false}},
        {"id": "Sn1", "label": "Boundary host test", "data": {"kind": "solution", "statement": "freshness_boundary passed in test_supervisor.c.", "status": "supported", "evidence": {"path": "safety-workflows/automotive/test_supervisor.c", "sha256": "c887e59ca1f2c16489350cf76821e6820726f3253c2dda0a2a4891bd73e6dcad", "kind": "test"}}},
        {"id": "G3", "label": "Latched survivor transitions", "data": {"kind": "goal", "statement": "Channel loss latches a minimum-risk maneuver on the survivor and escalates to emergency stop on second loss (AUTO-SW-006, AUTO-SW-007).", "status": "supported", "undeveloped": false}},
        {"id": "Sn2", "label": "1,024-history sweep", "data": {"kind": "solution", "statement": "Eight host test groups passed across 1,024 injected fault histories.", "status": "supported", "evidence": {"path": "safety-workflows/evidence/automotive.stdout.txt", "sha256": "4139447058dd032a1aa49085527606d21c612c693e030b7b091b450ce083872c", "kind": "test"}}},
        {"id": "G4", "label": "HSM queue <= 3 ms under load", "data": {"kind": "goal", "statement": "Authentication verification completes within 3 ms under concurrent update traffic on target gateway hardware (HSM-SM-02).", "status": "planned", "undeveloped": true}},
        {"id": "G5", "label": "Channel resource independence", "data": {"kind": "goal", "statement": "Primary and fallback paths do not share a blocking authentication queue, clock source, or power rail.", "status": "planned", "undeveloped": true}}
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

**Guidelines** establishes a `severe` risk floor (`policy_sha256`) across safety and cybersecurity boundaries and requires witnessed independent review. **Foundation** binds the supplier's [`integration_contracts.json`](../records/safety-workflows/automotive/integration_contracts.json.txt), C supervisor sources, test discovery manifest, and saved review records in `critx.inventory/1`.

**ReGen** exchanges `AUTO-SW-002` through `AUTO-SW-007` across incoming supplier ReqIF, Sphinx-Needs, and SysML v2 while auditing whether replay-state clauses survive every hop. **Workflow** sets up the verification runners, dispatches an isolated cross-family critic via `critx-workflow delegate`, and binds human Review Studio judgments to exact C source revisions.

**CERT** reconciles the expected target-timing discovery population against JUnit results and verifies delegated review pins offline without invoking a compiler, HIL rig, or review session. Missing HIL queue measurements remain explicit `Unknown` and `Fail` obligations rather than silent omissions.

## Examine the motorway handoff offline with CERT

Run these steps against a staged supplier delivery containing `inventory.json`, `discovery.json` (enumerating both host supervisor tests and target HIL queue benchmarks), `timing.xml`, and `review.json`.

1. Audit the flat delivery inventory to verify that contracts, C sources, and reports match their transfer digests. Expect exit `0`; if any entry fails with `binding_mismatch`, restore the exact baseline or delivery file before comparing results.

```sh
critx-cert audit inventory.json --format text
```

2. Reconcile observed JUnit results against the independent `critx.test-discovery/1` manifest. Expect exit `1` with `suite_not_listed:unavailable` or `missing_result` for the unexecuted target `HSM-SM-02` queue benchmark even though all eight host groups pass; if exit `2` occurs, check that `discovery.json` lists unique suite and case pairs.

```sh
critx-cert test timing.xml --reader junit --preset required-tests-passed --discovery discovery.json --input inventory.json --format text
```

3. Analyze the saved review against independently chosen review units covering `supervisor.c` and `integration_contracts.json`. Expect exit `1` if any required contract unit lacks a current judgment or open blockers remain; attach [dispatch host pins](/cert/reference/#examine-a-delegated-review) when independent-route credit is required.

```sh
critx-cert analyze review.json --input inventory.json --requirements requirements.json --format text
```

:::project-note kind=judgment
**Assessor disposition: keep update in controlled integration.** Host state-machine tests verify replay and survivor latching on supplied timestamps; release promotion waits on target gateway queue measurements under update load and verified common-cause independence.
:::

## Trace `AUTO-SW-002` across the supplier ReqIF exchange

Follow `AUTO-SW-002` from the incoming ReqIF specification into Sphinx-Needs, the supplier response, and SysML v2 below, confirming that capture-age rejection continues to preserve replay state at every hop.

:::project-chain id=automotive
:::
