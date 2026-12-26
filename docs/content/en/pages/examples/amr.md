+++
title = "A Maze of Shifting Floors"
description = "A factory tote robot keeps its route after a floor-cleaning change and an overdue brake inspection. Eighteen Python host tests pass, yet physical stopping distance on the treated surface remains unmeasured."
template = "page.html"
slug = "examples/amr"
nav = "examples"
parent_title = "Assess system changes"
parent_url = "/cert/examples/"
flagship = "amr"
figure = "A tote robot follows a marked factory lane between a transfer cell and a service dock."
assurance = ["critx-cert:G12", "critx-cert:G20", "assurance:DocCert"]
+++

## Separate speed-envelope arithmetic from physical traction

Lower the **Requested** speed slider above to 0 mm/s while **Measured** speed remains at 1,000 mm/s: required clearance stays at 2,790 mm against the 1,200 mm lane allowance. Lower **Measured** speed as well: required clearance drops to 540 mm, yet motion stays inhibited while brake maintenance is overdue.

In the [factory scenario](../records/safety-workflows/amr/scenario.md.txt), a new floor-cleaning surfactant reduces tire-to-floor friction while a scheduled brake inspection has lapsed. Requirement `AMR-R03` mandates that the [protective-field model](../records/safety-workflows/amr/envelope.py.txt) compute stopping clearance from the greater of requested and measured speed. `AMR-R06` blocks motion and fault reset whenever maintenance is overdue, and `AMR-R07` latches retirement across the gate instance.

:::project-note kind=measurement
**Recorded host observations.** The [host test output](../records/safety-workflows/evidence/amr.stdout.txt.txt) records 18 passing Python checks across [test_envelope.py](../records/safety-workflows/amr/test_envelope.py.txt) and [metrics.py](../records/safety-workflows/amr/metrics.py.txt), including `test_distance_boundary` and `test_actual_speed_dominates_command`. In the separate synthetic ledger ([public_events.json](../records/safety-workflows/amr/public_events.json.txt) and [public_metrics.json](../records/safety-workflows/amr/public_metrics.json.txt)), 12 items carry evidence links while only 10 pass verification, and missing operating-hour denominators leave incident rates `None`.
:::

:::details summary="Why fleet incident summaries and host kinematics cannot reopen the route"
At 1.0 m/s, the Python formula sums 0.15 m during controller reaction, 0.50 m under assumed deceleration, 1.84 m for a pedestrian approaching at 1.6 m/s over 1.15 s, and 0.30 m of position margin to reach 2.79 m. That 0.50 m braking term is a constant inside `envelope.py`, never a friction measurement on the newly cleaned floor. Under the [standards register](../records/safety-workflows/amr/sources.json.txt) (ISO 3691-4:2023 and ISO 13849-1:2023), reopening the lane requires physical loaded stopping trials on the treated floor and a signed brake inspection.
:::

## What host evidence establishes vs what CERT leaves open

When operating conditions change, previously valid environmental premises cease to support the top safety claim even though the software binaries and their 18 host unit tests have not changed by a single byte.

```regen-diagram
{
  "format": "regen.diagram/1",
  "id": "amr-cert-assessment",
  "title": "Factory route reinstatement argument under CERT",
  "description": "Changed floor treatment and overdue maintenance leave site goals G3, G4, and G5 undeveloped despite 18 passing Python checks.",
  "root": "case",
  "views": [
    {
      "id": "case",
      "title": "Kinematic formula checks vs site friction evidence",
      "description": "Trace G1 through S1: software checks hold on G2, while physical site premises remain unsupported.",
      "size": "fit",
      "layout": {"kind": "assurance_case"},
      "nodes": [
        {"id": "G1", "label": "Reinstate factory tote lane", "data": {"kind": "goal", "statement": "The tote robot stops within the protective field on the transfer-cell lane under current floor and maintenance conditions.", "status": "in_progress", "undeveloped": false}},
        {"id": "C1", "label": "Changed floor and overdue brake check", "data": {"kind": "context", "statement": "A new cleaning process altered floor traction and the scheduled brake inspection is overdue on the active vehicle."}},
        {"id": "S1", "label": "Bind software, friction, maintenance", "data": {"kind": "strategy", "statement": "Combine dominant-speed clearance arithmetic with physical stopping trials on the treated floor, current brake inspection, and persistent retirement state."}},
        {"id": "G2", "label": "Clearance and inhibit logic", "data": {"kind": "goal", "statement": "The reference gate uses max(requested, measured) speed and blocks reset while maintenance is overdue (AMR-R03, AMR-R06).", "status": "supported", "undeveloped": false}},
        {"id": "Sn1", "label": "18 Python host checks", "data": {"kind": "solution", "statement": "test_distance_boundary and test_actual_speed_dominates_command passed in amr.stdout.txt.", "status": "supported", "evidence": {"path": "safety-workflows/evidence/amr.stdout.txt", "sha256": "43208a52bea201520473cf382cf3265938bcfc162956dd972425a2bca7aa61db", "kind": "test"}}},
        {"id": "G3", "label": "Loaded wet-floor brake trial", "data": {"kind": "goal", "statement": "A 150 kg loaded stopping trial on the surfactant-treated floor stops within the 0.50 m braking allocation.", "status": "planned", "undeveloped": true}},
        {"id": "G4", "label": "Current brake and tire inspection", "data": {"kind": "goal", "statement": "Measured brake pad and tire condition satisfy site maintenance limits before standstill reset.", "status": "planned", "undeveloped": true}},
        {"id": "G5", "label": "Reboot-persistent retirement", "data": {"kind": "goal", "statement": "Controller restart or power cycling preserves latched retirement state (AMR-R07).", "status": "planned", "undeveloped": true}}
      ],
      "edges": [
        {"id": "L0", "from": "G1", "to": "C1", "relation": "in_context_of"},
        {"id": "L1", "from": "G1", "to": "S1", "relation": "supported_by"},
        {"id": "L2", "from": "S1", "to": "G2", "relation": "supported_by"},
        {"id": "L3", "from": "G2", "to": "Sn1", "relation": "supported_by"},
        {"id": "L4", "from": "S1", "to": "G3", "relation": "supported_by"},
        {"id": "L5", "from": "S1", "to": "G4", "relation": "supported_by"},
        {"id": "L6", "from": "S1", "to": "G5", "relation": "supported_by"}
      ]
    }
  ]
}
```

## How the White Rabbit suite connects on this handoff

**Guidelines** anchors environmental preconditions explicitly so a site change invalidates dependent operational claims rather than hiding behind passing unit-test counts. **Foundation** binds dry-floor trial records, maintenance logs, round-trip requirement receipts, and host test outputs in `critx.inventory/1`.

**ReGen** round-trips `AMR-R01` through `AMR-R09` from Sphinx-Needs through ReqIF and back (`regen.roundtrip/2`), alongside a SysML v2 projection, proving that requirement clauses survived exchange intact. **Workflow** runs `critx-workflow gsn impact` when the floor-cleaning premise changes to locate every GSN goal depending on dry-floor deceleration.

**CERT** verifies the `regen.roundtrip/2` receipt and runs `assurance-case-check` offline against the site delivery inventory without running Python or accessing fleet telemetry servers. Undeveloped site goals `G3`, `G4`, and `G5` return exit `1`, giving site operations an explicit list of physical trials needed before reopening the lane.

## Examine the factory-route handoff offline with CERT

Run these checks from a site assessment directory containing `inventory.json`, `roundtrip.json`, and `case.json`.

1. Audit all delivered files against the site transfer inventory. Expect exit `0` with `Pass: matched` on every listed artifact; if a file was edited in place, restore the sealed original and package new site trials in a separate revision inventory.

```sh
critx-cert audit inventory.json --format text
```

2. Verify the ReGen requirement round-trip record against its bound input, forward ReqIF, and reconstructed Sphinx-Needs files. Expect exit `0` only when `relation.verdict` is `pass` and all referenced artifact digests match; on exit `1`, inspect `receiver_hazards` and failing equivalence checks before relying on the exchanged text.

```sh
critx-cert verify roundtrip.json --reader regen.roundtrip/2 --input inventory.json --format text
```

3. Check the GSN route-reinstatement argument focused on strategy `S1`. Expect exit `1` with `unsupported-goal` obligations for `G3`, `G4`, `G5`, and `G1`; on exit `2`, follow the refusal `next` remedy to fix a missing citation or malformed GSN `/2` field.

```sh
critx-cert assurance-case-check case.json --input inventory.json --gsn S1 --format text
```

:::project-note kind=judgment
**Assessor disposition: keep factory lane suspended.** Retain the 18 Python passes as evidence for the kinematic formula alone; require a loaded stopping measurement on the treated surface, a completed brake inspection, and verification of non-volatile retirement state before authorizing route reset.
:::

## Trace `AMR-R03` across the Sphinx-Needs and ReqIF round trip

Follow `AMR-R03` from Sphinx-Needs into ReqIF, back into Sphinx-Needs, and into the separate SysML v2 model projection below.

:::project-chain id=amr
:::
