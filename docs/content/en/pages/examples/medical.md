+++
title = "A Scanner, Darkly"
description = "All 13 scanner host checks pass. Examine frame timing and a probe-induced fault-latch change separately from clinical validation."
template = "page.html"
slug = "examples/medical"
nav = "examples"
parent_title = "Assess system changes"
parent_url = "/cert/examples/"
flagship = "medical"
figure = "The acquisition gate sits between a portable scanner and the display. Physical exposure protection has a separate path."
assurance = ["critx-cert:G3", "critx-cert:G20", "critx-cert:CG10", "assurance:DocCert"]
+++

## Keep a rejected scan epoch out of clinical review

Send **Scan 42 Epoch 8** in the frame-label gate above, then send **Scan 42 Epoch 7**. Even though the second frame carries the expected epoch, the abort remains latched until you select **New acquisition**. A reconstruction pipeline that clears aborts on the next matching frame can silently blend slices from two bedside scans into one plausible volume.

In the [Rust acquisition gate](../records/safety-workflows/medical/src/lib.rs.txt), `MED-SW-002` requires every incoming frame to match both the active scan identifier and acquisition epoch. `MED-SW-001` rejects future timestamps and frames older than 2,000 microseconds, while `MED-SW-008` latches any rejection across the remainder of the session. Downstream display and export modules must still suppress partial volumes independently, as documented in the [clinical scenario](../records/safety-workflows/medical/scenario.md.txt).

:::project-note kind=measurement
**13/13 host checks passed.** The [runner output](../records/safety-workflows/evidence/medical.stdout.txt.txt) records four POSIX C clock checks and nine Rust checks for the `#![no_std]` crate `scanner_quality_gate`. The [verification record](../records/safety-workflows/medical/verification-status.json.txt) reports exit `0`.
:::

The [C tests](../records/safety-workflows/medical/tests/test_clock.c.txt) exercise microsecond conversion and overflow handling in the [POSIX adapter](../records/safety-workflows/medical/posix/clock_adapter.c.txt). The Rust tests include `identity_and_epoch` and `failure_is_latched`. Together they cover the host logic at the restart boundary. The installed scanner also needs a common time base across the restart and a display path that suppresses partial volumes.

## Check target timing and probe behavior separately

Request a timestamped frame stream for the RTOS build and clock domain under review. Specify whether the claim requires a hardware-in-the-loop (HIL) bench or the embedded device. For a build with coverage probes, request both builds’ traces on the same ordered stimulus corpus. The [offline readers](/cert/repeat-verification/#target-observations) check those claims independently.

```regen-diagram
{
  "format": "regen.diagram/1",
  "interactive": false,
  "id": "medical-cert-assessment",
  "title": "Scanner evidence by claim",
  "description": "The host run covers two software components. Timing, probe behavior and clinical use each need their own observations.",
  "root": "reconcile",
  "views": [{
    "id": "reconcile",
    "title": "What supports the acquisition gate?",
    "description": "A host pass supports the tested logic. Check the target configuration and the downstream path separately.",
    "size": "fit",
    "layout": {"kind": "architecture", "direction": "down"},
    "nodes": [
      {"id": "clock", "label": "4 POSIX C checks", "data": {"kind": "component", "role": "input"}, "description": "The adapter converts timestamps to microseconds and preserves the output on overflow."},
      {"id": "gate", "label": "9 Rust gate checks", "data": {"kind": "component", "role": "input"}, "description": "The host tests exercise identity, age checks and rejection latching in scanner_quality_gate."},
      {"id": "host", "label": "13/13 on host", "focal": true, "data": {"kind": "component", "role": "store"}, "description": "The host runner completed both suites with exit 0."},
      {"id": "samples", "label": "Target sample stream", "data": {"kind": "component", "role": "input"}, "description": "Measure clock skew and frame age on the stated RTOS build or hardware-in-the-loop bench."},
      {"id": "pair", "label": "Paired build traces", "data": {"kind": "component", "role": "input"}, "description": "Run each stimulus with and without probes and preserve control outputs and elapsed times."},
      {"id": "timing", "label": "Timing budgets", "description": "Check the required environment, frame counts and inclusive bounds. Simulation cannot supply a missing target observation."},
      {"id": "probes", "label": "Probe effects", "description": "Compare ordered behavior and timing separately. A changed latch fails even with spare time."},
      {"id": "system", "label": "Clinical validation", "data": {"kind": "component", "role": "external"}, "description": "Observe incomplete-volume suppression, the operator warning and recovery through a new acquisition on the integrated system."}
    ],
    "edges": [
      {"id": "clock-host", "from": "clock", "to": "host", "label": "Clock"},
      {"id": "gate-host", "from": "gate", "to": "host", "label": "Gate"},
      {"id": "samples-timing", "from": "samples", "to": "timing", "label": "Samples"},
      {"id": "pair-probes", "from": "pair", "to": "probes", "label": "Stimuli"},
      {"id": "host-system", "from": "host", "to": "system", "label": "Logic"},
      {"id": "timing-system", "from": "timing", "to": "system", "label": "Timing"},
      {"id": "probes-system", "from": "probes", "to": "system", "label": "Behavior"}
    ]
  }]
}
```

## Reproduce two findings in the CERT checkout

These synthetic campaigns illustrate the checks independently of the 13 host results. Run both commands from the repository root.

```sh
critx-cert verify target-required.json --reader critx.target-measurement/1 --input examples/target-measurement/inventory.json --format text
critx-cert verify probe-effect.json --reader critx.instrumentation-equivalence/1 --input examples/instrumentation-equivalence/inventory.json --format text
```

The [six simulated frames](/cert/artifacts/cert-target-required.json) meet the skew and age limits, including a frame exactly 2,000 µs old. The required embedded observation remains `Unknown`. The [probe comparison](/cert/artifacts/cert-probe-effect.json) covers all six stimuli within the timing budget. On `wrong-epoch` the instrumented build rejects the frame but clears the fault latch. CERT reports `behavioral_divergence:wrong-epoch`. Each command exits `1` for its own reason.

:::details summary="Detect a skipped binary in a separate delivery"
The disposable report fixture preserves a different failure mode. Its [portable discovery manifest](/cert/inputs/#discovery) lists binary A and marks B as skipped. Generate it in a new directory and compare it with the supplied JUnit report.

```sh
python3 examples/report-inputs/prepare.py report-inputs
critx-cert test suite.xml --input report-inputs/reports/inventory.json --reader junit --discovery discovery.json --format text
```

The test command exits `1`. Binary B has a required `Unknown` population row with reason `suite_not_listed:skipped`. The retry in A also leaves a divergent test result.
:::

:::project-note kind=judgment
**Clinical validation remains open.** Check the C/Rust interface and restart timing on the installed configuration. Observe whether the display and export paths suppress the incomplete volume and whether operators recognize the abort and start a new acquisition. The [standards register](../records/safety-workflows/medical/sources.json.txt) records the proposed scope.
:::

## Trace `MED-SW-002` across Sphinx-Needs, ReqIF, and SysML v2

Compare the Sphinx-Needs requirement with its ReqIF exchange and SysML v2 projection. The `proposed` attribute records requirement maturity. The host runner records test outcomes.

:::project-chain id=medical
:::
