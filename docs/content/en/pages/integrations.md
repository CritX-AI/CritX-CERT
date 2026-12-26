+++
title = "Assess open-source projects"
description = "Interactive receiving-side workbenches for pinned INSPECTA Isolette, NASA cFS, NASA F Prime, and Eclipse S-CORE handoffs."
template = "page.html"
slug = "integrations"
nav = "integrations"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Assess open-source projects"
assurance = ["critx-cert:G9", "critx-cert:G10", "critx-cert:G12", "assurance:Receipt", "assurance:DocCert"]
+++

:::lead
Open any of the four open-source integration workbenches below to test boundary trials, trace requirement conversions across ReqIF, SysML v2, CSV, and Sphinx-Needs, and run `critx-cert` offline against pinned artifacts.
:::

Each integration pairs pinned upstream specifications or headers with local evidence bundles you can examine without compiling upstream software or connecting to a build server. For system-level incident reconstructions, see [Assess system changes](/cert/examples/).

## Open an interactive integration workbench

:::native-projects integrations=true
:::

## Trace integration claims to CERT obligations

Select an integration in the diagram below and choose **Open** (or press **Shift+Enter**) to inspect which artifacts CERT verifies directly and which system, service, review, or storage assumptions remain open.

```regen-diagram
{
  "format": "regen.diagram/1",
  "id": "integration-evidence-map",
  "title": "Four open-source handoffs under offline examination",
  "description": "Drill into each project to compare verified software or packet rows against open service, review, or system obligations.",
  "root": "overview",
  "views": [
    {
      "id": "overview",
      "title": "What does each integration check leave open?",
      "description": "Compare proof boundaries, stubbed services, early test returns, and supplier wire packets.",
      "size": "fit",
      "layout": {"kind": "architecture", "direction": "down"},
      "nodes": [
        {"id": "cert", "label": "CERT examiner", "focal": true, "data": {"kind": "component", "role": "store"}, "description": "Evaluates inventoried originals offline and keeps unmet, unknown, and not_checked rows distinct."},
        {"id": "iso", "label": "Isolette", "technical": "assurance-case/2", "child": "iso-view", "description": "Kani proof and 10 nextest cases pass; installed alarm path (G5) and clinical timing (G6) stay undeveloped."},
        {"id": "cfs", "label": "cFS monitor", "technical": "sarif@2.1.0", "child": "cfs-view", "description": "15 host C tests and 80/80 app branches pass; 6 cppcheck locations and 17 stubbed cFE services remain open."},
        {"id": "fprime", "label": "F Prime Health", "technical": "trace-plan/1", "child": "fprime-view", "description": "11 GoogleTest XML cases pass; WarningTlm returns at line 181 before reaching its warning assertions."},
        {"id": "score", "label": "S-CORE", "technical": "critx-wire.packet/1", "child": "score-view", "description": "94 of 96 packet obligations pass; signature receipt, plan reader, and C++ opening policy hold integration."}
      ],
      "edges": [
        {"id": "e1", "from": "cert", "to": "iso", "label": "GSN policy"},
        {"id": "e2", "from": "cert", "to": "cfs", "label": "Coverage/SARIF"},
        {"id": "e3", "from": "cert", "to": "fprime", "label": "Trace & review"},
        {"id": "e4", "from": "cert", "to": "score", "label": "Wire packet"}
      ]
    },
    {
      "id": "iso-view",
      "title": "Isolette: proof vs clinical path",
      "description": "Sixteen policy obligations pass while G5 and G6 keep completeness Unknown.",
      "size": "fit",
      "layout": {"kind": "architecture", "direction": "down"},
      "nodes": [
        {"id": "kani", "label": "Dispatch proof", "technical": "REQ_MA_2..4", "data": {"kind": "component", "role": "input"}, "description": "Kani verifies upper-endpoint retention over -128..134 °F."},
        {"id": "tests", "label": "10 passes", "technical": "nextest.xml", "data": {"kind": "component", "role": "store"}, "description": "Covers upper-endpoint regression and startup resets."},
        {"id": "sys", "label": "G5 & G6 open", "technical": "Unknown", "data": {"kind": "component", "role": "external"}, "description": "Shared sensor fault tolerance, caregiver alarm delivery, and clinical response time remain undeveloped."}
      ],
      "edges": [
        {"id": "i1", "from": "kani", "to": "tests", "label": "Bound in case"},
        {"id": "i2", "from": "tests", "to": "sys", "label": "Still needed"}
      ]
    },
    {
      "id": "cfs-view",
      "title": "cFS monitor: host app vs flight executive",
      "description": "Modulo-65,536 rollover passes on host stubs while cFE bus assumptions stay unexecuted.",
      "size": "fit",
      "layout": {"kind": "architecture", "direction": "down"},
      "nodes": [
        {"id": "app", "label": "80/80 branches", "technical": "coverage.json", "data": {"kind": "component", "role": "store"}, "description": "Source-bound gcov branch counts on monitor.c and decision.c."},
        {"id": "scan", "label": "6 findings", "technical": "sarif@2.1.0", "data": {"kind": "component", "role": "store"}, "description": "Static diagnostics require review and whole-input run scope."},
        {"id": "bus", "label": "17 services", "technical": "cSB4308", "data": {"kind": "component", "role": "external"}, "description": "Requires platform integration tests against real NASA cFE services."}
      ],
      "edges": [
        {"id": "c1", "from": "app", "to": "scan", "label": "Assess SARIF"},
        {"id": "c2", "from": "scan", "to": "bus", "label": "Still needed"}
      ]
    },
    {
      "id": "fprime-view",
      "title": "F Prime Health: XML pass vs early return",
      "description": "Recorded requirement markers link HTH-002 to WarningTlm, where code review catches an early return.",
      "size": "fit",
      "layout": {"kind": "architecture", "direction": "down"},
      "nodes": [
        {"id": "map", "label": "7 links", "technical": "ISF-HTH-002", "data": {"kind": "component", "role": "input"}, "description": "Human mapping avoids prefix-inferred links (inferred_link_unverified)."},
        {"id": "gtest", "label": "11 XML passes", "technical": "health.xml", "data": {"kind": "component", "role": "store"}, "description": "XML reports execution completion for WarningTlm."},
        {"id": "early", "label": "Early return", "technical": "critx.review/1", "data": {"kind": "component", "role": "external"}, "description": "Source review shows WarningTlm returns at line 181 before cycle-count and warning assertions."}
      ],
      "edges": [
        {"id": "f1", "from": "map", "to": "gtest", "label": "Trace verified"},
        {"id": "f2", "from": "gtest", "to": "early", "label": "Review needed"}
      ]
    },
    {
      "id": "score-view",
      "title": "S-CORE: wire packet vs store policy",
      "description": "Receiver pins verify 94 packet rows while holding integration for kvs default loading.",
      "size": "fit",
      "layout": {"kind": "architecture", "direction": "down"},
      "nodes": [
        {"id": "regen", "label": "104 ReqIF vals", "technical": "metrics/2", "data": {"kind": "component", "role": "input"}, "description": "Carries SUP_DEFAULT change with declared loss policy on return."},
        {"id": "pkt", "label": "94/96 rows", "technical": "2 not_checked", "data": {"kind": "component", "role": "store"}, "description": "45 occurrences match; signature receipt and independent plan reader absent."},
        {"id": "kvs", "label": "Store policy", "technical": "kvs_types.h", "data": {"kind": "component", "role": "external"}, "description": "Confirm target store loads defaults and authenticate sender before integration."}
      ],
      "edges": [
        {"id": "s1", "from": "regen", "to": "pkt", "label": "Wire delivery"},
        {"id": "s2", "from": "pkt", "to": "kvs", "label": "Still needed"}
      ]
    }
  ]
}
```

### Summary of integration examinations

| Workbench | Primary CERT command | Key finding |
| --- | --- | --- |
| [Isolette](/cert/examples/isolette/) | `critx-cert assess case.json --input examples/isolette-assurance/inventory.json --policy policy.json` | 16 obligations pass (structure, bindings, Kani proof, nextest, Clippy); `completeness` is `Unknown` due to undeveloped `G5` and `G6` (exit `1`). |
| [cFS monitor](/cert/examples/cfs-monitor/) | `critx-cert verify coverage.json --input inventory.json --reader critx.coverage-report/1` | Source-bound branch counts (80/80) check out on the two C files, while `sarif@2.1.0` surfaces six `cppcheck` locations and 17 cFE services remain stubbed. |
| [F Prime Health](/cert/examples/fprime-health/) | `critx-cert verify trace.json --input inventory.json --reader critx.trace-plan/1` | Enforces `origin: "recorded"` on `HTH-002` -> `ISF-HTH-002`; pairs with `critx.review/1` to flag `WarningTlm`'s early return at `HealthTester.cpp:181`. |
| [S-CORE delivery](/cert/examples/score-delivery/) | `critx-cert analyze packet.json --input examples/score-exchange/inventory.json --reader critx-wire.packet/1 ...` | 94 of 96 obligations pass across 45 occurrences; missing signature receipt and plan-content reader leave two rows `not_checked` (exit `1`). |

:::heading level=2 id=isolette
Isolette: alarm hysteresis and undeveloped system goals
:::

Cooling an INSPECTA incubator thermostat model from 103 to 102 °F with the alarm active previously cleared the alarm prematurely. A bounded Kani proof (`monitor_dispatch`), ten `nextest` cases, and Clippy close the software branches in `examples/isolette-assurance/case.json`, yet CERT exits `1` because two system goals remain undeveloped. [Open the interactive Isolette workbench](/cert/examples/isolette/).

:::heading level=3 id=g5
G5: installed alarm delivery under regulator faults
:::

Monitor and Regulate share one temperature sensor in the single-sensor architecture. Closing `G5` requires target fault-injection evidence showing that sensor readings, mode selection, and physical caregiver annunciation remain valid under regulator faults.

:::heading level=3 id=g6
G6: clinical thresholds and caregiver response margin
:::

Integer model bounds (−128 to 134 °F) neither justify clinical alarm thresholds nor measure elapsed detection, notification, and caregiver intervention times.

:::heading level=3 id=assessment
Why `assess` reports `Unknown` completeness
:::

Because `G5` and `G6` are `planned` and `undeveloped`, [`analyze.json`](/cert/artifacts/isolette-analysis.json) reports `support_beneath_incomplete` on `G1` and [`assess.json`](/cert/artifacts/isolette-assessment.json) keeps `completeness` `Unknown`. [Reproduce all three commands](/cert/examples/isolette/) from the CERT checkout.

:::heading level=2 id=cfs-monitor
cFS monitor: modular counter rollover vs flight services
:::

Advancing a 16-bit counter from 65,534 to 2 is a legal four-step increment (`REQ-MON-4`) or an unobserved cycle/reset. Fifteen GCC and Clang-sanitized host tests, 13 CBMC assertions, and 80 `gcov` branches verify the local monitor, while six `cppcheck` diagnostics and 17 stubbed NASA cFE service requirements hold flight integration. [Open the interactive cFS monitor workbench](/cert/examples/cfs-monitor/).

:::heading level=2 id=fprime-health
F Prime Health: GoogleTest markers vs reachable assertions
:::

Seven human-reviewed correspondences connect `HTH-001` through `HTH-007` in NASA F Prime's `Svc.Health` design to `ISF-HTH-*` markers across 11 passing GoogleTest cases. Inspecting `HealthTester.cpp` at line 181 reveals that `WarningTlm` returns before checking elapsed cycles or warning events. [Open the interactive F Prime Health workbench](/cert/examples/fprime-health/).

:::heading level=2 id=score
S-CORE delivery: ReqIF packet analysis and receiver policy
:::

In a simulated Eclipse S-CORE persistency exchange, the supplier updates `SUP_DEFAULT` so missing keys return a default while written zeros remain zero, carrying 104 typed values through ReqIF (`regen.transformation-metrics/2`). Analyzing [`packet.json`](/cert/artifacts/score-packet.json) with receiver-owned `pins.json` and `policy.json` passes 94 of 96 obligations and leaves signature and plan-content rows `not_checked`. [Open the interactive S-CORE delivery workbench](/cert/examples/score-delivery/).

:::heading level=3 id=transfer-faults
Five tampered transfers verified in CI
:::

`examples/verify_examples.py` exercises five synthetic transfer faults ([`attacks/index.json`](/cert/artifacts/score-variants.json)) — swapped baseline ReqIF, omitted test receipt, same-length ReqIF edit, stale attestation digest, and script payload substitution — confirming that CERT refuses or fails closed on every altered bundle. [Inspect the fault matrix](/cert/examples/score-delivery/#transfer-faults) or [run the verifier](/cert/testing/#reproduce).
