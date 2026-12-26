+++
title = "Isolette: assess an alarm boundary"
description = "An incubator thermostat model cools from 103 to 102 °F with the alarm active. Verify the corrected Kani dispatch proof and nextest suite with CERT, then trace why two undeveloped system goals keep completeness Unknown."
template = "page.html"
slug = "examples/isolette"
nav = "integrations"
parent_title = "Assess open-source projects"
parent_url = "/cert/integrations/"
flagship = "isolette"
domain = "INSPECTA incubator model"
figure = "The same chamber reading feeds Monitor and Regulate. Monitor sets the alarm without reading the heater command."
assurance = ["critx-cert:G11", "critx-cert:G12", "assurance:DocCert"]
+++

## Verify hysteresis at both temperature endpoints

Move the temperature slider above from 103 to 102 °F while the alarm is active: the alarm remains on at the upper boundary and clears only at 101 °F inside the interval. Under `REQ_MA_3`, a whole-degree sample equal to either configured limit in Normal mode must retain the previous alarm command. A regression suite that always starts with the alarm off misses an early reset when cooling back onto the upper endpoint.

The [INSPECTA SysML thermostat](https://github.com/loonwerks/INSPECTA-models/tree/f5d1f5560fa76877fef2e687f0bd7c7214fbff4e/isolette/sysml) separates heater regulation from alarm monitoring, though a single-sensor configuration feeds one chamber reading to both channels. The [local requirements](../records/isolette/requirements.rst.txt) paraphrase Monitor and Regulate obligations using identifiers adapted from [FAA REMH, Appendix A](https://www.faa.gov/sites/faa.gov/files/aircraft/air_cert/design_approvals/air_software/AR-08-32.pdf).

In the [baseline Kani counterexample](../records/isolette/before/kani.txt.txt) ([catalog copy](/cert/artifacts/isolette-before.txt)), limits of 101 and 102 °F with `sample = 102` and `previous = On` returned `Off`. Compare the [failing regression record](../records/isolette/regression.txt.txt), the [upper-endpoint patch](../records/isolette/change/upper-endpoint.patch.txt), the `#![forbid(unsafe_code)]` [`no_std` implementation](../records/isolette/crate/src/lib.rs.txt), and the [bounded proof harnesses](../records/isolette/crate/src/proofs.rs.txt).

:::project-note kind=measurement
**Recorded software checks and CERT assessment.** All ten [nextest cases](../records/isolette/delivery/nextest.xml.txt) passed after the fix, [Clippy](../records/isolette/delivery/clippy.jsonl.txt) exited cleanly with [mapped findings](../records/isolette/delivery/findings.json.txt), and all three [Kani 0.68.0 harnesses](../records/isolette/after/kani.txt.txt) ([catalog copy](/cert/artifacts/isolette-proof.txt)) verified single dispatches over −128 to 134 °F. In the [saved CERT assessment](../records/isolette/assess.json.txt) ([catalog copy](/cert/artifacts/isolette-assessment.json), SHA-256 `e67293585f0bddb776e5f283169bac9b2d4d4af79d04e48449bc95e56d49a0be`), 16 obligations pass while `completeness` stays `Unknown` because system goals `G5` and `G6` remain undeveloped.
:::

## Trace `HAZ_HOT` and `REQ_MA_3` through ReqIF and SysML v2

Follow `HAZ_HOT` to `REQ_MA_3` in the ReGen chain below. All ten requirements, three hazards, and their control links travel into ReqIF; the SysML v2 projection carries the ten requirements while omitting hazard and control-link containers under its declared scope.

:::project-chain id=isolette
:::

:::heading level=2 id=argument
What software evidence establishes vs what CERT leaves open
:::

Inspect the [shipped GSN `/2` case](/cert/artifacts/isolette-case.json) ([corpus copy](../records/isolette/case.json.txt)) from root goal `G1` through strategy `S1`. Formal proof (`Sn1`), regression execution (`Sn2`), and static analysis (`Sn3`, plus `Sn4` on `evidence/clippy.jsonl`) close software goals `G2`, `G3`, and `G4`; installed alarm delivery (`G5`) and clinical response timing (`G6`) have zero supporting solutions.

```regen-diagram
{
  "format": "regen.diagram/1",
  "id": "isolette-alarm",
  "title": "Isolette alarm argument examined by CERT",
  "description": "Software goals G2, G3, and G4 reach SHA-256-bound solutions; undeveloped system goals G5 and G6 keep G1 incomplete.",
  "root": "case",
  "views": [
    {
      "id": "case",
      "title": "Supported software branches vs undeveloped clinical goals",
      "description": "Compare Sn1, Sn2, and Sn3 under S1 with the open system obligations G5 and G6.",
      "size": "fit",
      "layout": {"kind": "assurance_case"},
      "nodes": [
        {"id": "G1", "label": "Protect the infant", "data": {"kind": "goal", "statement": "The incubator protects the infant against overheating and cooling without warning.", "status": "in_progress", "undeveloped": false}},
        {"id": "S1", "label": "Separate channels", "data": {"kind": "strategy", "statement": "Separate the Monitor decision from Regulate: the alarm does not read heater commands. Examine the shared sensor, mode selection and clinical response separately."}},
        {"id": "G2", "label": "Alarm dispatch proof", "data": {"kind": "goal", "statement": "For one Normal dispatch the monitor signals an excursion, retains its command at either limit and clears inside (REQ_MA_2 through REQ_MA_4).", "status": "supported", "undeveloped": false}},
        {"id": "Sn1", "label": "Kani harness", "data": {"kind": "solution", "statement": "The corrected monitor_dispatch harness passed under Kani 0.68.0.", "status": "supported", "evidence": {"path": "evidence/kani.txt", "sha256": "7f04966ed614290fcc82f18ed77a8ba802b94fba423a7a068023318360f76bf1", "kind": "proof"}}},
        {"id": "G3", "label": "Regression suite", "data": {"kind": "goal", "statement": "The corrected Monitor and Regulate tests pass, including the upper-limit regression (REQ_MA_3) and both startup resets (REQ_MA_1 and REQ_MHS_1).", "status": "supported", "undeveloped": false}},
        {"id": "Sn2", "label": "Ten nextest passes", "data": {"kind": "solution", "statement": "The nextest JUnit record reports ten passes, five per decision.", "status": "supported", "evidence": {"path": "evidence/nextest.xml", "sha256": "df8873ab8d1e72aa7a0a17cf74daf4979d5e41f525d6d2a6c2aa3efd6287e6d3", "kind": "test"}}},
        {"id": "G4", "label": "Clippy completion", "data": {"kind": "goal", "statement": "Clippy finished successfully for the corrected Rust subject.", "status": "supported", "undeveloped": false}},
        {"id": "Sn3", "label": "Mapped findings", "data": {"kind": "solution", "statement": "The mapped findings record includes the Clippy completion event.", "status": "supported", "evidence": {"path": "evidence/findings.json", "sha256": "47a20fd334d37d50950398220ee74b3f57d6a0f1391d01a25d9d7cdfce0d15da", "kind": "analysis"}}},
        {"id": "G5", "label": "Installed alarm path", "data": {"kind": "goal", "statement": "The shared reading and selected modes remain valid under regulator faults, and the installed alarm reaches the caregiver.", "status": "planned", "undeveloped": true}},
        {"id": "G6", "label": "Clinical timing", "data": {"kind": "goal", "statement": "Alarm thresholds and response times keep the infant within clinically safe limits.", "status": "planned", "undeveloped": true}}
      ],
      "edges": [
        {"id": "L-S1", "from": "G1", "to": "S1", "relation": "supported_by"},
        {"id": "L-G2", "from": "S1", "to": "G2", "relation": "supported_by"},
        {"id": "L-Sn1", "from": "G2", "to": "Sn1", "relation": "supported_by"},
        {"id": "L-G3", "from": "S1", "to": "G3", "relation": "supported_by"},
        {"id": "L-Sn2", "from": "G3", "to": "Sn2", "relation": "supported_by"},
        {"id": "L-G4", "from": "S1", "to": "G4", "relation": "supported_by"},
        {"id": "L-Sn3", "from": "G4", "to": "Sn3", "relation": "supported_by"},
        {"id": "L-G5", "from": "S1", "to": "G5", "relation": "supported_by"},
        {"id": "L-G6", "from": "S1", "to": "G6", "relation": "supported_by"}
      ]
    }
  ]
}
```

## How the White Rabbit suite connects on this handoff

**Guidelines** separates technical verification from [Domain Acceptance](term:domain-acceptance) so a passing model proof never overclaims clinical safety. **Foundation** seals `case.json`, `policy.json`, `requirements.rst`, and nine evidence files in `examples/isolette-assurance/inventory.json`.

**ReGen** exports Sphinx-Needs requirements to ReqIF and SysML v2 while mapping `nextest` and `Clippy` outputs into `findings.json`. **Workflow** freezes the [change plan](../records/isolette/workflow/frozen-plan.json.txt) and [index run](../records/isolette/workflow/frozen-run.json.txt), captures the [Review Studio inspection](../records/isolette/workflow/studio-review.json.txt), and records the [hold decision](../records/isolette/workflow/decision.json.txt).

**CERT** audits the 12 inventoried files, evaluates the receiver's [`policy.json`](/cert/artifacts/isolette-policy.json), and traces unsupported goals in `case.json` offline without invoking Kani, Cargo, or Workflow.

## Reproduce the Isolette examinations in the CERT checkout

Run all three commands from the root of the CERT repository using the shipped `examples/isolette-assurance/` bundle.

1. Audit the 12 files listed in `examples/isolette-assurance/inventory.json`. Expect exit `0` and 12 `bytes` `Pass: matched` rows; if any file fails with `missing_body` or `binding_mismatch`, restore the pinned original from `examples/isolette-assurance/sha256.json`.

```sh
critx-cert audit examples/isolette-assurance/inventory.json --format text
```

2. Evaluate the receiver's four-criterion assessment policy against `case.json`. Expect exit `1` matching [`assess.json`](/cert/artifacts/isolette-assessment.json): `case-valid`, `structure`, and `evidence-binding` pass alongside 13 byte checks, while `completeness` is `Unknown`; on exit `2`, check that `--policy policy.json` names the inventory key rather than a shell path.

```sh
critx-cert assess case.json --input examples/isolette-assurance/inventory.json --policy policy.json --format text
```

3. Analyze the GSN `/2` graph directly to list every open claim. Expect exit `1` matching [`analyze.json`](/cert/artifacts/isolette-analysis.json), with `unsupported-goal` rows for `G5` (`undeveloped`), `G6` (`undeveloped`), and `G1` (`support_beneath_incomplete`); [trace `Sn2` to individual obligations](/cert/integration/#trace-a-non-pass-to-its-source) if you need to inspect a specific report binding.

```sh
critx-cert analyze case.json --input examples/isolette-assurance/inventory.json --reader critx.assurance-case/2 --format text
```

:::project-note kind=judgment
**Assessor disposition: hold system claim.** Credit the upper-endpoint fix for single dispatches within C2's integer bounds; require fault-injection tests on the shared sensor and installed annunciator (`G5`) plus clinical threshold and response-time validation (`G6`).
:::

[Six pinned INSPECTA SysML references](../records/isolette/provenance.json.txt) ([catalog copy](/cert/artifacts/isolette-sources.json)) and [BSD-3-Clause notice](../records/isolette/NOTICE.txt). This instructional Rust crate is neither an upstream INSPECTA artifact nor an assessment of IEC 62304 or ISO 14971 conformity.
