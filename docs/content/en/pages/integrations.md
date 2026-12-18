+++
title = "Open-source integrations"
description = "Examine two flight software examples, an incubator alarm and a supplier exchange using the original records and their limits."
template = "page.html"
slug = "integrations"
nav = "integrations"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Open-source integrations"
+++

:::lead
Trace an integration claim to the assertion a test reached, the property a proof covered or the values a transfer preserved.
:::

Compare each change in [Workflow](https://critx.ai/workflow/examples/) with the original design and recorded result. Use the difference to specify what you still need from the developer or integrator. For target behavior, see the [four system scenarios](/cert/examples/).

:::index
- [cFS: a counter wraps](#cfs-monitor) :: Separate a local C monitor from the services it expects from NASA’s core Flight Executive.
- [F Prime: a test returns early](#fprime-health) :: Compare the Health component design with the assertions a passing C++ test reached.
- [Isolette: an alarm at the limit](#isolette) :: Trace the Rust alarm logic for an INSPECTA incubator model to its proof and two assumptions.
- [S-CORE: a default changes](#score) :: Compare two editions of a local supplier rule against Eclipse S-CORE middleware requirements.
:::

:::heading level=2 id=cfs-monitor
cFS: did the counter wrap or reset?
:::

A spacecraft monitor reads 65,534 and then 2. A 16-bit counter can advance by four across that boundary. The same readings could conceal a reset or a whole unobserved cycle.

Compare a wrap with a reset in [Workflow’s cFS host monitor](https://critx.ai/workflow/examples/cfs-monitor/). Which distinction can the local code make from the two readings alone? Check the [cFE service requirements](https://github.com/nasa/cFE/blob/0c0f521ddf63cbc8177142c624e7b18b38590777/docs/cFE_FunctionalRequirements.csv) and separate the 17 service assumptions from the ten local monitor requirements.

In the [Workflow records for the C monitor](https://critx.ai/workflow/examples/cfs-monitor/#trace), `REQ-MON-4` failed before the patch. All 15 tests then passed under GCC and under Clang with sanitizers. CBMC covered 13 properties of one monitor invocation. The 80 exercised branches do not establish MC/DC; six cppcheck locations still need assessment.

Trace the report index to the actual compiler runs. The packaged syntax check reads the index, not the C program. The service assumptions still need tests on the intended platform before flight integration.

:::heading level=2 id=fprime-health
F Prime: did the test check the warning?
:::

F Prime’s Health component pings monitored components and counts outstanding replies. To credit its passing warning test, check whether execution reached the assertion on elapsed cycles.

Follow a missing reply through the scheduler in [Workflow’s F Prime Health project](https://critx.ai/workflow/examples/fprime-health/). Match `HTH-002` in the [design](https://github.com/nasa/fprime/blob/f22ce8f2f2943e641d454e9daa7f129e6c878d32/Svc/Health/docs/sdd.md) to `ISF-HTH-002` in the test using the reviewer’s seven correspondences. Keep those mappings with their source lines instead of inferring them from a prefix.

All eleven cases passed in the [GoogleTest record and trace](https://critx.ai/workflow/examples/fprime-health/#trace). Seven carry markers; four lack requirement links. Read [HealthTester.cpp at line 181](https://github.com/nasa/fprime/blob/f22ce8f2f2943e641d454e9daa7f129e6c878d32/Svc/Health/test/ut/HealthTester.cpp#L181): `WarningTlm` returns before the cycle-count and warning assertions. Its pass cannot support them. Compare the reachable checks in `FaultTlm` at lines 216–221.

:::heading level=2 id=isolette
Isolette: when can the alarm clear?
:::

An earlier version of the incubator model cleared the alarm when the temperature fell to the upper limit. The requirement preserves the previous command at that boundary.

In [Workflow’s Isolette model](https://critx.ai/workflow/examples/isolette/), use the limits of 96 and 102 °F. Move the temperature from 103 to 102 °F. The alarm stays on at the limit. Move it to 101 °F to clear the alarm. Compare that transition with the earlier failure below. The model illustrates one dispatch, not the behavior of installed firmware.

In Normal mode, Monitor turns the alarm on outside the interval and off strictly inside it. At either endpoint, `REQ_MA_3` requires the previous command. The recorded counterexample uses a different lower limit, 101 °F. At the same upper endpoint of 102 °F the alarm must still stay on.

The [earlier counterexample](/cert/artifacts/isolette-before.txt) records `previous=On` and `got Off`. The [corrected Kani record](/cert/artifacts/isolette-proof.txt) reports that `monitor_dispatch` passed. Keep the two editions separate. The proof covers one dispatch with ordered limits, either previous command and whole-degree samples from −128 to 134 °F. These are model bounds, not clinical thresholds.

### Follow the argument from G1

The [full Goal Structuring Notation case](/cert/artifacts/isolette-case.json) asks whether the incubator protects the infant against overheating and cooling without warning (G1). A missed excursion, an early reset or a stale command at startup can defeat that claim (C1). Strategy S1 separates the alarm logic from heater regulation. Monitor does not read heater commands, but both channels use the same temperature reading.

```regen-diagram
{
  "format":"regen.diagram/1", "id":"isolette-alarm", "title":"One proof and two assumptions",
  "description":"Selected branches of S1. Compare the supported software goal with the two undeveloped system goals.",
  "root":"case", "views":[{
    "id":"case", "title":"From the alarm command to the caregiver",
    "description":"G2 cites a proof. G5 and G6 have no supporting solutions. The test and lint branches appear below.",
    "size":"fit", "layout":{"kind":"assurance_case"},
    "nodes":[
      {"id":"G1","label":"Protect the infant","data":{"kind":"goal","statement":"The incubator protects the infant against overheating and cooling without warning.","status":"in_progress","undeveloped":false}},
      {"id":"S1","label":"Separate channels","data":{"kind":"strategy","statement":"Separate the Monitor decision from Regulate: the alarm does not read heater commands. Examine the shared sensor, mode selection and clinical response separately."}},
      {"id":"G2","label":"Alarm decision","data":{"kind":"goal","statement":"For one Normal dispatch the monitor signals an excursion, retains its command at either limit and clears inside (REQ_MA_2 through REQ_MA_4).","status":"supported","undeveloped":false}},
      {"id":"Sn1","label":"Kani proof","data":{"kind":"solution","statement":"The corrected monitor_dispatch harness passed under Kani 0.68.0.","status":"supported","evidence":{"path":"evidence/kani.txt","sha256":"7f04966ed614290fcc82f18ed77a8ba802b94fba423a7a068023318360f76bf1","kind":"proof"}}},
      {"id":"G5","label":"Alarm path","data":{"kind":"goal","statement":"The shared reading and selected modes remain valid under regulator faults, and the installed alarm reaches the caregiver.","status":"planned","undeveloped":true}},
      {"id":"G6","label":"Clinical timing","data":{"kind":"goal","statement":"Alarm thresholds and response times keep the infant within clinically safe limits.","status":"planned","undeveloped":true}}
    ],
    "edges":[
      {"id":"L-S1","from":"G1","to":"S1","relation":"supported_by"},
      {"id":"L-G2","from":"S1","to":"G2","relation":"supported_by"},
      {"id":"L-Sn1","from":"G2","to":"Sn1","relation":"supported_by"},
      {"id":"L-G5","from":"S1","to":"G5","relation":"supported_by"},
      {"id":"L-G6","from":"S1","to":"G6","relation":"supported_by"}
    ]
  }]
}
```

| Software goal under S1 | Bound evidence in `examples/isolette-assurance/evidence/` |
| --- | --- |
| G2: one Normal dispatch within C2’s model bounds | Sn1 cites `kani.txt` for excursions, endpoints and recovery (`REQ_MA_2` through `REQ_MA_4`). |
| G3: regression and startup behavior | Sn2 cites `nextest.xml`: ten passes, five per channel, including the upper endpoint and both startup resets. |
| G4: Clippy completion | Sn3 cites the [mapped findings](/cert/artifacts/isolette-findings.json); Sn4 cites `clippy.jsonl`. They describe the same run, not two independent checks. |

[Inspect all four bindings](/cert/artifacts/explore/isolette-case/) by searching for `evidence` or `sha256`. The test and proof subject lists agree on requirements and Rust sources; the proof list also binds the toolchain file.

:::heading level=3 id=g5
G5: assume the installed alarm reaches the caregiver
:::

Assume the shared reading and selected modes remain valid under regulator faults and the installed alarm delivers the warning. A wrong reading could mislead both channels; a broken annunciator could silence a correct command.

The system integrator must validate the sensor, mode transitions and end-to-end alarm path under representative faults on the installed configuration. Until then, the software results support a command given an input, not a warning a caregiver receives.

:::heading level=3 id=g6
G6: assume the caregiver has time to act
:::

Even if G5 holds, the warning could come too late. Assume the thresholds and elapsed time through detection, notification and intervention keep the infant within clinically safe limits.

Clinical safety and human factors specialists must justify the limits for the intended population and validate response times with representative caregivers and workflows. Without that evidence, delivery of an alarm cannot establish protection. Changing the thresholds, staffing or response procedure calls for reassessment.

:::heading level=3 id=assessment
Why completeness is unknown
:::

G5 and G6 are assumptions for reasoning about the example. In the native case both remain **undeveloped goals** with status `planned`. The [analysis](/cert/artifacts/isolette-analysis.json) reports `undeveloped` for each and `support_beneath_incomplete` for G1. The [assessment policy](/cert/artifacts/isolette-policy.json) requires support down to bound solutions.

:::project-note kind=measurement
The [assessment](/cert/artifacts/isolette-assessment.json) records 16 passes, including structure and evidence binding. Completeness is `unknown`. [Run the three commands](/cert/#first-case) to see why an intact inventory still leads to exit `1`.
:::

Hold the system claim. The [Workflow example](https://critx.ai/workflow/examples/isolette/) records the separate review and decision. The [INSPECTA models](https://github.com/loonwerks/INSPECTA-models), [six project references](/cert/artifacts/isolette-sources.json) and [FAA handbook, Appendix A](https://www.faa.gov/sites/faa.gov/files/aircraft/air_cert/design_approvals/air_software/AR-08-32.pdf) inform this instructional model; the Rust implementation does not establish equivalence to the upstream design or clinical fitness.

:::heading level=2 id=score
S-CORE: which default did the supplier deliver?
:::

A supplier changes how a store handles a missing key. Compare a missing entry with an explicit zero; the receiver must still be able to distinguish them.

In [Workflow’s S-CORE exchange](https://critx.ai/workflow/examples/score-delivery/), trace the setting from supplier to receiver. Compare the two editions of `SUP_DEFAULT` in the [requirement change](/cert/artifacts/score-delta.json) for a missing key and for an explicit zero.

Only the local rule changes, not [Eclipse S-CORE](https://github.com/eclipse-score/score). A written value, including zero, takes precedence. A missing key now selects the predefined default or, if neither exists, no value. The upstream `ASIL_B` field describes only the two adapted [Eclipse S-CORE requirements](/cert/artifacts/score-sources.json). This is a local exercise, not a production deployment or a conformity assessment.

```regen-diagram
{
  "format":"regen.diagram/1", "id":"delivery", "title":"Two editions, two responsibilities",
  "description":"The receiver keeps an independent baseline, policy and pins.", "root":"exchange",
  "views":[{
    "id":"exchange", "title":"From a requirement to a review", "description":"Compare the received text with the original after checking the packet.", "size":"fit",
    "layout":{"kind":"data_flow", "lanes":[{"id":"supplier","label":"Supplier","description":"Writes the delivery."},{"id":"receiver","label":"Receiver","description":"Owns the comparison and the decision."}], "steps":[{"id":"write","label":"Edit"},{"id":"send","label":"Send"},{"id":"receive","label":"Examine"},{"id":"compare","label":"Review"}]},
    "nodes":[
      {"id":"source","label":"Sphinx-Needs","group":"supplier","stage":"write"},
      {"id":"export","label":"ReqIF + records","group":"supplier","stage":"send","focal":true},
      {"id":"read","label":"CERT + pins","group":"receiver","stage":"receive"},
      {"id":"delta","label":"Human review","group":"receiver","stage":"compare"}
    ],
    "edges":[{"id":"source-export","from":"source","to":"export","label":"Export"},{"id":"export-read","from":"export","to":"read","label":"Delivery"},{"id":"read-delta","from":"read","to":"delta","label":"Digest"}]
  }]
}
```

The supplied [ReGen measurements and traces](/cert/transformation-receipts/) report 104 of 104 typed values carried to ReqIF. On return they report 104 of 308; the loss policy excludes 204 exchange-only values. Export and return also exclude seven and ten spelling units respectively. Three Rust tests, Clippy and one Kani harness cover the local lookup. The [persistency API](https://github.com/eclipse-score/persistency/blob/6392041115ee7cbc98e5ef40fb45cbe476e1b780/score/kvs/kvs_types.h) allows a store to ignore defaults. Check the opening policy before relying on one.

### Examine the received packet

From the CERT checkout, use the receiver’s plan digest, pins and time. The [wire packet](/cert/artifacts/score-packet.json) contains 43 supplier files, a plan copy and a synthetic unsigned declaration. The receiver’s policy and pins stay outside it. [Explore the packet fields](/cert/artifacts/explore/score-packet/) to compare the baseline and delivery occurrences.

```sh
critx-cert analyze packet.json --input examples/score-exchange/inventory.json --reader critx-wire.packet/1 --carrier declaration.json=critx-wire.attestation/1 --pins pins.json --as-of 1797076800000 --packet-plan-sha256 d0c29ede0909294b7213c7e13c320548936f7e98453bf9c5335dd9cf0d0ab1df
```

Expect exit `1`. All 45 occurrences match and the packaging rule passes. Of 96 obligations, 94 pass. The optional signature receipt is absent; the required plan content check has no independently selected reader. Both are `not_checked`. Compare any difference with the [original examination](/cert/artifacts/score-examination.json), not with a new digest taken from the packet. Establish sender identity separately before integration.

:::heading level=3 id=transfer-faults
Five ways the transfer can differ
:::

| Change to the local copy | Finding and next action |
| --- | --- |
| New ReqIF in the baseline slot | Baseline binding fails. Recover the receiver’s previous edition. |
| Missing test receipt | Its occurrence is unknown and closure fails. Request the original. |
| Changed `SUP_DEFAULT` with the same byte count | The delivery digest differs. Restore the bound ReqIF before comparing text. |
| Declaration names the previous delivery | Member hashes match, but subject binding fails. Obtain the declaration for this revision. |
| Script text replaces the test receipt | CERT detects a byte mismatch, not intent. Treat the replacement as data. |

[Inspect the five finding sets and digests](/cert/artifacts/score-variants.json) or [reproduce the examinations](/cert/testing/#reproduce). The [Workflow exchange](https://critx.ai/workflow/examples/score-delivery/) follows the separate integration decision.
