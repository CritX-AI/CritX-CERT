+++
title = "Assess a system change"
description = "Follow a stale observation, an authenticated trajectory, a mislabeled scan and a changed factory floor back to the evidence behind each decision."
template = "page.html"
slug = "examples"
nav = "examples"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Example projects"
+++

:::lead
Compare the behavior a host test exercises with the behavior the system needs in service. Trace each difference to a missing observation, an assumption or a change in operating conditions.
:::

:::index
- [Time Out of Orbit](#satellite) :: Spacecraft: distinguish a reproduced fault from a flight diagnosis.
- [The Minority Retort](#automotive) :: Motorway automation: challenge the independence of a fallback.
- [A Scanner, Darkly](#medical) :: Portable MRI: account for nine tests that never ran.
- [A Maze of Shifting Floors](#amr) :: Factory robotics: decide whether the operating conditions still apply.
:::

In [Workflow’s interactive projects](https://critx.ai/workflow/examples/), the engineers change a design and exercise a teaching model. Here you compare a requirement with the test input, the assertion and the [recorded observation](https://critx.ai/workflow/examples/records/safety-workflows/evidence/traceability.md.txt). These fictional projects supply host results, not target runs or independent CERT assessments. The standards below describe the proposed baselines as of November 6, 2026.

:::heading level=2 id=host-evidence
Trace host evidence to its limits
:::

Select a project and choose **Open**, or focus its box and press **Shift+Enter**. Use the view title to switch projects. The **Compare IDs** and **Compare limits** arrows connect related questions. Within a project, follow the arrows from a requirement to selected checks. **Still needed** marks evidence the host run cannot supply.

```regen-diagram
{
  "format":"regen.diagram/1", "id":"host-evidence-map", "title":"Four limits of host evidence",
  "description":"Choose the question that could change the decision. Each project traces selected checks, not the entire test suite.",
  "root":"questions",
  "views":[
    {
      "id":"questions", "title":"What could a pass hide?", "size":"fit",
      "description":"Compare how the spacecraft and scanner identify acquisitions, or how the vehicle and robot enforce limits.",
      "layout":{"kind":"architecture","direction":"down"},
      "nodes":[
        {"id":"record","label":"Host record","focal":true,"data":{"kind":"component","role":"store"},"description":"Match the requirement ID and test name in the execution manifest. Check the output before using the observation."},
        {"id":"satellite","label":"Spacecraft","technical":"SAT-R01","child":"replay","description":"Does rejecting a replay tell you why the tracker sent old data?"},
        {"id":"automotive","label":"Motorway","technical":"AUTO-SW-002","child":"deadline","description":"Can the vehicle authenticate a trajectory before it becomes too old?"},
        {"id":"medical","label":"Scanner","technical":"MED-SW-002","child":"identity","description":"The tracker test detected a repeated acquisition. The scanner passed four clock checks, but the test for the wrong acquisition never ran."},
        {"id":"amr","label":"Robot","technical":"AMR-R03","child":"clearance","description":"The host checked a deadline and a distance limit. It measured neither the vehicle’s queue delay nor the robot’s braking distance on the changed floor."}
      ],
      "edges":[
        {"id":"cause","from":"record","to":"satellite","label":"Replay"},
        {"id":"time","from":"record","to":"automotive","label":"Age limit"},
        {"id":"run","from":"satellite","to":"medical","label":"Compare IDs","description":"The tracker test detects a repeated acquisition. The scanner test for the wrong acquisition never ran."},
        {"id":"site","from":"automotive","to":"amr","label":"Compare limits","description":"A host test can check a deadline or distance boundary without measuring the queue or the brakes."}
      ]
    },
    {
      "id":"replay", "title":"Spacecraft: replay", "size":"fit",
      "description":"Telemetry repeats acquisition 4102. The C test repeats sequence 3; it does not replay the telemetry file.",
      "layout":{"kind":"architecture","direction":"down"},
      "nodes":[
        {"id":"reject","label":"Reject replay","technical":"SAT-R01","data":{"kind":"component","role":"input"},"description":"Reject a repeated or backward acquisition sequence even when the packet CRC passes."},
        {"id":"explain","label":"Model a cause","technical":"SAT-R09","data":{"kind":"component","role":"input"},"description":"Poll before DMA completion, then check whether explicit ownership prevents that schedule."},
        {"id":"monitor","label":"Failover passed","data":{"kind":"component","role":"store"},"description":"test_replay_failover_recovery selects the secondary at 150 ms when the primary repeats sequence 3."},
        {"id":"model","label":"Model passed","data":{"kind":"component","role":"store"},"description":"test_descriptor_interleaving reproduces a valid old acquisition in the Python model."},
        {"id":"driver","label":"Driver trace","data":{"kind":"component","role":"external"},"description":"Compare actual descriptor ownership and completion times with the acquisition sequence on the flight configuration."}
      ],
      "edges":[
        {"id":"detect","from":"reject","to":"monitor","label":"C test"},
        {"id":"schedule","from":"explain","to":"model","label":"Python test"},
        {"id":"diagnose","from":"model","to":"driver","label":"Still needed"}
      ]
    },
    {
      "id":"deadline", "title":"Motorway: age limit", "size":"fit",
      "description":"The receiver checks capture age. The authentication service consumes part of that budget.",
      "layout":{"kind":"architecture","direction":"down"},
      "nodes":[
        {"id":"age","label":"Capture age","technical":"AUTO-SW-002","data":{"kind":"component","role":"input"},"description":"With capture at 100 ms, try receipt at 130 ms and again at 131 ms with the next sequence."},
        {"id":"limit","label":"30 ms accepted","data":{"kind":"component","role":"store"},"description":"freshness_boundary accepts sequence 1 at the limit."},
        {"id":"late","label":"31 ms rejected","data":{"kind":"component","role":"store"},"description":"The same test rejects the next sequence. The last accepted sequence remains 1."},
        {"id":"queue","label":"Queue timing","technical":"HSM-SM-02","data":{"kind":"component","role":"external"},"description":"Measure verification under load on the target. Neither assertion measures the assumed 3 ms verification time."}
      ],
      "edges":[
        {"id":"at","from":"age","to":"limit","label":"At limit"},
        {"id":"past","from":"age","to":"late","label":"Beyond"},
        {"id":"measure","from":"limit","to":"queue","label":"Still needed"},
        {"id":"load","from":"late","to":"queue","label":"Still needed"}
      ]
    },
    {
      "id":"identity", "title":"Scanner: read the skip", "size":"fit",
      "description":"The runner recorded a C pass and a Rust skip in the same output. Exit 77 preserves the difference.",
      "layout":{"kind":"architecture","direction":"down"},
      "nodes":[
        {"id":"clock","label":"Clock units","technical":"MED-OS-001","data":{"kind":"component","role":"input"},"description":"Convert a POSIX time to whole microseconds, rounding down."},
        {"id":"scan","label":"Scan identity","technical":"MED-SW-002","data":{"kind":"component","role":"input"},"description":"Accept only frames with the current scan identifier and acquisition epoch."},
        {"id":"adapter","label":"C passed","data":{"kind":"component","role":"store"},"description":"clock_units_and_floor is one of four observed adapter checks."},
        {"id":"skip","label":"Rust skipped","focal":true,"data":{"kind":"component","role":"store"},"description":"identity_and_epoch is in the source. The toolchain was unavailable, so none of the nine Rust tests ran."},
        {"id":"repeat","label":"Gate result","data":{"kind":"component","role":"external"},"description":"Obtain a separate execution record for the gate. A pass there would still leave suppression of a partial volume to test after restart."}
      ],
      "edges":[
        {"id":"convert","from":"clock","to":"adapter","label":"Observed"},
        {"id":"absent","from":"scan","to":"skip","label":"No result"},
        {"id":"execute","from":"skip","to":"repeat","label":"Still needed"}
      ]
    },
    {
      "id":"clearance", "title":"Robot: clearance", "size":"fit",
      "description":"At 1,200 mm of clearance, the requested speed alone would give the wrong answer.",
      "layout":{"kind":"architecture","direction":"down"},
      "nodes":[
        {"id":"speed","label":"Greater speed","technical":"AMR-R03","data":{"kind":"component","role":"input"},"description":"Use the greater of requested and measured speed to calculate the required clearance."},
        {"id":"request","label":"300 mm/s","description":"The command alone would require 1,110 mm in test_calculated_distance."},
        {"id":"actual","label":"1,000 mm/s","description":"Measured speed requires 2,790 mm. test_distance_boundary allows that clearance and rejects 2,789 mm."},
        {"id":"inhibit","label":"Motion denied","focal":true,"data":{"kind":"component","role":"store"},"description":"test_actual_speed_dominates_command passes: 1,200 mm falls short of the clearance for the measured speed."},
        {"id":"brakes","label":"Stopping trials","data":{"kind":"component","role":"external"},"description":"Measure stopping performance with the actual floor, tires, load and brakes before reusing the model’s braking assumption."}
      ],
      "edges":[
        {"id":"command","from":"speed","to":"request","label":"Requested"},
        {"id":"sensor","from":"speed","to":"actual","label":"Measured"},
        {"id":"lower","from":"request","to":"inhibit","label":"Too low"},
        {"id":"higher","from":"actual","to":"inhibit","label":"Governs"},
        {"id":"validate","from":"inhibit","to":"brakes","label":"Still needed"}
      ]
    }
  ]
}
```

The [execution manifest](https://critx.ai/workflow/examples/records/safety-workflows/evidence/manifest.json.txt) lists the tests for each requirement. For a recorded CERT result, [trace an alarm test to two different obligations](/cert/integration/#trace-a-non-pass-to-its-source).

:::heading level=2 id=satellite
Time Out of Orbit
:::

Four months into geostationary service, Mara Vale sees the spacecraft drift near eclipse, yet its primary star tracker reports a steady attitude. In the [telemetry](https://critx.ai/workflow/examples/records/safety-workflows/satellite/telemetry.csv.txt), the packet counter advances from 8102 to 8106 between 100 and 300 ms. Every CRC passes. Why does acquisition 4102 keep arriving?

In [Workflow’s spacecraft project](https://critx.ai/workflow/examples/satellite/), compare the [host tests for `SAT-R01` and `SAT-R09`](https://critx.ai/workflow/examples/satellite/#host-tests) with the [recorded output](https://critx.ai/workflow/examples/records/safety-workflows/evidence/satellite.stdout.txt.txt). The [monitor test](https://critx.ai/workflow/examples/records/safety-workflows/satellite/test_monitor.c.txt) repeats sequence 3, not acquisition 4102. [Trace the handover](/cert/setup/#system) before using the separate [DMA model](https://critx.ai/workflow/examples/records/safety-workflows/satellite/dma_model.py.txt) to explain the flight event.

### Distinguish acquisition time from packet time

Keep the original frames, decoder revision and clock uncertainty together. Compare the secondary tracker with the gyro increments before using the ground reception time to order events. Ask Nessa Corin for the tracker’s reset epoch and counter contract. Without them, the same counter value can mean different things after a reboot.

| Follow this claim | What the record supports |
| --- | --- |
| `SAT-R01`: reject replay | The host monitor checks acquisition progress even with a valid CRC. |
| `SAT-R03` and `SAT-R04`: bound recovery | The example requires three consecutive accepted primary frames to return and requests safe mode after 500 ms of continuous hold. |
| `SAT-R09`: explain the replay | A model reproduces a poll before a DMA transfer completes. It identifies a possible mechanism, not the cause in the flight driver. |

Seven host groups passed. The monitor can select a qualified secondary source; the existing attitude controller and independent safe mode retain their roles. Sera Holt still needs target timing, closed-loop stability, hardware fault tests and an uplink and recovery rehearsal for the exact flight configuration. Mara keeps activation blocked.

:::details summary="What makes the patch applicable to this mission?"
The [mission dossier](https://critx.ai/workflow/examples/satellite/) proposes ECSS software, product assurance, dependability and configuration baselines. Check the mission contract and customer tailoring. The 50 ms invocation period and 100 ms age limit are design allocations; relate them to pointing error under disturbance, inertia and gyro bias before reusing them.
:::

:::heading level=2 id=automotive
The Minority Retort
:::

During an update rehearsal, the automated driving system receives an authenticated trajectory for a scene the vehicle has already left. Can the fallback deliver a newer trajectory in time?

In [Workflow’s motorway project](https://critx.ai/workflow/examples/automotive/), compare the original capture time with the transport timestamp for each path. The two paths cannot settle a disagreement by majority vote, and the design cannot assume an immediate driver takeover.

### Check the shared deadline

Read the [integration contracts](https://critx.ai/workflow/examples/records/safety-workflows/automotive/integration_contracts.json.txt) beside the supervisor results. An updated transport timestamp hides capture age. A shared authentication queue can delay the fallback precisely when the primary fails.

1. Trace [`AUTO-SW-002`](https://critx.ai/workflow/examples/automotive/#host-tests) to `freshness_boundary` in the [supervisor tests](https://critx.ai/workflow/examples/records/safety-workflows/automotive/test_supervisor.c.txt). The supervisor accepts 30 ms and rejects 31 ms without advancing replay state. Check original capture time and boot epoch at the interface.
2. Compare `AUTO-SW-006` with `AUTO-SW-007`. Losing either path latches a minimum risk maneuver on the qualified survivor. Losing that survivor requires the independent emergency path. A fresh packet alone cannot resume automated driving.
3. Compare the 3 ms authentication target with measurements under update traffic. The example has no such measurement. The assumed 100 ms fault-tolerant interval covers capture through actuator response; the queue must fit inside the age budget.

[Eight host groups passed](https://critx.ai/workflow/examples/records/safety-workflows/evidence/automotive.stdout.txt.txt), including 1,024 injected histories. Mina Orrell asks for evidence of resource separation, network and ECU hardware-in-the-loop tests and vehicle controllability. Rina Sorel keeps the update in controlled integration, outside the released configuration.

:::details summary="Which vehicle and update rules apply?"
The [vehicle dossier](https://critx.ai/workflow/examples/automotive/) assumes divided motorways below 60 km/h and specific visibility, weather, marking and curvature limits. Separate malfunction (ISO 26262), functional insufficiency (ISO 21448), cybersecurity (ISO/SAE 21434) and update engineering (ISO 24089). Check jurisdiction and approval scope for UN R155 and R156. Level 3 alone does not establish that the function falls under R157.
:::

:::heading level=2 id=medical
A Scanner, Darkly
:::

After a middleware restart, a bedside MRI scanner labels new frames with the previous session’s identifier. Nora Linden spots the risk: a clinician could read a plausible image that mixes two acquisitions. Did the team test whether the scanner rejects those frames?

In [Workflow’s scanner project](https://critx.ai/workflow/examples/medical/), find `identity_and_epoch` in the [gate source](https://critx.ai/workflow/examples/records/safety-workflows/medical/src/lib.rs.txt) and the [host test list](https://critx.ai/workflow/examples/medical/#host-tests). Compare the entry with the [runner output](https://critx.ai/workflow/examples/records/safety-workflows/evidence/medical.stdout.txt.txt). Which component actually ran?

### Account for the four passes

Jonas Arven proposes checking the scan identifier and acquisition epoch in Rust. A mismatch should latch an abort. Even a correct gate needs a downstream rule: reconstruction, display and export must withhold the incomplete volume.

| Evidence in the [scanner dossier](https://critx.ai/workflow/examples/medical/) | Assessment |
| --- | --- |
| `MED-OS-001` through `004` | Four C groups passed for POSIX clock conversion, invalid input, overflow and a host clock smoke test. |
| `MED-SW-001` through `009` | The historical command exited `77` because Cargo was unavailable. All nine Rust tests were unexecuted, including `identity_and_epoch` and `failure_is_latched`. |
| Complete volume | Neither group demonstrates suppression of an incomplete result after restart. |

Keep that missing execution visible. A later run belongs to a new record. Lena Corven asks for Rust/C linking, target RTOS timing and restart tests across the middleware boundary. Nora needs representative operators to recognize the abort. Ada Meren holds device release pending those results, independent exposure protection and clinical evaluation.

:::details summary="Which intended use does the dossier assume?"
The 64 mT scanner is for bedside brain imaging of stable adult patients. The example excludes emergency diagnosis, autonomous diagnosis, vital-sign monitoring and home use. The manufacturer must justify the proposed EU MDR Class IIa and the separate conservative IEC 62304 software Class C assumption. Use ISO 14971 for the risk controls, IEC 60601-2-33 for MRI-specific safety and IEC 62366-1 for usability. A software lifecycle record cannot validate the assembled scanner.
:::

[Try a test report with a missing member](/cert/setup/#tool). That exercise uses a separate fixture with bound discovery; the scanner’s exit `77` belongs to the historical runner.

:::heading level=2 id=amr
A Maze of Shifting Floors
:::

An autonomous mobile robot still follows the same route between two assembly cells. The floor cleaning process has changed, and the brake inspection is overdue. Mira Dane suspends the route. How much clearance does the robot need now?

In [Workflow’s robot project](https://critx.ai/workflow/examples/amr/), compare the requested 300 mm/s with the measured 1,000 mm/s. At 1,200 mm of clearance, using the command alone would allow motion. Check which speed the model uses and which braking assumption needs a site trial.

### Reassess the stopping envelope

Read the [site and lifecycle records](https://critx.ai/workflow/examples/amr/) against the actual route, floor, load, tires and brakes. The model assumes level, qualified indoor lanes, up to 150 kg at up to 1 m/s. At controlled intersections the speed limit drops to 0.3 m/s.

- [`AMR-R03`](https://critx.ai/workflow/examples/amr/#host-tests) uses the greater of requested and measured speed for clearance. Compare `test_actual_speed_dominates_command` in the [clearance tests](https://critx.ai/workflow/examples/records/safety-workflows/amr/test_envelope.py.txt) with the [host output](https://critx.ai/workflow/examples/records/safety-workflows/evidence/amr.stdout.txt.txt). The wet floor is scripted; the model neither senses friction nor measures braking.
- `AMR-R06` inhibits motion and reset for overdue maintenance. Elin Marr needs measured brake and tire condition, and the site needs physical stopping tests on the changed floor.
- `AMR-R07` prevents restart for the lifetime of the gate instance. Owen Kestrel asks what preserves retirement after reboot or component replacement. For `AMR-R09`, missing operating hours leave the rate unknown.

Eighteen host checks passed. Mira keeps the route suspended until inspection and site acceptance establish the envelope and an authorized operator resets at standstill. Jules Fen retains the separate product-release decision. If stopping performance falls short, revise the installation or operating limits.

:::details summary="What must the site assessor validate?"
Check the driverless industrial truck and installation scope of ISO 3691-4:2023 and the selected ISO 13849-1:2023 control-system method. Validate detection, response and braking together for the site. The Python model cannot establish physical performance, and a draft successor does not replace the applicable baseline.
:::

## Examine another handoff

[Assess the spacecraft handoff](/cert/setup/) or [inspect smaller integrations](/cert/integrations/) with records from flight software, an incubator model and a requirements exchange.
