+++
title = "Assess system changes"
description = "Interactive receiving-side workbenches for four cyber-physical changes: reconstruct each incident, inspect requirement conversions, and trace where host evidence stops."
template = "page.html"
slug = "examples"
nav = "examples"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Assess system changes"
+++

:::lead
Open any of the four engineering incidents below to exercise its interactive scene explorer, replay or fault instrument, requirement-to-model conversion trace, and offline `critx-cert` assessment steps.
:::

Each project pairs a safety-critical requirement change with recorded host observations from a C, Rust, or Python harness. Your task on the receiving side is to separate what the host run demonstrated from the target measurements, omitted suites, or changed site conditions that still block deployment.

## Open an interactive system workbench

:::native-projects engineering=true
:::

:::heading level=2 id=host-evidence
Trace host evidence to its limits
:::

Select a system in the diagram below and choose **Open** (or focus a box and press **Shift+Enter**) to drill into its requirement-to-test trace. **Still needed** marks the physical or target observation that no host run in the bundle supplies.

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

### Which CERT check exposes each gap

Each workbench pairs the corpus records in the [execution manifest](records/safety-workflows/evidence/manifest.json.txt) and [traceability report](records/safety-workflows/evidence/traceability.md.txt) with the exact CERT reader that keeps missing target or toolchain evidence visible.

| Workbench | Offline CERT check | Gap kept visible |
| --- | --- | --- |
| [Time Out of Orbit](/cert/examples/satellite/) | `critx-cert verify trace.json --reader critx.trace-plan/1 --input inventory.json` | Host C failover and a Python DMA simulation leave flight-driver descriptor ownership and 500 ms pointing stability unexamined. |
| [The Minority Retort](/cert/examples/automotive/) | `critx-cert test timing.xml --reader junit --discovery discovery.json --input inventory.json` | Eight host transition groups leave the 3 ms `HSM-SM-02` verification-queue limit under update traffic unmeasured. |
| [A Scanner, Darkly](/cert/examples/medical/) | `critx-cert test clock.xml --reader junit --discovery discovery.json --input inventory.json` | After exit `77` on a missing Rust compiler, `critx.test-discovery/1` keeps `medical-gate-rust` visible as `suite_not_listed:unavailable` (exit `1`). |
| [A Maze of Shifting Floors](/cert/examples/amr/) | `critx-cert assurance-case-check case.json --input inventory.json` | Changed floor surfactant and overdue brake maintenance leave physical stopping trials and inspection goals undeveloped (exit `1`). |

:::heading level=2 id=satellite
Time Out of Orbit: spacecraft pointing handover
:::

Packets 8102 through 8106 pass every CRC while Tracker A repeats acquisition 4102 at eclipse entry. Six C monitor groups and one Python DMA simulation pass on the host, yet none establishes whether the flight driver suffered a descriptor race or whether gyro hold maintains pointing margin. [Open the interactive spacecraft workbench](/cert/examples/satellite/) or walk through the [step-by-step handover audit](/cert/setup/#system).

:::heading level=2 id=automotive
The Minority Retort: motorway planner arbitration
:::

Gateway middleware refreshes transport timestamps on an old trajectory while two planners disagree without time for driver takeover. Host tests verify the 30 ms capture-age boundary (`AUTO-SW-002`) and 1,024 fault histories, leaving target HSM queue latency under update load (`HSM-SM-02`) and common-cause channel separation open. [Open the interactive motorway workbench](/cert/examples/automotive/).

:::heading level=2 id=medical
A Scanner, Darkly: bedside MRI session gate
:::

After a middleware restart, new scan frames carry a previous acquisition epoch. Four POSIX C clock checks pass while a missing Rust compiler exits `77` and skips all nine Rust gate tests, leaving `MED-SW-001` through `MED-SW-009` unexecuted. [Open the interactive scanner workbench](/cert/examples/medical/).

:::heading level=2 id=amr
A Maze of Shifting Floors: factory stopping envelope
:::

A tote robot keeps its familiar route after a floor-cleaning change and a lapsed brake inspection. Eighteen Python tests confirm that measured speed dominates requested speed (`AMR-R03`), while physical stopping performance on the treated floor remains unmeasured. [Open the interactive robotics workbench](/cert/examples/amr/) or continue to the [open-source project assessments](/cert/integrations/).
