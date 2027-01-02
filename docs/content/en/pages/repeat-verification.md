+++
title = "Repeat verification steps"
description = "Check recorded C, C++ and Rust results offline, then compare a selected step with fresh output from a local tool on a verified copy."
template = "page.html"
slug = "repeat-verification"
nav = "repeat-verification"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Repeat verification steps"
assurance = ["critx-cert:G16", "critx-cert:G17", "critx-cert:G19", "critx-cert:G20", "assurance:Recipes", "assurance:RecipeExamine", "assurance:RecipeRepeat"]
+++

Use a verification recipe to check recorded results for missing tests, unresolved properties and changes to the inputs. Repeat a step when you also need an independent observation on the same inputs.

```regen-diagram
{
  "format": "regen.diagram/1",
  "id": "cert-producer-boundary",
  "title": "Recorded and repeated verification",
  "description": "Only an explicit CLI request can start a verifier. Both paths use the same readers.",
  "root": "execution",
  "views": [{
    "id": "execution",
    "title": "Explicit tool execution boundaries",
    "description": "An offline finding concerns supplied bytes. A repeated step adds an observation on a verified copy.",
    "size": "fit",
    "layout": {"kind": "architecture", "direction": "down"},
    "nodes": [
      {"id": "delivery", "label": "Inventory and recipe", "technical": "critx.inventory", "data": {"kind": "component", "role": "input"}, "description": "Select the recorded inputs and outputs by key, length and SHA-256."},
      {"id": "tools", "label": "Caller selects tools", "technical": "--tool DRIVER=/abs/path", "data": {"kind": "component", "role": "input"}, "description": "Supply one trusted executable for each selected driver."},
      {"id": "verify", "label": "critx-cert verify", "technical": "Zero tools started", "focal": true, "description": "The CLI, MCP server and library examine the inventory and recorded outputs without starting a producer."},
      {"id": "repeat", "label": "critx-cert repeat", "technical": "--allow-exec", "focal": true, "description": "Only the CLI stages verified copies and invokes the explicitly selected tool."},
      {"id": "observed", "label": "Recorded obligations", "data": {"kind": "component", "role": "store"}, "description": "Read which tests, properties and bindings passed and which remain open."},
      {"id": "compared", "label": "Independent comparison", "data": {"kind": "component", "role": "store"}, "description": "Recheck the inputs and compare fresh output with the recorded result under the same reader."}
    ],
    "edges": [
      {"id": "delivery-verify", "from": "delivery", "to": "verify", "label": "Originals"},
      {"id": "delivery-repeat", "from": "delivery", "to": "repeat", "label": "Verified copy"},
      {"id": "tools-repeat", "from": "tools", "to": "repeat", "label": "Driver path"},
      {"id": "verify-observed", "from": "verify", "to": "observed", "label": "Findings"},
      {"id": "repeat-compared", "from": "repeat", "to": "compared", "label": "Fresh output"}
    ]
  }]
}
```

## Inspect the recorded results offline

For a delivery with a CTest report and a verification recipe, run these commands from the directory above `delivery/`. The recipe names the recorded reports and binds the delivery inventory by length and SHA-256.

```sh
critx-cert report reports/ctest.xml --reader ctest-xml --input delivery/inventory.json
critx-cert verify verification.json --reader critx.verification-recipe/1 --input delivery/inventory.json --format text
```

The first command decodes the CTest dashboard XML. Inspect `options.reports[].observations.runs` for the completed subjects, omissions, locations and individual outcomes. The second command checks every step, including the recorded input and output bindings. A missing output, a failed test and an uncovered property each leave a required row unmet.

Select `critx.verification-recipe/1` explicitly with `verify`, `analyze` or `validate`. These paths use the same offline examiner in the CLI, MCP server and Rust library. File names, extensions and embedded format strings never trigger execution.

| Evidence | Reader | What earns credit in a recipe |
| --- | --- | --- |
| C or C++ tests | `ctest-xml`, `junit` | A closed, nonempty report with passing cases and no missing or skipped obligations. Use `junit` for CTest’s `--output-junit` export. |
| Rust or mixed test suites | `nextest-junit`, `junit`, `otr@1` | Each case passes. An Open Test Reporting history must close all started nodes and include a successful leaf. |
| Static analysis | `clang-tidy`, `cppcheck-xml`, `sarif@2.1.0` | Positive completion and no errors or unresolved findings. A bound lint context can account for existing sites. |
| Bounded model checking | `cbmc-json`, `kani-json` | A successful overall result, verified properties and all requested unwinding and reachability checks. An unknown property leaves the step incomplete. |
| Mechanical proof | `critx-proof-receipt/1` | A proved disposition, bound configuration and execution evidence, checked assumptions and the requested theorem IDs. V5 also requires a separate agreement result. |

The `junit` and `nextest-junit` readers determine case outcomes from execution status and `failure`, `error` and `skipped` elements and do not treat optional XML `assertions` attributes as evidence of assertion counts.

A successful SARIF invocation establishes `invocation_only` completion. The `artifacts` list can include inputs and outputs. Listing a file there supplies no evidence that the analyzer finished checking it. CERT records those paths in `reported_artifacts` and flags a nonempty list disjoint from the step inputs.

Use `--scan-subject sensor.cc` on an offline recipe to require completion for a bound source. Repeat the option for each required source. Only a reader that reports completed subjects can establish `per_subject` completion. Inspect `completed_subjects` in the step detail. A standard SARIF invocation alone leaves this check unmet even when it reports no errors. Raw Clang-Tidy and Cppcheck diagnostics supply no positive completion signal in ReGen 2.2.

:::details summary="Bind a recipe, expected subjects and proof evidence"
[CritX Foundation](https://critx.ai/foundation/) defines the recipe and inventory. A detached recipe must pin the exact inventory you pass to `--input`. Keep the recipe beside that inventory to avoid a circular digest. If you select an outer package inventory, it must bind both the recipe and its input inventory by key, length and SHA-256. Each step binds `inputs` and each output’s `recorded` bytes. The separate `output_relpath` names the fresh product in the work directory.

Use `--discovery discovery.json` with offline examination or `repeat` for a test step that binds that list as an input. For CTest dashboard XML, use suite `ctest`, an empty class and the full test name when available. CERT checks both recorded and fresh reports against the same original manifest. Inspect `discovery_bindings` for its key, length and SHA-256. A true `population_checked` records that CERT performed the check. Read the obligations for its outcome.

The step’s `population_basis` distinguishes reconciliation with discovery (`discovery_reconciled`) from checks of named tests (`explicit_requirements`). With neither, `observed_subset_only` limits parity to reported cases. Two filtered reports can agree while omitting the same test.

Pass `--lint-context lint.json` for a static analysis step that binds the context, sources and justification classes. CERT checks the report binding and resolves each primary byte span to a single item in the selected baseline. Unresolved locations withhold credit.

In the step’s `requirements` list, CERT recognizes `test:NAME` and `property:ID` as explicit expectations. Other references retain their requirement identity. A declared unwind bound must match a literal `--unwind N` or `--default-unwind N` argument. At every strength, `forbid_sorry_axioms` requires an empty `assumptions` list in each proof receipt, even when the step requires no mechanical tie.

V4 requires both `require_reachability_cover` and `require_unwinding_assertions`. Each claimed property needs a satisfied cover and a passing unwinding assertion for its harness. An explicit check owner takes precedence over an ID prefix. Ordinary assertions supply neither witness. For example, `property:sensor::range` can share `sensor.cover` and `sensor.unwind` with other properties of `sensor`. Compare `requested_strength` with `substantiated_strength` and follow each entry in `property_witnesses` to the IDs in `witnesses_by_harness`.

For a V5 transfer, set `forbid_sorry_axioms` and `require_mechanical_tie`. Use the `proof` output role for the receipt that establishes every requested theorem. A model-checker property with the same ID cannot supply that theorem. The separate `agreement` receipt must establish `exhaustive-agreement` for the same model, inputs, effective configuration and execution bounds. Identify at least one implementation input by its step key, length and digest. Its bytes must be distinct from the supporting artifacts, including the execution observation. Neither receipt may leave assumptions, limitations or exclusions open. CERT checks these recorded claims and their bindings. Assess the actual domain, including encodings and rejected inputs, against the production implementation.
:::

:::heading level=2 id=target-observations
Check recorded measurements and probe effects
:::

Use `verify`, `analyze` or `validate` to check a single declaration against the originals in `--input`. A detached declaration pins the selected inventory. For a packaged declaration, the outer inventory must bind the declaration, its inner inventory and every original. Each original must also match its entry in the inner inventory.

`report` checks the declaration’s structure and invariants. `assess` applies your policy to inventoried records. A valid declaration alone supplies no sample or trace comparison.

```regen-diagram
{
  "format": "regen.diagram/1",
  "interactive": false,
  "id": "cert-target-evidence",
  "title": "Target and probe observations",
  "description": "A channel pass, a changed control result and a missing hardware observation answer different questions.",
  "root": "evidence",
  "views": [{
    "id": "evidence",
    "title": "Independent obligations",
    "description": "These examples can coexist. Each required failure or unknown keeps the examination incomplete.",
    "size": "fit",
    "layout": {"kind": "data_flow", "lanes": [{"id": "samples", "label": "Channels"}, {"id": "traces", "label": "Probes"}, {"id": "environment", "label": "Environment"}], "steps": [{"id": "source", "label": "Bound evidence"}, {"id": "check", "label": "Check"}, {"id": "result", "label": "Example outcome"}]},
    "nodes": [
      {"id": "stream", "label": "Device or SIL samples", "group": "samples", "stage": "source", "data": {"kind": "component", "role": "input"}, "description": "The target measurement binds the stream to a build, stimulus and clock domain."},
      {"id": "limits", "label": "Scaled budgets", "group": "samples", "stage": "check", "description": "Check every channel and count against its declared inclusive bounds. A breach fails that channel."},
      {"id": "pass", "label": "Pass", "group": "samples", "stage": "result", "data": {"kind": "component", "role": "store"}, "description": "All observed values fit and the sample count reaches the minimum. The environment has its own row."},
      {"id": "pair", "label": "Paired traces", "group": "traces", "stage": "source", "data": {"kind": "component", "role": "input"}, "description": "The same corpus exercises an uninstrumented build and a distinct instrumented build."},
      {"id": "outputs", "label": "Control behavior", "group": "traces", "stage": "check", "description": "Compare decisions, outputs, final state, latch and exit code after checking exact ordered coverage."},
      {"id": "fail", "label": "Fail", "group": "traces", "stage": "result", "data": {"kind": "component", "role": "store"}, "description": "A changed control output or fault latch fails behavior. A breached timing budget fails the timing row separately."},
      {"id": "sil", "label": "Simulation record", "group": "environment", "stage": "source", "data": {"kind": "component", "role": "input"}, "description": "Either declaration can describe a software simulation."},
      {"id": "minimum", "label": "Target required", "group": "environment", "stage": "check", "description": "Compare the declared environment with the required bench or device."},
      {"id": "unknown", "label": "Unknown", "group": "environment", "stage": "result", "data": {"kind": "component", "role": "store"}, "description": "The required hardware observation is missing even when simulated samples and paired traces agree."}
    ],
    "edges": [
      {"id": "stream-limits", "from": "stream", "to": "limits", "label": "Values"},
      {"id": "limits-pass", "from": "limits", "to": "pass", "label": "In bounds"},
      {"id": "pair-outputs", "from": "pair", "to": "outputs", "label": "Pairs"},
      {"id": "outputs-fail", "from": "outputs", "to": "fail", "label": "Divergence"},
      {"id": "sil-minimum", "from": "sil", "to": "minimum", "label": "SIL"},
      {"id": "minimum-unknown", "from": "minimum", "to": "unknown", "label": "Below level"}
    ]
  }]
}
```

### Check a sample stream

Select `critx.target-measurement/1` for an artifact, stimulus and sample stream recorded in one clock domain. CERT reads header-bearing CSV or JSON Lines objects using the declared column names. Sequence numbers must increase strictly. Timestamps may repeat but must never decrease. A duplicate CSV column, a ragged record or a missing field fails the stream.

Each channel declares a minimum population, a unit, a decimal scale and at least one inclusive bound. CERT converts the original decimal spelling to a scaled integer, rejecting excess precision and overflow. At scale 100, a reading of `-3.50` compares as `-350`. Inspect `options.target_measurement.channels` for the count, extrema and requirement IDs by channel.

### Compare a build with and without probes

Select `critx.instrumentation-equivalence/1` for two distinct builds, the stimulus corpus and both traces. Each trace must cover the entire corpus in its original order. A common omission in both traces still fails coverage. CERT compares the decision, outputs, final state, fault latch and exit code for each stimulus. The behavior row names the first divergence. `options.instrumentation_equivalence.comparison` records the total.

Probe counts and durations may differ. With a timing budget, CERT checks the original deadline, the instrumented deadline when required, and the positive overhead on each pair. A faster instrumented observation contributes zero overhead. A missing `elapsed_us` leaves timing `Unknown` unless CERT observes a breach. A breach produces `Fail` and names the first offending stimulus, even if the other trace lacks a duration. Both outcomes exit `1`.

In `comparison.timing`, `cx_verify_equiv_timing_satisfied` requires a policy that enforces both deadlines, both runs within the deadline and every pair within the overhead budget. A weaker policy can pass its own timing row while this field remains false. The isolation declaration must exclude shared mutable control state and control-loop allocation. Trace agreement alone cannot verify the probe implementation or establish worst-case execution time.

### Read the environment row separately

The supported levels in increasing order are software-in-the-loop simulation (`sil_simulation`), a hardware-in-the-loop bench (`hil_bench`) and an embedded target (`embedded_target`). Check that the declaration requests the level your claim needs. With no minimum, the row reports the declared observation. Below the requested minimum, the row stays `Unknown` and CERT exits `1`. A budget breach or changed control result produces `Fail` even if the required target observation is also missing.

The [scanner walkthrough](/cert/examples/medical/) pairs passing samples with an unmet target requirement and isolates a changed abort latch in a separate trace.

## Repeat a selected step

To repeat the C++ step named `cpp-tests`, supply a trusted local executable for the declared `ctest` driver. The selected tool must accept the recipe’s literal arguments and write the expected files. Use a regular executable at an absolute path, including the drive on Windows.

```sh
critx-cert repeat verification.json --input delivery/inventory.json --step cpp-tests --allow-exec --tool ctest=/opt/verification/bin/ctest --work-dir cpp-observation --timeout-secs 120 --format json
```

Omit `--step` to repeat every step in recipe order. Supply one `--tool DRIVER=ABS_PATH` for each selected driver, such as `cbmc`, `kani`, `cargo-nextest` or `lean`. CERT hashes the selected executable before and after execution. It refuses a mismatch with a declared SHA-256 pin or a change during execution. Compare `observed_executable_sha256` with `declared_executable_sha256`. Without a pin, `tool_pin_status` is `absent_declaration_only` and `tool_pin_matched` is false even when the reports agree.

CERT verifies the full inventory before copying files. It leaves fresh destinations absent and checks input digests again after the process exits. Omit `--work-dir` to discard the temporary copy. A retained directory must be new or empty and outside the inventory directory. Multiple steps use separate numbered subdirectories.

For proof receipts, the semantic digest includes the effective configuration and every binding in `execution.bounds`. Changing a bound prevents parity even when both runs prove the same theorem. Only the execution start and completion timestamps are omitted from this comparison.

The CLI invokes the selected tool directly with a cleared environment, C locale, UTC and isolated home and temporary directories. The recipe’s environment allowlist imports no ambient values. CERT never searches `PATH` for a driver. The copied directory isolates files during normal tool use. The executable, its handling of arguments and any project code it runs have the caller’s host privileges. Use a trusted runner appropriate for that code.

| Exit | Result | What to inspect |
| --- | --- | --- |
| `0` | Every selected step reached `IndependentParity` | Compare the recorded and fresh SHA-256 values in `options.steps[].outputs`. Different bytes can preserve the same identities, outcomes and coverage. |
| `1` | Execution, evidence or parity fell short | Read the step verdict, process outcome and both sets of output obligations. Keep the earlier examination alongside the new result. |
| `2` | Refused request or output failure | Check `pointer` and `next` for a missing opt-in, invalid tool, unsafe path, inventory mismatch or limit. |

:::details summary="Execution and input limits"
Foundation limits recipes to 1 MiB and 256 steps. Each step accepts up to 128 arguments, 64 environment names and 1,024 combined input and recorded output bindings. The ordinary [artifact and JSON limits](/cert/features/) also apply. Staged copies share the aggregate artifact budget.

The timeout defaults to 300 seconds. Select 1 through 3,600 seconds with `--timeout-secs`. The shorter of this value and the recipe timeout applies. CERT stops the child on timeout or stream overflow. Each of stdout and stderr is limited to 16 MiB and discarded. A tool that normally prints results needs a file output option or a caller-selected adapter that writes the declared path.
:::

## Choose evidence for the engineering claim

[CritX Guidelines](https://critx.ai/guidelines/) define verification strength. [CritX Workflow](https://critx.ai/workflow/) records the selected work, tool inputs and observations. CERT checks the delivered evidence against the declared obligations. Repetition adds an observation on the selected host. It cannot raise the strength of the underlying method.

| Strength | Scope of a supported claim |
| --- | --- |
| V1 | Independent review addresses design and rule conformance. |
| V2 | Specification-derived tests cover the cases actually exercised. |
| V3 | Systematic testing covers declared input classes, boundaries and platform configurations. |
| V4 | A bounded proof covers the stated domain and assumptions with reachability and unwinding checks. |
| V5 | A deductive proof covers its contract. Transferring a separate model’s theorem to shipped code requires exhaustive mechanical agreement. |

For a dependable tool, compare accepted and rejected inputs across supported builds. For a safety-critical system, distinguish software results from target timing, hardware behavior and operational evidence. A host repetition cannot supply an absent target observation. Domain acceptance and release authority remain with the responsible people.
