+++
title = "Bind originals in an inventory"
description = "Separate independent expectations from producer bytes, declare portable test discovery manifests, and isolate baseline, attempt, and delivery views."
template = "page.html"
slug = "inputs"
nav = "inputs"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Originals and inventories"
+++

Fix the expectations that govern an assessment before opening producer outputs, then bind every examined file by exact byte length and SHA-256 digest in [`critx.inventory/1`](term:inventory). A producer report describes only what ran; comparing two files supplied by the same job cannot expose a test binary omitted from both.

## Separate independent expectations from delivered originals

| Assessment question | Select independently of the delivery | Bind as raw bytes in `critx.inventory/1` |
| --- | --- | --- |
| Sensor freshness and timing | Requirement revision, time base, reboot-epoch rules, and latency budget | Raw telemetry frames, adapter and monitor sources, configuration, and test vectors |
| CI test and scan coverage | Target triple, crate features, tools, expected suites, and scan subjects | Frozen plan, discovery manifest, run receipts, JUnit or OTR XML, SARIF, and coverage JSON |
| Technical review coverage | Required [review units](term:review-unit) and external dispatch-host decision pins | `critx.review/1` record, judged before-and-after source originals, and route admissions/receipts |
| Supplier or deployment exchange | Retained transfer digest, receiver `pins.json`, and loss or workload policy | Delivered ReqIF or IaC manifests, wire packet, mappings, and [ReGen transformation records](/cert/transformation-receipts/) |

An independently chosen policy or discovery list may travel inside the delivery directory for convenience provided you verify its SHA-256 digest against the pin you retained separately.

:::heading level=2 id=discovery
Declare test populations independently of JUnit results
:::

Pass a saved `cargo-nextest` list for Rust targets or bind a closed [`critx.test-discovery/1` manifest](/cert/artifacts/cert-test-discovery-schema.json) for C, C++, Python, or mixed-language suites. List every planned suite alongside its enumeration status (`listed`, `skipped`, or `unavailable`) and exact JUnit `classname` and `name` pairs (using `""` when a report omits `classname`). Keeping an unavailable suite in the manifest prevents a missing compiler from shrinking the denominator, as shown in [A Scanner, Darkly](/cert/examples/medical/):

```json
{
  "format": "critx.test-discovery/1",
  "producer": "cmake-ctest",
  "suites": [
    {
      "suite": "medical-clock-c",
      "status": "listed",
      "cases": [
        {"classname": "clock", "name": "clock_units_and_floor", "ignored": false}
      ]
    },
    {"suite": "medical-gate-rust", "status": "unavailable", "cases": []}
  ]
}
```

Verify the discovery manifest itself against your frozen plan before relying on it; a shared build filter (`XPopulation`) can otherwise exclude a target from discovery and execution alike.

## Bind requirement traces, coverage sources, and local inventories

Every byte binding across CERT and ReGen uses three fields: portable relative `key`, unsigned integer `byte_len`, and 64-character lowercase hexadecimal `sha256` (unprefixed inside `critx.inventory/1`). `critx.trace-plan/1` binds approved requirement sets, mappings, and JUnit or `critx.examination/1` reports; `critx.coverage-report/1` binds the exact source files measured so a post-run edit immediately invalidates coverage credit.

:::heading level=2 id=local-inventory
Create a local inventory when no transfer manifest exists
:::

When examining legacy artifacts without a sender-supplied manifest, write a flat `critx.inventory/1` file at the root of the collection (outside its own `entries` array, sorted by unique portable key) to make your offline checks repeatable:

```json
{
  "format": "critx.inventory/1",
  "entries": [
    {
      "key": "evidence/index-run.txt",
      "byte_len": 67,
      "sha256": "34f11a3ca1640c13622b1fd40ba6436188132e0bf26b3256b20be6f9f75ee31f"
    }
  ]
}
```

Document explicitly that a locally generated inventory seals the files on hand without proving completeness of the original transfer, and never regenerate a sender's inventory to silence a digest mismatch.

## Resolve keys relative to the inventory directory

1. Inspect `examples/assurance-case/inventory.json` in the CERT checkout: every `key` names a forward-slash relative path beneath `examples/assurance-case/`, without `.` or `..` segments, drive letters, or symlinks.
2. Validate `case.json` structurally from the repository root by passing the filesystem path to `--input` and the logical key `case.json` positionally. Expect exit `0` and a passing `native` row; if CERT exits `2` with `supply_artifact` or `fix_input`, confirm that `case.json` is spelled relative to the inventory directory rather than your shell working directory:

```sh
critx-cert report case.json --input examples/assurance-case/inventory.json --reader critx.assurance-case/2 --format text
```

3. Preserve raw bytes across copies and shells: pretty-printing JSON, converting LF to CRLF, or redirecting text through Windows PowerShell 5.1 alters the SHA-256 digest and triggers `binding_mismatch`.

## Isolate baseline, attempt, and delivery views

Lifecycle comparisons often examine multiple revisions of the same logical path (such as `repo/src/lib.rs` before and after a fix in [Compare two recorded runs](/cert/scenarios/#compare-two-recorded-runs)). Putting every revision in one flat folder would overwrite the baseline bytes.

| View role | CLI flag | What the view binds |
| --- | --- | --- |
| Delivery | `--input INVENTORY` | Final delivered files and the primary entry record under examination |
| Baseline | `--view baseline:PLAN=INVENTORY` | Original specification, lock, and source bytes cited by `PLAN` (for example `plan.json`) |
| Attempt | `--view attempt:RUN=INVENTORY` | Exact inputs, receipts, and outputs observed for `RUN` (for example `run-1.json`) |
| Pre-overwrite input | `--view inputs:RUN=INVENTORY` | Input bytes as they stood before `RUN` mutated an output path in place |

CERT never falls back to the delivery view when a required baseline original is absent (`AC-04-3`), and external references inside lifecycle records receive byte-binding checks alone unless you attach an explicit content validator via `--native KEY=FORMAT`.
