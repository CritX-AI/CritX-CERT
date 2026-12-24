+++
title = "A Scanner, Darkly"
description = "After a middleware restart, a bedside MRI scanner tags new frames with a stale session epoch. Four POSIX clock checks passed, while exit 77 skipped all nine Rust gate tests. Keep unexecuted suites visible during offline assessment."
template = "page.html"
slug = "examples/medical"
nav = "examples"
parent_title = "Assess system changes"
parent_url = "/cert/examples/"
flagship = "medical"
figure = "The acquisition gate sits between a portable scanner and the display. Physical exposure protection has a separate path."
+++

## Keep a rejected scan epoch out of clinical review

Send **Scan 42 Epoch 8** in the frame-label gate above, then send **Scan 42 Epoch 7**. Even though the second frame carries the expected epoch, the abort remains latched until you select **New acquisition**. A reconstruction pipeline that clears aborts on the next matching frame can silently blend slices from two bedside scans into one plausible volume.

In the [Rust acquisition gate](../records/safety-workflows/medical/src/lib.rs.txt), `MED-SW-002` requires every incoming frame to match both the active scan identifier and acquisition epoch. `MED-SW-001` rejects future timestamps and frames older than 2,000 microseconds, while `MED-SW-008` latches any rejection across the remainder of the session. Downstream display and export modules must still suppress partial volumes independently, as documented in the [clinical scenario](../records/safety-workflows/medical/scenario.md.txt).

:::project-note kind=measurement
**Recorded host observations.** The [runner output](../records/safety-workflows/evidence/medical.stdout.txt.txt) records four passing C checks for the [POSIX clock adapter](../records/safety-workflows/medical/posix/clock_adapter.c.txt) in [test_clock.c](../records/safety-workflows/medical/tests/test_clock.c.txt). Because the host lacked a Rust toolchain, the script exited with status `77`, leaving all nine Rust gate tests — including `identity_and_epoch` and `failure_is_latched` — unexecuted in [verification-status.json](../records/safety-workflows/medical/verification-status.json.txt).
:::

:::details summary="Why four passing C clock checks cannot support the acquisition gate"
`clock_units_and_floor` and `clock_overflow_preserves_output` verify integer microsecond conversion and error-preservation on POSIX `timespec` inputs (`MED-OS-001` through `MED-OS-004`). They exercise zero lines of `src/lib.rs`, establish no shared time base across a middleware restart, and verify no partial-volume suppression on the clinician display. Consult the [standards register](../records/safety-workflows/medical/sources.json.txt) for the proposed IEC 62304 Class C, ISO 14971, IEC 60601-2-33, and IEC 62366-1 boundaries.
:::

## What host evidence establishes vs what CERT leaves open

A pipeline that inspects only JUnit XML produced by tools that succeeded can mistake four C passes for a clean build. Binding an independent [`critx.test-discovery/1`](/cert/inputs/#discovery) manifest forces CERT to account for the unavailable Rust suite explicitly.

```regen-diagram
{
  "format": "regen.diagram/1",
  "id": "medical-cert-assessment",
  "title": "Scanner test reconciliation under CERT",
  "description": "Independent discovery prevents an unavailable Rust compiler (exit 77) from shrinking the required test population.",
  "root": "reconcile",
  "views": [
    {
      "id": "reconcile",
      "title": "Discovery manifest vs partial JUnit report",
      "description": "Four passing C clock cases coexist with an unavailable Rust gate suite and an open display-integration boundary.",
      "size": "fit",
      "layout": {"kind": "architecture", "direction": "down"},
      "nodes": [
        {"id": "discovery", "label": "Discovery list", "technical": "test-discovery/1", "data": {"kind": "component", "role": "input"}, "description": "Declares medical-clock-c (listed, 4 cases) and medical-gate-rust (unavailable, 9 required cases frozen in plan)."},
        {"id": "junit", "label": "Observed JUnit", "technical": "clock.xml", "data": {"kind": "component", "role": "input"}, "description": "Contains only the four POSIX clock adapter results that ran before exit 77."},
        {"id": "cert", "label": "CERT test", "technical": "required-tests", "focal": true, "description": "Joins observed JUnit members against the independent discovery population offline."},
        {"id": "clock", "label": "Clock: Pass", "technical": "MED-OS-001..004", "data": {"kind": "component", "role": "store"}, "description": "Four test-member rows pass for microsecond conversion and overflow handling."},
        {"id": "gate", "label": "Gate: Unknown", "technical": "unavailable", "data": {"kind": "component", "role": "store"}, "description": "Required suite row stays Unknown (suite_not_listed:unavailable) and withholds verification credit for MED-SW-001..009 (exit 1)."},
        {"id": "display", "label": "Display: Open", "technical": "restart check", "data": {"kind": "component", "role": "external"}, "description": "Requires end-to-end restart testing showing incomplete volumes never reach clinical review."}
      ],
      "edges": [
        {"id": "e1", "from": "discovery", "to": "cert", "label": "Expected list"},
        {"id": "e2", "from": "junit", "to": "cert", "label": "Observed XML"},
        {"id": "e3", "from": "cert", "to": "clock", "label": "4 C cases"},
        {"id": "e4", "from": "cert", "to": "gate", "label": "Skipped suite"},
        {"id": "e5", "from": "gate", "to": "display", "label": "Still needed"}
      ]
    }
  ]
}
```

## How the White Rabbit suite connects on this handoff

**Guidelines** requires failed, refused, and unrun checks to stay distinct (`CX-DOC-DIAG-WARNING`), forbidding any downgrade of missing test execution to a warning or pass. **Foundation** seals the independent discovery manifest, C JUnit output, and `verification-status.json` inside `critx.inventory/1`.

**ReGen** converts the `proposed` Sphinx-Needs requirements into ReqIF and SysML v2 while keeping requirement lifecycle attributes distinct from verification outcomes. **Workflow** provisions pinned Rust and C runner environments via `critx-workflow infra` and freezes both expected test populations in the plan before execution begins.

**CERT** reconciles `critx.test-discovery/1` against the JUnit report offline without invoking `cargo` or `cc`. The unavailable Rust suite produces a required `Unknown` obligation (`suite_not_listed:unavailable`) and exit `1`, blocking IEC 62304 verification credit for `MED-SW-001` through `MED-SW-009`.

## Examine the scanner handoff offline with CERT

Use `critx-cert test` to expose an unavailable or omitted binary in a mixed-language delivery, and practice the exact failure pattern on the disposable report fixture in the CERT checkout.

1. Unpack the synthetic two-binary report fixture into a fresh `report-inputs` directory from the CERT repository root. Expect exit `0` and generated inventories under `report-inputs/`; if `report-inputs` already exists, choose a clean output path rather than overwriting prior evidence.

```sh
python3 examples/report-inputs/prepare.py report-inputs
```

2. Reconcile the saved JUnit report (`suite.xml`) against its bound discovery list (`list.json`), where binary `B` has no recorded execution result. Expect exit `1` with `test-coverage` `Fail: missing_result` and `test-member` `Unknown: missing_member` for `B` alongside `Fail: divergent` for `A`; on exit `2`, check the `--input` path and `--discovery` key.

```sh
critx-cert test suite.xml --input report-inputs/reports/inventory.json --reader nextest-junit --preset required-tests-passed --discovery list.json --format text
```

3. On a real mixed C and Rust medical delivery with a portable [`critx.test-discovery/1` manifest](/cert/inputs/#discovery) marking `medical-gate-rust` as `unavailable`, run the JUnit reconciliation below. Expect exit `1` and a required `Unknown` row (`suite_not_listed:unavailable`); obtain a new attempt inventory built with the pinned Rust toolchain instead of patching the historical record.

```sh
critx-cert test clock.xml --input inventory.json --reader junit --preset required-tests-passed --discovery discovery.json --format text
```

:::project-note kind=judgment
**Assessor disposition: block device release.** Credit only the four POSIX clock checks on host inputs; require an observed Rust gate execution record, C/Rust FFI integration tests across middleware restarts, and operator usability validation of latched abort states.
:::

## Trace `MED-SW-002` across Sphinx-Needs, ReqIF, and SysML v2

Compare the Sphinx-Needs source specification with its ReqIF exchange package and SysML v2 architecture projection below; `proposed` marks requirement maturity rather than verification status.

:::project-chain id=medical
:::
