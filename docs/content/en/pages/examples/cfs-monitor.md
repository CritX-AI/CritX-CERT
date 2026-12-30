+++
title = "cFS monitor: assess a counter wrap"
description = "A spacecraft housekeeping counter moves from 65,534 to 2. Separate 15 passing host C tests, 80 exercised gcov branches, and 13 CBMC properties from six open cppcheck findings and 17 untested NASA cFE service assumptions."
template = "page.html"
slug = "examples/cfs-monitor"
nav = "integrations"
parent_title = "Assess open-source projects"
parent_url = "/cert/integrations/"
flagship = "cfs-monitor"
domain = "NASA core Flight System"
figure = "Housekeeping reaches the monitor through the Software Bus. Age and counter increment produce separate flags."
assurance = ["critx-cert:G3", "critx-cert:G4", "critx-cert:G12", "assurance:DocCert"]
+++

## Separate modular counter wrap from stream freshness

Lower the sample age slider above from six seconds to five: at five seconds the telemetry sample satisfies the freshness budget. Across a 16-bit unsigned boundary, advancing from 65,534 to 2 is a modular delta of four, which the patched monitor accepts when the configured maximum step is four. Two housekeeping readings alone still cannot distinguish a normal four-step rollover from an unannounced processor reset or a full 65,536-packet lapse.

NASA's core Flight System (cFS) provides Software Bus, Time, and Event Services through its core Flight Executive (cFE). In the pinned [cFE functional requirements CSV](../records/cfs-monitor/excerpt/docs/cFE_FunctionalRequirements.csv.txt) (SHA-256 `a882610cd282660c1dc457ee8b4d128f567811767d100812987833a1e1089017`), 414 rows carry explicit requirement IDs while 182 blank-ID rows continue Event Services clauses; the [read-back record](../records/cfs-monitor/delivery/read-back.json.txt) confirms all 2,384 fields survived extraction intact.

## Preserve the 596 cFE service rows across CSV, JSON, and ReqIF

Inspect the multi-hop ReGen conversion below: CSV rows become a typed JSON table before projection into Sphinx-Needs and ReqIF, keeping format-container exclusions separate from the 2,384 preserved cells.

:::project-chain id=cfs-monitor
:::

:::heading level=2 id=trace
Trace `REQ-MON-4` to host tests and untested cFE services
:::

The [locked requirement selection](../records/cfs-monitor/records/selection/set.json.txt) separates ten [local monitor requirements](../records/cfs-monitor/requirements.md.txt) from 17 cFE service assumptions. In [monitor.c](../records/cfs-monitor/app/monitor.c.txt), the [modulo-65,536 patch](../records/cfs-monitor/change/counter-wrap.patch.txt) fixes `REQ-MON-4`, which failed in the [pre-patch GCC run](../records/cfs-monitor/records/before/gcc/tests.xml.txt). All 17 upstream cFE service behaviors — including `cSB4308` packet-wait semantics — remain stubbed on the host in [trace.tsv](../records/cfs-monitor/records/after/trace.tsv.txt).

:::project-note kind=measurement
**Recorded post-patch checks.** All 15 host tests passed under [GCC](../records/cfs-monitor/records/after/gcc/tests.xml.txt) and [Clang with ASan and UBSan](../records/cfs-monitor/records/after/clang-sanitized/tests.xml.txt). [CBMC](../records/cfs-monitor/records/after/cbmc.json.txt) verified 13 single-decision assertions, [gcov](../records/cfs-monitor/records/after/coverage.json.txt) recorded 80 of 80 branches taken across the two application files (branch coverage, excluding stubs and MC/DC), and [cppcheck](../records/cfs-monitor/records/after/cppcheck.sarif.txt) ([summary JSON](../records/cfs-monitor/records/after/cppcheck.json.txt)) reported six diagnostic locations.
:::

## What host evidence establishes vs what CERT leaves open

Note also what the packaged [Workflow frozen run](../records/cfs-monitor/workflow/frozen-run.json.txt) actually executed: it ran a JSON syntax scanner over [subject.json](../records/cfs-monitor/workflow/subject.json.txt), rather than recompiling C code or running NASA cFE on flight hardware.

```regen-diagram
{
  "format": "regen.diagram/1",
  "interactive": false,
  "id": "cfs-cert-assessment",
  "title": "cFS monitor handoff examined by CERT",
  "description": "CERT verifies source-bound coverage and flags SARIF findings, while stubbed cFE services remain outside host test credit.",
  "root": "handoff",
  "views": [
    {
      "id": "handoff",
      "title": "Coverage, SARIF, and stubbed service boundaries",
      "description": "Compare verified application coverage against open cppcheck diagnostics and unexecuted cFE service contracts.",
      "size": "fit",
      "layout": {"kind": "architecture", "direction": "down"},
      "nodes": [
        {"id": "cov", "label": "Coverage record", "technical": "coverage-report", "data": {"kind": "component", "role": "input"}, "description": "Prepared critx.coverage-report/1 record binding exact byte lengths and SHA-256 digests of monitor.c and decision.c alongside gcov line and branch counts."},
        {"id": "sarif", "label": "cppcheck SARIF", "technical": "sarif", "data": {"kind": "component", "role": "input"}, "description": "Contains six static-analysis locations; native SARIF alone does not prove whole-subject scan completion."},
        {"id": "trace", "label": "Trace plan", "technical": "critx.trace-plan", "data": {"kind": "component", "role": "input"}, "description": "Prepared critx.trace-plan/1 record mapping 10 local monitor requirements to 15 GCC/Clang tests; 17 cFE service assumptions have zero test links."},
        {"id": "cert", "label": "CERT readers", "technical": "verify / assess", "focal": true, "description": "Checks source digests, basis-point thresholds, SARIF findings, and recorded requirement links without running GCC or cppcheck."},
        {"id": "local_ok", "label": "App: Pass", "technical": "REQ-MON-1..10", "data": {"kind": "component", "role": "store"}, "description": "15 host tests and 80/80 application branches match the bound C sources."},
        {"id": "scan_gap", "label": "Scan: Open", "technical": "6 findings", "data": {"kind": "component", "role": "store"}, "description": "Unreviewed or error findings and unbound scan scope prevent a clean no-error-findings pass."},
        {"id": "cfe_gap", "label": "cFE: Unknown", "technical": "17 assumptions", "data": {"kind": "component", "role": "external"}, "description": "Host stubs supply bus and time calls; target integration tests with real cFE services remain required."}
      ],
      "edges": [
        {"id": "e1", "from": "cov", "to": "cert", "label": "Source digest"},
        {"id": "e2", "from": "sarif", "to": "cert", "label": "Diagnostics"},
        {"id": "e3", "from": "trace", "to": "cert", "label": "Links"},
        {"id": "e4", "from": "cert", "to": "local_ok", "label": "Verified host"},
        {"id": "e5", "from": "cert", "to": "scan_gap", "label": "Needs review"},
        {"id": "e6", "from": "cert", "to": "cfe_gap", "label": "No cFE test"}
      ]
    }
  ]
}
```

## How the CritX ecosystem connects on this handoff

**Guidelines** forbids downgrading static-analysis findings or stubbed external dependencies to passes (`CX-DOC-CLAIMS`, `CX-DOC-DIAG-WARNING`). **Foundation** binds `monitor.c`, `decision.c`, JUnit reports, `cppcheck.sarif`, and prepared native records (`critx.coverage-report/1` as `coverage.json` and `critx.trace-plan/1`) in `critx.inventory/1`.

**ReGen** transforms the 596-row cFE CSV table through JSON Lines, JSON, Sphinx-Needs, and ReqIF with full read-back verification. **Workflow** provisions the GCC, Clang sanitizer, and CBMC runner environments (`critx-workflow infra`), freezes the [plan](../records/cfs-monitor/workflow/frozen-plan.json.txt), and records the [hold decision](../records/cfs-monitor/workflow/decision.json.txt).

**CERT** verifies `critx.coverage-report/1` file digests and basis-point ratios and evaluates `sarif@2.1.0` under `no-error-findings` offline without invoking a C compiler, coverage tool, or static analyzer.

## Examine coverage and static analysis offline with CERT

Run these commands from a cFS monitor delivery directory containing `inventory.json`, `monitor.c`, `decision.c`, `cppcheck.sarif`, and a prepared `critx.coverage-report/1` native record (`coverage.json`) rather than raw `gcov` JSON output.

1. Audit the delivery inventory first to confirm that the C sources match the exact revision measured by `gcov` and `cppcheck`. Expect exit `0`; on `binding_mismatch` (exit `1`), reject coverage and scan claims until matching source and report pairs arrive.

```sh
critx-cert audit inventory.json --format text
```

2. Verify the prepared `critx.coverage-report/1` coverage record against the bound C files. Expect exit `0` when `monitor.c` and `decision.c` match their recorded byte lengths and SHA-256 digests and satisfy any `minimum_line_percent` or `minimum_branch_percent` basis-point floor; a changed or missing coverage source refuses with exit `2` at `/files/source`, whereas a line or branch threshold breach fails with exit `1` (`below_line_minimum` or `below_branch_minimum`).

```sh
critx-cert verify coverage.json --input inventory.json --reader critx.coverage-report/1 --format text
```

3. Assess the `cppcheck` SARIF report against `monitor.c` under `no-error-findings`. Expect exit `1` whenever error findings, unreviewed suppressions (`suppressed_error_unreviewed`), or unconfirmed scan completion (`Unknown`) remain; pair the SARIF report with a whole-input `critx.run/1` receipt when you must prove the scanner completed over every target file.

```sh
critx-cert assess cppcheck.sarif --input inventory.json --reader sarif@2.1.0 --preset no-error-findings --scan-subject monitor.c --format text
```

:::project-note kind=judgment
**Assessor disposition: hold flight integration.** Credit the modulo-65,536 rollover fix and 80 application branches on host stubs; disposition all six `cppcheck` locations and execute integration tests against real NASA cFE Software Bus and Time Services on target hardware.
:::

[Pinned cFE provenance](../records/cfs-monitor/provenance.json.txt), [upstream notice](../records/cfs-monitor/excerpt/NOTICE.txt.txt), and [Apache-2.0 license](../records/cfs-monitor/excerpt/LICENSE.txt). NASA does not endorse this instructional example.
