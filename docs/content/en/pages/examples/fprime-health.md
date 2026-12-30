+++
title = "F Prime Health: assess an early return"
description = "NASA F Prime’s Health component counts scheduler cycles before emitting warning and fatal events. Eleven GoogleTest cases pass, yet WarningTlm returns before its cycle-count and warning assertions."
template = "page.html"
slug = "examples/fprime-health"
nav = "integrations"
parent_title = "Assess open-source projects"
parent_url = "/cert/integrations/"
flagship = "fprime-health"
domain = "NASA flight software framework"
figure = "Run enters Svc.Health from the scheduler. PingSend reaches the monitored task, and PingReturn carries its asynchronous reply."
assurance = ["critx-cert:G4", "critx-cert:G12", "assurance:DocCert"]
+++

## Count scheduler cycles and inspect threshold precedence

Set three outstanding scheduler calls in the trial control above and trace the ping key from `PingSend` through `PingReturn`. A matching asynchronous reply resets the counter; a warning leaves the ping active until a reply arrives or the fatal limit trips.

NASA's F Prime framework connects flight software components through typed ports. While the [`Svc.Health` software design document](../records/fprime-health/excerpt/Svc/Health/docs/sdd.md.txt) (SHA-256 `8ec248236ee14bf01a372396c3a0d3f22ae5096e1bc67012cb5f1ed7db7659bc`) describes a countdown, the [implementation notes](../records/fprime-health/figure-data.json.txt) show an upward cycle counter compared against the fatal threshold before the warning threshold; equal thresholds therefore skip the warning event completely.

## Trace the seven requirement references across Sphinx-Needs and ReqIF

The [extracted requirement index](../records/fprime-health/records/requirements.json.txt) preserves design IDs, source lines, and verification methods. Inspect how ReGen carries the editorial Sphinx-Needs index through ReqIF below; always ship the original SDD alongside that index because the titles alone do not state the full behavioral contract.

:::project-chain id=fprime-health
:::

:::heading level=2 id=trace
Follow `HTH-002` through `ISF-HTH-002` to line 181 of `HealthTester.cpp`
:::

The component design names `HTH-002`, whereas [HealthTester.cpp at line 175](https://github.com/nasa/fprime/blob/f22ce8f2f2943e641d454e9daa7f129e6c878d32/Svc/Health/test/ut/HealthTester.cpp#L175) annotates `ISF-HTH-002`. A human reviewer recorded the [seven identifier correspondences](../records/fprime-health/mapping.json.txt) explicitly rather than guessing from substring prefixes.

:::project-note kind=measurement
**Recorded GoogleTest run and assertion gap.** All eleven cases in [health.xml](../records/fprime-health/records/native/health.xml.txt) passed. Seven cases carry [requirement markers](../records/fprime-health/records/markers.json.txt) in [trace.tsv](../records/fprime-health/records/trace.tsv.txt); four carry none. At [HealthTester.cpp, line 181](https://github.com/nasa/fprime/blob/f22ce8f2f2943e641d454e9daa7f129e6c878d32/Svc/Health/test/ut/HealthTester.cpp#L181), `WarningTlm` executes an early `return` before its cycle-count and warning-event assertions, unlike `FaultTlm` (lines 216–221).
:::

## What recorded traces establish vs what review must verify

Automated XML reconciliation and requirement-link checks prevent disabled tests and unreviewed prefix guesses from earning credit; they cannot read inside a passing C++ test body to notice an early `return`. Combining CERT's trace verification with a byte-bound review keeps both layers explicit.

```regen-diagram
{
  "format": "regen.diagram/1",
  "interactive": false,
  "id": "fprime-cert-assessment",
  "title": "F Prime Health verification and review boundary",
  "description": "CERT checks JUnit execution attributes, recorded trace links, and saved review findings on HealthTester.cpp.",
  "root": "boundary",
  "views": [
    {
      "id": "boundary",
      "title": "Why a passing XML row still needs assertion review",
      "description": "Follow HTH-002 through trace verification and Review Studio analysis.",
      "size": "fit",
      "layout": {"kind": "architecture", "direction": "down"},
      "nodes": [
        {"id": "reqs", "label": "Requirements", "technical": "requirement-set", "data": {"kind": "component", "role": "input"}, "description": "Prepared regen.requirement-set/1 record binding HTH-001..007 to sdd.md and mapping.json."},
        {"id": "xml", "label": "GoogleTest XML", "technical": "health.xml", "data": {"kind": "component", "role": "input"}, "description": "Eleven executed cases paired with a prepared discovery.json manifest; CERT rejects status=notrun or disabled attributes."},
        {"id": "review", "label": "Saved review", "technical": "critx.review", "data": {"kind": "component", "role": "input"}, "description": "Prepared critx.review/1 record on HealthTester.cpp with a blocking finding on WarningTlm's early return at line 181."},
        {"id": "cert", "label": "CERT readers", "technical": "test / verify / analyze", "focal": true, "description": "Enforces recorded trace origin in a prepared critx.trace-plan/1 record, JUnit execution status, and open review blockers without running GoogleTest."},
        {"id": "linked", "label": "Link: Pass", "technical": "recorded", "data": {"kind": "component", "role": "store"}, "description": "Confirmed human mapping HTH-002 -> ISF-HTH-002 -> WarningTlm; inferred links earn zero credit."},
        {"id": "blocker", "label": "Review: Fail", "technical": "WarningTlm:181", "data": {"kind": "component", "role": "store"}, "description": "Open blocking finding prevents warning-telemetry verification credit until the early return is removed and retested."}
      ],
      "edges": [
        {"id": "e1", "from": "reqs", "to": "cert", "label": "Approved IDs"},
        {"id": "e2", "from": "xml", "to": "cert", "label": "XML cases"},
        {"id": "e3", "from": "review", "to": "cert", "label": "Judgments"},
        {"id": "e4", "from": "cert", "to": "linked", "label": "Trace check"},
        {"id": "e5", "from": "cert", "to": "blocker", "label": "Review check"}
      ]
    }
  ]
}
```

## How the CritX ecosystem connects on this handoff

**Guidelines** prohibits claiming more than a check actually establishes (`CX-DOC-CLAIMS`). **Foundation** seals `sdd.md`, `mapping.json`, `health.xml`, and the prepared native CritX/ReGen records (`requirements.json`, `discovery.json`, `trace.json`, and `review.json`) in `critx.inventory/1`.

**ReGen** validates the `regen.requirement-set/1` declaration and measures the Sphinx-Needs and ReqIF conversions. **Workflow** runs the C++ test harness under `critx-runners` and records the reviewer's line-bound finding on `HealthTester.cpp:181` in Review Studio (`critx.review/1`).

**CERT** verifies `regen.requirement-set/1` bindings, checks `health.xml` against `discovery.json` for disabled GoogleTest cases, rejects `origin: "inferred"` links in `critx.trace-plan/1`, and surfaces the open review blocker on `WarningTlm` offline.

## Examine GoogleTest populations, trace links, and reviews with CERT

Run these checks from an F Prime Health delivery directory containing `inventory.json`, `health.xml`, and the prepared native CritX/ReGen records (`requirements.json`, `discovery.json`, `trace.json`, `review.json`, and `review-reqs.json`) rather than raw corpus extracts.

1. Verify the requirement set and its bound design and mapping originals. Expect exit `0` when all seven `HTH-*` IDs are unique and `sdd.md` and `mapping.json` match their SHA-256 bindings; a missing or mismatched `mapping.json` original refuses with exit `2` at `/mapping`, so restore the bound mapping entry before rerunning.

```sh
critx-cert verify requirements.json --input inventory.json --reader regen.requirement-set/1 --format text
```

2. Reconcile the GoogleTest XML report against independent test discovery and check the directed trace plan. Expect `not_executed` on any disabled GoogleTest case (`status="notrun"`) and `inferred_link_unverified` (exit `1`) if any requirement relies on prefix inference instead of `origin: "recorded"`.

```sh
critx-cert test health.xml --input inventory.json --reader junit --preset required-tests-passed --discovery discovery.json --format text
critx-cert verify trace.json --input inventory.json --reader critx.trace-plan/1 --format text
```

3. Analyze the saved technical review of `HealthTester.cpp` against required review units. Expect exit `1` while the blocking finding on `WarningTlm`'s early return remains open or if `HealthTester.cpp` was omitted from the reviewed units.

```sh
critx-cert analyze review.json --input inventory.json --requirements review-reqs.json --format text
```

:::project-note kind=judgment
**Assessor disposition: withhold credit for `HTH-002` warning telemetry.** Keep the recorded `HTH-002` to `ISF-HTH-002` mapping, and require a revised `WarningTlm` test that reaches its cycle-count and warning-event assertions on a fresh pinned run.
:::

[Pinned F Prime provenance](../records/fprime-health/provenance.json.txt), [upstream notice](../records/fprime-health/excerpt/NOTICE.txt.txt), and [Apache-2.0 license](../records/fprime-health/excerpt/LICENSE.txt.txt). NASA and JPL have no affiliation with this example.
