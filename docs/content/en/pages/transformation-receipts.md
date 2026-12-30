+++
title = "Verify ReGen transformations"
description = "Check ReGen two-way conversion metrics, element traces, round trips, requirement sets, deployment projections, and native transformation receipts offline."
template = "page.html"
slug = "transformation-receipts"
nav = "transformation-receipts"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "ReGen transformations"
assurance = ["critx-cert:G10", "assurance:Receipt"]
+++

In the CritX verification lifecycle, **ReGen 2.2** executes deterministic two-way conversions and multi-hop chains across documents, requirements (ReqIF, Sphinx-Needs, SysML v2, CSV/JSON), and supported deployment or configuration formats, while **CritX Workflow 0.2** consumes ReGen's deployment transformations to set up verification runners (`critx-workflow infra`) and stage handoffs. **CritX CERT 0.3** verifies every resulting measurement, trace, round-trip verdict, deployment projection, and native transformation receipt offline without re-executing ReGen or touching live infrastructure.

```regen-diagram
{
  "format": "regen.diagram/1",
  "interactive": false,
  "id": "cert-regen-verification",
  "title": "Offline verification of ReGen products",
  "description": "CERT separates structural schema checks (report) from inventory-bound artifact and dimension checks (verify).",
  "root": "records",
  "views": [
    {
      "id": "records",
      "title": "Which CERT check verifies each ReGen record?",
      "description": "Follow requirements, deployment manifests, and native build receipts through CERT.",
      "size": "fit",
      "layout": {"kind": "architecture", "direction": "down"},
      "nodes": [
        {"id": "metrics", "label": "Metrics & trace", "technical": "metrics, trace", "data": {"kind": "component", "role": "input"}, "description": "regen.transformation-metrics/2, metrics-set/2, and regen.element-trace/2 record carried and excluded populations."},
        {"id": "round", "label": "Round trip & reqs", "technical": "roundtrip", "data": {"kind": "component", "role": "input"}, "description": "regen.roundtrip/2 and regen.requirement-set/1 bind source, forward, reconstructed, and mapping originals."},
        {"id": "deploy", "label": "Workload & waves", "technical": "workload-review", "data": {"kind": "component", "role": "input"}, "description": "Projections across supported deployment formats, stack verdicts, and rollout startup-wave proposals consumed by critx-workflow infra."},
        {"id": "receipt", "label": "Native receipt", "technical": "transformation-input", "data": {"kind": "component", "role": "input"}, "description": "Maps regen.assurance/1 or regen.db.verification/1 against manifest, invocation, and up to 255 artifacts."},
        {"id": "cert", "label": "CERT examiner", "technical": "report / verify", "focal": true, "description": "Validates schemas, cross-checks SHA-256 bindings in critx.inventory/1, and emits separate rows per dimension and comparison."},
        {"id": "verdict", "label": "Obligation rows", "technical": "critx.examination", "data": {"kind": "component", "role": "store"}, "description": "Withholds credit on loss-policy violations, blocked dispositions, unobserved waves, or missing provider dimensions."}
      ],
      "edges": [
        {"id": "e1", "from": "metrics", "to": "cert", "label": "Schema & loss"},
        {"id": "e2", "from": "round", "to": "cert", "label": "Equivalence"},
        {"id": "e3", "from": "deploy", "to": "cert", "label": "Static review"},
        {"id": "e4", "from": "receipt", "to": "cert", "label": "Dimensions"},
        {"id": "e5", "from": "cert", "to": "verdict", "label": "Findings"}
      ]
    }
  ]
}
```

## Check two-way conversion metrics and element traces

Use `report` to validate `regen.transformation-metrics/2`, `regen.transformation-metrics-set/2`, and `regen.element-trace/2` records, and inspect carried vs excluded populations before trusting a converted specification.

1. From the CERT repository root, validate the return leg (`reqif-to-rst-needs`) of the [Eclipse S-CORE exchange](/cert/examples/score-delivery/). Expect exit `0` and a passing `native` obligation row for each file; on exit `2`, check the `--reader` version tag:

```sh
critx-cert report examples/score-exchange/delivery/after/receive-metrics.json --reader regen.transformation-metrics/2 --format text
critx-cert report examples/score-exchange/delivery/after/receive-trace.json --reader regen.element-trace/2 --format text
```

2. Inspect `coverage.typed_values` (`104` of `308` carried, `checked_by: producer`, `oracle: none`) alongside `loss.units` (`214` ended units: `204` exchange-only ReqIF typed values plus `10` spelling units). Check `metric.id`, `basis`, `scope`, and `checked_by` rather than array indices when writing an `assess` policy; a zero denominator reports `not_applicable`.
3. Follow `steps[].links` in `receive-trace.json` from source index to target index: `same` lists preserved properties, `ends` enumerates excluded units, and `listing.mode` distinguishes complete traces from sampled link bundles (up to 4 MiB per trace; up to 256 members and 32 inline records in `regen.transformation-metrics-set/2`).

## Verify round-trip equivalence and requirement sets

Use `verify` with a [`critx.inventory/1`](term:inventory) manifest so CERT cross-checks internal file digests in addition to record structure.

1. Verify a two-way round-trip record (`regen.roundtrip/2`) across JSON, YAML, TOML, JSON Lines, CSV, ReqIF, Sphinx-Needs, or SysML v2. Expect exit `0` only when `relation.verdict` (or top-level `verdict`) is `pass`, no `checks` entry contradicts that verdict, and `input`, `forward_output`, `reconstructed_output`, and optional `preformat.formatted_output` match the inventory:

```sh
critx-cert verify roundtrip.json --reader regen.roundtrip/2 --input inventory.json --format text
```

2. Verify an extracted requirement set (`regen.requirement-set/1`). Expect exit `0` when all requirement IDs are unique, every `sources` entry matches its inventory digest, and any `mapped_claims` entry has a bound `mapping` original:

```sh
critx-cert verify requirements.json --reader regen.requirement-set/1 --input inventory.json --format text
```

## Verify deployment transformations and rollout projections

When `critx-workflow infra` uses ReGen to project runner or service definitions across container, IaC, and configuration formats (or model startup waves), CERT verifies each static review artifact offline and enforces `applied: false` across every contract:

1. Check single-manifest (`critx.public-workload/1`) and multi-format (`critx.workload-review/2`) reviews across supported deployment formats. Expect exit `0` only when `projection_only` and `public_literals` attestations hold, `secret_screen_passed` and `readback_equal` pass, `dispositions.blocked`, `port_conflicts`, and `mount_conflicts` are empty, and `source`, `candidate`, `supplement`, and bound `element_trace` artifacts reconcile against `inventory.json`:

```sh
critx-cert verify workload.json --reader critx.public-workload/1 --input inventory.json --format text
critx-cert verify review.json --reader critx.workload-review/2 --input inventory.json --format text
```

2. Check multi-service stack verdicts (`critx.stack-verdict/1`) and startup-wave rollout reviews (`critx.rollout-review/1`). Expect exit `1` whenever a stack route has `unresolved` `{need, basis}` obligations, a rollout stays an unexecuted `proposal` (`unobserved_proposal`), or service-scoped `availability` deadlocks occur:

```sh
critx-cert verify stack.json --reader critx.stack-verdict/1 --input inventory.json --format text
critx-cert verify rollout.json --reader critx.rollout-review/1 --input inventory.json --format text
```

## Verify native transformation assurance receipts

[Compile CERT with `--features cli,transformation-receipts`](/cert/features/) when examining `critx-cert-transformation-input/1` bundles wrapping `regen.assurance/1` or `regen.db.verification/1`.

1. Include the transformation input record (up to 1 MiB) and up to 255 mapped originals (at most 8 MiB each, 64 MiB total selection) in `inventory.json`, then run:

```sh
critx-cert verify receipt-input.json --input inventory.json --reader critx-cert-transformation-input/1 --format json
```

2. Inspect `obligations` alongside `options.verified_report`: a passing `receipt` row confirms manifest, invocation, and common-contract bindings plus `disposition: "completed"`, while CERT emits separate required `dimension` rows for every provider verdict, `byte-comparison` rows for every host comparison, and `Unknown` (`missing_dimension`) rows for any requested dimension omitted from the receipt (`XReceipt`).
