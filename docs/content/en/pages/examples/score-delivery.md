+++
title = "S-CORE delivery: assess a changed default"
description = "A supplier revises SUP_DEFAULT in an Eclipse S-CORE persistency exchange so a missing key returns a default while a written zero stays zero. Verify the ReGen transformation metrics, examine the 45-occurrence wire packet with CERT, and test five transfer faults."
template = "page.html"
slug = "examples/score-delivery"
nav = "integrations"
parent_title = "Assess open-source projects"
parent_url = "/cert/integrations/"
flagship = "score-delivery"
domain = "Eclipse S-CORE automotive software"
figure = "The supplier exports SUP_DEFAULT to ReqIF and packs it. The receiver checks the packet with CERT before a separate integration decision."
assurance = ["critx-cert:G9", "critx-cert:G10", "critx-cert:G12", "assurance:Receipt", "assurance:DocCert"]
+++

## Separate supplier lookup semantics from receiver opening policy

Compare a key explicitly set to `0` against an absent key in the [supplier's Rust lookup patch](../records/score-delivery/change/lookup.patch.txt). `written.or(default)` preserves a stored zero, falls back to the predefined default when the key is missing, and returns `None` when neither value exists. Comparing [baseline](../records/score-delivery/delivery/before/received.rst.txt) and [delivered](../records/score-delivery/delivery/after/received.rst.txt) Sphinx-Needs files in [delta.json](../records/score-delivery/delivery/delta.json.txt) ([catalog copy](/cert/artifacts/score-delta.json)) confirms that only `SUP_DEFAULT` changed while both adapted [Eclipse S-CORE persistency requirements](../records/score-delivery/excerpt/score/docs/features/persistency/requirements/index.rst.txt) (`:safety: ASIL_B`) remained intact.

Even a proved lookup rule cannot return a default that the storage layer skipped at startup. While the upstream C++ [key-value store header](../records/score-delivery/excerpt/persistency/score/kvs/kvs.h.txt) exposes `GetDefaultValue`, the [opening-policy types](../records/score-delivery/excerpt/persistency/score/kvs/kvs_types.h.txt) allow the receiver to open a store without loading defaults.

:::project-note kind=measurement
**Supplier checks and ReGen conversion metrics.** Three [Rust unit tests](../records/score-delivery/delivery/after/tests.txt.txt), [Clippy](../records/score-delivery/delivery/after/clippy.jsonl.txt), and one [Kani priority harness](../records/score-delivery/lookup-kani.txt.txt) passed on the supplier adapter. Under the [declared loss policy](../records/score-delivery/loss.json.txt), ReGen carried 104 of 104 typed values to ReqIF (excluding 7 spelling units) and 104 of 308 typed values back to Sphinx-Needs (excluding 204 ReqIF exchange-metadata elements and 10 spelling units).
:::

## Trace `SUP_DEFAULT` across Sphinx-Needs and ReqIF

Inspect the two-way Sphinx-Needs and ReqIF exchange below to compare carried requirement attributes against excluded ReqIF wrapper metadata.

:::project-chain id=score-delivery
:::

## What packet analysis establishes vs what remains `not_checked`

On arrival, the receiver examines [`packet.json`](/cert/artifacts/score-packet.json) ([corpus copy](../records/score-delivery/packet.json.txt), SHA-256 `4df897eda2df5d1f7861575a5c529da7aeb7ac49b445c91ec3b13a357b2bc291`) using receiver-retained [pins](../records/score-delivery/pins.json.txt) and [policy](../records/score-delivery/policy.json.txt) outside the wire bundle.

```regen-diagram
{
  "format": "regen.diagram/1",
  "interactive": false,
  "id": "score-cert-assessment",
  "title": "Receiver examination of the S-CORE wire packet",
  "description": "CERT verifies 94 of 96 packet obligations against receiver pins while keeping missing signature and plan-content checks visible.",
  "root": "packet",
  "views": [
    {
      "id": "packet",
      "title": "Supplier bundle vs receiver-owned pins and policy",
      "description": "45 occurrences and the packaging rule pass; two obligations stay not_checked (exit 1).",
      "size": "fit",
      "layout": {"kind": "architecture", "direction": "down"},
      "nodes": [
        {"id": "bundle", "label": "Wire packet", "technical": "packet.json", "data": {"kind": "component", "role": "input"}, "description": "Binds 43 supplier artifacts across before/ and after/ editions plus plan.json and unsigned declaration.json."},
        {"id": "rx", "label": "Receiver pins", "technical": "pins.json", "data": {"kind": "component", "role": "input"}, "description": "Pins and policy.json held outside the packet so a supplier delivery cannot select its own plan digest or signer pins."},
        {"id": "cert", "label": "CERT analyzer", "technical": "critx-wire.packet", "focal": true, "description": "Verifies occurrence closure, baseline vs delivery digests, attestation carrier bindings, and packaging rules offline."},
        {"id": "passed", "label": "94 rows: Pass", "technical": "45 occurrences", "data": {"kind": "component", "role": "store"}, "description": "All 45 member digests match inventory.json and declaration.json covers the delivered edition."},
        {"id": "unchecked", "label": "2 unchecked", "technical": "not_checked", "data": {"kind": "component", "role": "store"}, "description": "Optional signature receipt is absent; required plan content lacks an independently selected native reader (exit 1)."},
        {"id": "kvs", "label": "Hold adoption", "technical": "kvs_types.h", "data": {"kind": "component", "role": "external"}, "description": "Receiver must authenticate sender identity and confirm default-loading policy before adopting SUP_DEFAULT."}
      ],
      "edges": [
        {"id": "e1", "from": "bundle", "to": "cert", "label": "Occurrences"},
        {"id": "e2", "from": "rx", "to": "cert", "label": "Pins & policy"},
        {"id": "e3", "from": "cert", "to": "passed", "label": "94 rows"},
        {"id": "e4", "from": "cert", "to": "unchecked", "label": "2 rows"},
        {"id": "e5", "from": "unchecked", "to": "kvs", "label": "Hold decision"}
      ]
    }
  ]
}
```

:::project-note kind=measurement
**Saved CERT packet examination.** In [`examination.json`](/cert/artifacts/score-examination.json) ([corpus copy](../records/score-delivery/examination.json.txt), SHA-256 `6b5bba627afad472555c8b3d3418851d8e1bdbaa19e3c31804e489014fe80cc9`), 94 of 96 obligations pass and two remain `not_checked`, returning exit `1`.
:::

## How the CritX ecosystem connects on this handoff

**Guidelines** treats every incoming supplier packet as bounded, untrusted data (`AoU-6`, `CX-RUST-REFUSE`) that can never install a reader or override receiver policy. **Foundation** (`critx-wire`) defines `critx.inventory/1`, `critx-wire.packet/1`, and `critx-wire.attestation/1` occurrence bindings.

**ReGen** performs the two-way Sphinx-Needs and ReqIF conversions for both baseline and revised deliveries, emitting `regen.transformation-metrics/2` and `regen.element-trace/2`. **Workflow** freezes the supplier's [plan](../records/score-delivery/workflow/frozen-plan.json.txt) and [syntax run](../records/score-delivery/workflow/frozen-run.json.txt), stages the transfer handoff, and records the receiver's [separate hold decision](../records/score-delivery/workflow/decision.json.txt).

**CERT** validates the ReGen `/2` metrics and traces and analyzes `packet.json` against receiver-owned `pins.json` and `--packet-plan-sha256` completely offline without running ReGen, Workflow, Cargo, or Kani.

## Reproduce the S-CORE checks in the CERT checkout

Run these three steps from the root of the CERT repository against `examples/score-exchange/`.

1. Audit the receiver's full transfer inventory (`examples/score-exchange/inventory.json`). Expect exit `0` with matching `bytes` rows for all 47 listed files; if any file differs, restore it from `examples/score-exchange/sha256.json`.

```sh
critx-cert audit examples/score-exchange/inventory.json --format text
```

2. Validate the post-change ReGen return measurement and element trace with their `/2` schemas. Expect exit `0` and a passing `native` row on each command; inspect `coverage.typed_values` (`104` of `308`, `checked_by: producer`) and `loss.units` (`214`) before citing conversion fidelity.

```sh
critx-cert report examples/score-exchange/delivery/after/receive-metrics.json --reader regen.transformation-metrics/2 --format text
critx-cert report examples/score-exchange/delivery/after/receive-trace.json --reader regen.element-trace/2 --format text
```

3. Analyze `packet.json` using the receiver's `pins.json`, reference timestamp, and external `policy.json` plan digest. Expect exit `1` matching [`examples/score-exchange/examination.json`](/cert/artifacts/score-examination.json) (94 passing rows, two `not_checked`); on exit `2`, verify that `--packet-plan-sha256` matches `examples/score-exchange/policy.json`.

```sh
critx-cert analyze packet.json --input examples/score-exchange/inventory.json --reader critx-wire.packet/1 --carrier declaration.json=critx-wire.attestation/1 --pins pins.json --as-of 1797076800000 --packet-plan-sha256 d0c29ede0909294b7213c7e13c320548936f7e98453bf9c5335dd9cf0d0ab1df --format text
```

:::heading level=2 id=transfer-faults
Five transfer faults CERT catches
:::

`examples/verify_examples.py` constructs five altered transfers in temporary directories from [`attacks/index.json`](/cert/artifacts/score-variants.json) ([corpus copy](../records/score-delivery/attacks.json.txt)) and verifies CERT's exact non-passing rows:

| Altered transfer | CERT finding | Required receiver action |
| --- | --- | --- |
| Delivery ReqIF placed in baseline slot | Baseline binding mismatch | Restore the receiver's retained baseline ReqIF before diffing requirements. |
| Omitted test receipt | Occurrence `unknown`; packet closure `fail` | Treat the test as unexamined (`missing`), never as a failed or passing run. |
| Edited `SUP_DEFAULT` with identical byte length | Delivery digest mismatch | Reject the altered ReqIF and recover bytes matching the sealed digest. |
| Attestation still cites baseline ReqIF | Subject digest mismatch on packaging rule | Request an updated declaration covering the revised delivery bytes. |
| Executable script substituted for test output | Binding mismatch; read strictly as inert bytes | Reject the tampered member; note that matching digests never scan for malicious intent. |

:::project-note kind=judgment
**Receiver disposition: hold adoption.** Confirm the C++ `kvs` opening policy loads predefined defaults in the target configuration and authenticate sender identity before integrating `SUP_DEFAULT`.
:::

[Pinned Eclipse S-CORE provenance](../records/score-delivery/provenance.json.txt) ([catalog copy](/cert/artifacts/score-sources.json)), [S-CORE notice](../records/score-delivery/excerpt/score/NOTICE.txt), and [persistency notice](../records/score-delivery/excerpt/persistency/NOTICE.txt).
