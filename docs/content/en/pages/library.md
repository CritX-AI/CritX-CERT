+++
title = "Rust library and public readers"
description = "Embed the read-only examiner, select a reader by purpose and check an existing examination against a binding."
template = "page.html"
slug = "library"
nav = "library"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Rust library and readers"
+++

Use `critx_cert` to examine original bytes in memory. Supply the purpose, selection, binding views and limits explicitly. The library needs neither an MCP session nor a CLI subprocess.

## Call the examiner

Keep the input [views](/cert/inputs/) separate, including each attempt that used the same logical file name. Choose the [reader](#readers) from your assessment requirements. A record’s `format` field describes what its author supplied; it cannot select the operation.

1. With the [source libraries](/cert/getting-started/) in place, run the minimal consumer. Expect exit `0`: `examples/read_only.rs` asserts that an explicitly empty audit is complete. If Cargo tries to resolve a different sibling version, check the pinned revisions.

```sh
cargo --config ci/cargo-siblings.toml run --locked --no-default-features --example read_only
```

2. For a real audit, replace the empty inventory with the original inventory bytes and supply its members as `SealedArtifact` values in an `ArtifactSet`. Put that set in `BindingViews` under `ViewId::Delivery`. Check that `Selection.inventory` references the inventory itself. A missing member must remain visible; never regenerate the inventory from the files that happened to arrive.
3. Call `examine(Purpose::Audit, &selection, views, &limits)` inside `on_examination_stack`. Handle the outer thread error separately from `ExamResult<Examination>`, which can return a `Refusal`. Use the 8 MiB examination stack for other purposes too: an unoptimized packet review can exceed the default 1 MiB main-thread stack on Windows.

`Examination::complete()` checks required rows. `canonical_bytes()` validates and encodes the result. For a received record, `Examination::decode` checks bounded JSON and record relationships; `Examination::read_bound` additionally checks the reference against the supplied set and requires canonical bytes. See [how to retain a result](/cert/integration/).

:::heading level=2 id=case-check-rust
Require a complete argument in Rust
:::

For the [whole-case check](/cert/assurance-cases/#case-check), use `Purpose::Analyze` and set `Selection::gsn` explicitly. Supply a `critx.inventory/1` reference as `inventory_ref` and a `critx.assurance-case/2` reference as `case_ref`. Put the inventory, case and cited originals in the delivery view. Inside the examination thread, use:

```rust
use critx_cert::{GsnSelection, Purpose, Selection, examine};

let selection = Selection {
    inventory: Some(inventory_ref),
    subjects: vec![case_ref],
    gsn: Some(GsnSelection::case_check(None)?),
    ..Selection::default()
};
let result = examine(Purpose::Analyze, &selection, views, &limits)?;
let complete = result.complete();
```

`None` inside `case_check` omits the trace, not the check. To trace the release index example’s restart goal, set `gsn` to `Some(GsnSelection::case_check(Some("G-restart"))?)`. Both selections retain every required row.

Keep the examination even when `complete` is false. For a matching case, missing or mismatched evidence leaves an unmet obligation. An invalid selection or a case that cannot be bound returns a `Refusal` instead.

:::heading level=2 id=readers
Select a reader by purpose
:::

Consult `capabilities::record()` or `critx-cert capabilities` for the exact reader IDs in this build. Choose from `purposes` first. The `output_validators`, `validate_native` and `carriers` arrays apply to different parts of a request.

| Original | Reader boundary |
| --- | --- |
| Flat [inventory](term:inventory) | `audit` binds `critx.inventory/1` without following packet references. `verify` with `bytes` compares supplied originals. |
| Workflow Hephaestus records | `report` reads structure. `validate` checks relationships for profiles, plans, runs, critic verdicts, decisions and release authorizations across [selected views](/cert/inputs/). Attach `--native KEY=FORMAT` to require content validation of a reference. |
| Assurance case | `assurance_case::examine` separates local structure, evidence binding and support. Select the matching [case version](/cert/assurance-cases/) for `report`, `assess` or `analyze`. For focused `/2` analysis, set `Selection::gsn` to a parsed local node or link ID. A local reading cannot establish imported support. |
| Assurance set | Use `assurance_set::FORMAT` for the one subject in `Selection.subjects`, bind `Selection.inventory` and supply the originals in `ViewId::Delivery`. Call `examine` with `Purpose::Analyze`, `Purpose::Verify` or `Purpose::Validate` to check [cross-case dependencies and local evidence](/cert/reference/#assurance-set). |
| Test or scan | `tool_report::read` reads `junit`, `nextest-junit` or `sarif@2.1.0`. `assess` applies a preset; `test` reconciles JUnit members against discovery. A JSON, JSON Lines, YAML or TOML mapping describes how to read a source, not which tests to expect. |
| Saved review | `analyze` reads `critx.review/1`. Supply requirements to compare [review units](term:review-unit) and [host bindings](/cert/reference/#examine-a-delegated-review) for independent credit. |
| Packet | `packet::analyze` examines `critx-wire.packet/1`. Select `carrier::Carrier` interpretations by key. A declaration inside the packet cannot install a reader. [Inspect an exchange](/cert/integrations/#score). |
| ReGen measurement or trace | `report` checks [ReGen 2.1 products](/cert/transformation-receipts/) with the selected `/2` schema. `assess` can compare declared values against a separate policy. |
| Proof or earlier examination | `report` checks native structure, including `critx.examination/1`. The `critx-native/2` envelope reader accepts the proof receipt kind only. `verify` checks proof bindings, not the truth of the theorem. |

The [optional readers](/cert/features/) expose `review::inspect`, `archive::inspect_archive`, `database::examine` and `transformation::verify_receipt`. Use the common `examine` entry when you need the same obligation record as the frontends. Preserve historical bytes and select their matching reader instead of translating a refused revision.

For direct access to `ReviewInputs` or `review_set`, enable `review` on `critx-protocol` and import them from `critx_protocol::review::packet`. `Finding::severity` uses `critx_protocol::review::Severity`.
