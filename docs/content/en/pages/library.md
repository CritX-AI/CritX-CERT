+++
title = "Embed the Rust examiner"
description = "Call critx_cert::examine in memory with isolated BindingViews, select public readers by purpose, and run the strict GSN /2 case check in Rust."
template = "page.html"
slug = "library"
nav = "library"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Rust library"
assurance = ["critx-cert:G1", "critx-cert:G5", "critx-cert:G9", "assurance:CrossView"]
+++

Import `critx_cert` (`--no-default-features`) when a Rust host already holds sealed artifact bytes in memory and needs canonical `critx.examination/1` results without spawning CLI subprocesses or MCP stdio servers.

## Evaluate sealed views on the examination stack

Keep [`BindingViews`](/cert/inputs/) (`Delivery`, `Baseline`, `Attempt`, and `Inputs`) isolated per stage, and select both `Purpose` and reader explicitly from your host requirements; an untrusted input's `format` field never selects the examination purpose (`AoU-6`).

1. With the [pinned sibling sources](/cert/getting-started/) available, run the minimal read-only consumer example from the CERT checkout root. Expect exit `0` confirming that an explicitly empty inventory audit completes cleanly:

```sh
cargo --config ci/cargo-siblings.toml run --locked --no-default-features --example read_only
```

2. Construct `SealedArtifact` entries inside an `ArtifactSet` for `ViewId::Delivery`, ensuring `Selection.inventory` references the original `critx.inventory/1` bytes rather than a manifest synthesized from whichever files arrived.
3. Wrap `critx_cert::examine(Purpose::Audit, &selection, views, &limits)` inside `critx_cert::on_examination_stack` so deep packet or GSN traversals execute on an 8 MiB stack (avoiding Windows's default 1 MiB main-thread limit), and handle thread spawn errors separately from `ExamResult<Examination>` (`Ok(Examination)` vs `Err(Refusal)`).

Call `Examination::complete()` to test whether every required obligation passed, `Examination::canonical_bytes()` to serialize canonical JSON, and `Examination::read_bound` (or `Examination::decode`) to validate a previously saved examination record.

:::heading level=2 id=case-check-rust
Run the strict GSN `/2` case gate in Rust
:::

To execute [`assurance-case-check`](/cert/assurance-cases/#case-check) in memory, pair `Purpose::Analyze` with `GsnSelection::case_check`, placing `inventory_ref`, `case_ref`, and every cited Solution or Context original inside `ViewId::Delivery`:

```rust
use critx_cert::{GsnSelection, Purpose, Selection, examine};

let selection = Selection {
    inventory: Some(inventory_ref),
    subjects: vec![case_ref],
    gsn: Some(GsnSelection::case_check(None)?),
    ..Selection::default()
};
let examination = examine(Purpose::Analyze, &selection, views, &limits)?;
let passed = examination.complete();
```

Passing `None` to `GsnSelection::case_check` omits only the `options.gsn` focus trace while enforcing every graph, binding, claim-point, and external-module obligation; pass `Some("G-restart")` to attach a focus trace while preserving all required rows. Retain `examination` even when `passed` is `false`.

:::heading level=2 id=readers
Select a reader contract by purpose
:::

Inspect `critx_cert::capabilities::record()` for the exact reader identifiers compiled into your crate configuration:

| Artifact family | Public reader boundary |
| --- | --- |
| Flat [`critx.inventory/1`](term:inventory) | `Purpose::Audit` checks listed byte bindings without traversing internal references; `Purpose::Verify` with `bytes` compares supplied bodies directly. |
| Workflow lifecycle records | `Purpose::Report` checks typed structure; `Purpose::Validate` verifies multi-view relationships across `plan`, `run`, `critic`, `decision`, and `release` records (attach `native` bindings for content validation). |
| GSN `/1` and `/2` cases | `assurance_case::examine` evaluates structure, Solution/Context SHA-256 bindings, and support; use `GsnSelection` for `/2` focus or whole-case checks. |
| Multi-case sets | Bind one `assurance_set::FORMAT` (`critx.assurance-set/1`) subject and its member `/2` cases in `ViewId::Delivery` under `Analyze`, `Verify`, or `Validate` to verify [cross-case Away Goals and Modules](/cert/reference/#assurance-set). |
| Verification recipes | Select `critx.verification-recipe/1` with `Verify`, `Analyze` or `Validate`. Bind the recipe, inventory and cited originals in the delivery view. [Independent execution](/cert/repeat-verification/) is CLI-only. |
| Verification reports | `tool_report::read` accepts `ctest-xml`, `cppcheck-xml`, `clang-tidy`, `cbmc-json` and `kani-json` without a mapping file. |
| Test, OTR, SARIF, and SBOM reports | `tool_report::read` and compliance readers handle `junit`, `nextest-junit`, `otr@1`, `sarif@2.1.0`, `cyclonedx@1.6`, `critx.coverage-report/1`, and `critx.trace-plan/1`. |
| Saved reviews and wire packets | `Purpose::Analyze` evaluates `critx.review/1` against [review units](term:review-unit) and optional [dispatch host pins](/cert/reference/#examine-a-delegated-review), and `packet::analyze` inspects `critx-wire.packet/1` with caller-selected `carrier::Carrier` mappings. |
| ReGen transformations and workloads | `Purpose::Report` and `Purpose::Verify` validate `/2` conversion metrics, element traces, `regen.roundtrip/2`, `regen.requirement-set/1`, `critx.workload-review/2`, `critx.public-workload/1`, `critx.stack-verdict/1`, and `critx.rollout-review/1`. |
| Proofs and saved examinations | `Purpose::Report` validates `critx.examination/1` and `critx-native/2` proof envelopes; `Purpose::Verify` checks proof input digests without re-proving theorems or claiming V5 code equivalence. |

Enabling [optional crate features](/cert/features/) additionally exposes `review::inspect`, `archive::inspect_archive`, `database::examine`, and `transformation::verify_receipt`; prefer `critx_cert::examine` whenever you want canonical obligation parity with the CLI and MCP frontends.
