+++
title = "CLI, purposes, and exit codes"
description = "Complete contract reference for assurance-case-check, CERT's seven examination purposes, multi-view resolution, delegated review pins, compliance readers, and exit statuses."
template = "page.html"
slug = "reference"
nav = "reference"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "CLI, purposes, and exits"
assurance = ["critx-cert:G1", "critx-cert:G9", "critx-cert:G13", "critx-cert:G19", "critx-cert:G20", "assurance:AddCert", "assurance:CrossView", "assurance:Recipes"]
+++

Choose an [examination purpose](/cert/workflows/) for the claim you need to check. Run `critx-cert capabilities` to see which readers this build provides for that purpose.

:::heading level=2 id=commands
Commands
:::

| Task | Command or MCP tool | Result |
| --- | --- | --- |
| Capabilities and discovery | `capabilities` | Readers by purpose, policy presets, and [parser and transport limits](/cert/integrate/#limits) |
| [MCP access through `critx-cert-mcp`](/cert/integrate/#case-check-mcp) | `critx_cert_capabilities`, `critx_cert_evaluate` | The same capability record or an offline examination, including the strict gate |
| [Offline examination purposes](#doc-heading-2) | `audit`, `report`, `assess`, `analyze`, `validate`, `verify`, `test` | A `critx.examination/1` record with an outcome and reason for each obligation |
| [Strict assurance-case gate](#doc-heading-1) | `assurance-case-check` | Completeness and evidence bindings for one `critx.assurance-case/2` argument |
| [Opt-in command repetition](#doc-heading-4) | `repeat` | A comparison of recorded and fresh results for the selected verification steps |

Only `critx-cert repeat` runs local tools. It requires `--allow-exec` and one `--tool DRIVER=ABS_PATH` per selected driver.

:::heading level=3 id=shared-options
Shared options
:::

| Option | Meaning |
| --- | --- |
| `--input INVENTORY` | Filesystem path to the [delivery inventory](#doc-heading-5). `audit` takes this path as a positional argument. |
| `--reader FORMAT` | Selects a reader for the chosen purpose, including readers for [recorded measurements](#doc-heading-3). `audit`, `assurance-case-check`, and `repeat` use fixed formats. |
| `--policy KEY` | Inventory key of the [policy](/cert/assessment/) that `assess` applies to the supplied originals. |
| `--format` | Renders the examination as `text`, `json` (default), or `junit`. Refusals use JSON. |

An examination [exits with `0`](#output-and-exits) when all required obligations pass and `1` when any required obligation fails, remains unknown, or goes unchecked. A refusal, usage error, or output failure returns `2`.

## Strict single-case gate (`assurance-case-check`)

```text
critx-cert assurance-case-check CASE --input INVENTORY [--gsn ID] [--format text|json|junit]
```

Evaluates one `critx.assurance-case/2` record under the `analyze` purpose without accepting `--reader`. `INVENTORY` is a filesystem path; `CASE` is a logical key relative to the inventory directory; optional `--gsn ID` attaches a local node or link focus trace in `options.gsn` without filtering required obligations.

- **Exit `0`:** Complete `/2` graph with all required obligations passing (`critx.examination/1` on stdout).
- **Exit `1`:** Valid `CASE` original with one or more failed, `unknown`, or `not_checked` required obligations (`critx.examination/1` on stdout; use [`critx.assurance-set/1`](#assurance-set) to resolve Away Goals and Modules).
- **Exit `2`:** Refusal, CLI usage error, `/1` case, invalid `--gsn` selector, missing/altered `CASE`, or [stdout write failure](#output-and-exits) (refusal JSON on stdout unless writing failed).

For focused analysis without the whole-case gate wrapper, run `critx-cert analyze CASE --input INVENTORY --reader critx.assurance-case/2 --gsn ID` or `--reader critx.assurance-set/1 --gsn CASE_ID:NODE_ID`.

## Seven examination purposes

| Command | Contract |
|---|---|
| `audit INVENTORY [--offered KEY]` | Verifies every listed entry against its recorded `byte_len` and `sha256`, reporting `missing_body` and `binding_mismatch` on distinct rows without following internal packet links. |
| `report KEY --input INVENTORY --reader FORMAT` | Verifies the inventory binding for `KEY` and runs native schema and invariant validation for `FORMAT`. |
| `assess KEY --input INVENTORY --reader FORMAT --policy KEY` | Validates `KEY` natively and evaluates every criterion in a bound `critx-cert-policy/1` file (or built-in preset such as `no-error-findings` or `lint-ratchet`). |
| `analyze KEY --input INVENTORY` | Examines `critx.review/1` packages against `--requirements`, [witnessed dispatch pins](#examine-a-delegated-review), `critx-wire.packet/1` bundles, GSN cases/sets, [ADD handoffs](#add-bundle), review graphs, or recorded runs. |
| `validate KEY --input INVENTORY [--reader FORMAT]` | Verifies lifecycle relationships (`plan`, `run`, `decision`, `release`) across caller-selected views (keeping external files byte-bound unless `--native KEY=FORMAT` is passed), or checks a [case set](#assurance-set) or [ADD handoff](#add-bundle). |
| `verify KEY --input INVENTORY --reader FORMAT` | Verifies raw byte agreement, [ADD handoffs](#add-bundle), [`critx.assurance-set/1`](#assurance-set), proof bindings (`critx-native/2`, never V5 code equivalence), `critx.run/1` comparisons, [`critx.durable-handoff/1`](#verify-a-durable-handoff), ReGen conversion/workload/rollout records, [CycloneDX SBOMs](#cyclonedx-sbom), [Open Test Reporting XML](#open-test-reporting), tar archives, or transformation receipts. |
| `test KEY --input INVENTORY [--run KEY ...]` | Reconciles `ctest-xml`, `junit` or `nextest-junit` reports against `--discovery` under `required-tests-passed`, evaluates [`otr@1` event histories](#open-test-reporting), or compares stage attempts. |

## Recorded measurements and instrumentation

Select one of these readers with `verify`, `analyze` or `validate` and supply `--input INVENTORY`. Each declaration is limited to 1 MiB. A detached declaration must pin that inventory. A package inventory must bind the declaration, its pinned inventory and the matching originals.

| Reader | Required observations |
| --- | --- |
| [`critx.target-measurement/1`](/cert/repeat-verification/#target-observations) | Artifact, stimulus and CSV or JSONL samples for up to 128 channels. Inspect `measurement-stream`, one `measurement-channel` per budget and `measurement-environment`. |
| [`critx.instrumentation-equivalence/1`](/cert/repeat-verification/#target-observations) | Two distinct builds, an ordered corpus of up to 4,096 stimuli and both JSONL traces. Each JSONL original has a 4 MiB limit. Inspect coverage, behavior, optional timing and environment separately. |

A missing or mismatched original fails provenance. An inconsistent package pin causes a refusal. A lower environment than required leaves an `Unknown` obligation even when the observed values meet every budget. Native validation in `report`, `assess` or `--native` checks the declaration alone.

## Verification recipes and independent repetition

`verify`, `analyze` and `validate` accept a single `--reader critx.verification-recipe/1` subject with `--input INVENTORY`. Select the recipe key relative to the inventory directory. A detached recipe must pin the selected inventory directly. An outer inventory must list both the exact recipe and its pinned input inventory. Every input and recorded output must match an inventory entry. Use `--discovery KEY` or `--lint-context KEY` to apply a list or baseline bound in the relevant step’s inputs. Use `--scan-subject KEY` for each source that requires positive completion evidence. An invocation alone leaves this obligation open.

```sh
critx-cert verify verification.json --reader critx.verification-recipe/1 --input delivery/inventory.json
critx-cert repeat verification.json --input delivery/inventory.json --step c-bounds --allow-exec --tool cbmc=/opt/verification/bin/cbmc-driver --timeout-secs 180 --format text
```

[Repeat verification steps](/cert/repeat-verification/) describes the driver and output contracts. The CLI accepts `--step ID`, `--tool DRIVER=ABS_PATH` and `--discovery KEY` multiple times. Each discovery key must identify a manifest bound by a selected test step. Omit `--step` to select the whole recipe. Use `--work-dir NEW_DIR` to keep isolated files and `--format json`, `text` or `junit` for the result. The timeout defaults to 300 seconds with a maximum of 3,600. Each process stream has a 16 MiB ceiling.

`repeat` returns a Verify examination with `options.mode` set to `independent_repeat`. Each step reports the Foundation replay verdict and the recorded and fresh output digests. A Foundation `Pass` appears as `IndependentParity`. Inspect `population_basis` to distinguish a discovery check from named test requirements or agreement on the observed subset. CERT rechecks the executable after the run. Only a declared digest that matches the observed executable yields `tool_pin_matched: true`. A changed executable causes refusal. A stable tool with a nonzero exit yields `exit_clean: false` and `IncompleteExecution` when inputs remain intact.

Execution requires both `--allow-exec` and an explicit executable per selected driver. An unmet step exits `1`. A missing opt-in, invalid executable or digest mismatch during preflight exits `2` before execution. MCP and `examine()` expose only offline examination.

## Inventory resolution and isolated views

`--input` takes a filesystem path to the delivery `critx.inventory/1`; positional `KEY`, `--policy`, `--requirements`, and `--discovery` arguments name logical keys inside that inventory. For multi-stage lifecycle validation or run comparison, pass `--view baseline:PLAN=INVENTORY`, `--view attempt:RUN=INVENTORY`, and `--view inputs:RUN=INVENTORY` (charging each validated run's byte length, input inventory, and plan against one examination-wide byte budget). CERT resolves each view strictly below its own inventory directory and never substitutes delivery bytes for a missing baseline.

:::heading level=3 id=add-bundle
Assurance-Driven Design handoffs (`critx.add-bundle/2`)
:::

Select one `critx.add-bundle/2` and its `critx.inventory/1` for `verify`, `analyze` or `validate`. Workflow writes `add-bundle.json`. The [synthetic example](/cert/workflows/#add) uses `bundle.json`. In either case the key is relative to the inventory directory.

```sh
critx-cert verify add-bundle.json --input delivery/inventory.json --reader critx.add-bundle/2 --format json
```

With a rooted MCP server, pass `{"operation":"verify","entry":"add-bundle.json","options":{"input":"delivery/inventory.json","reader":"critx.add-bundle/2"}}` to `critx_cert_evaluate`. Native validation in `report` checks the bundle contract alone. The three inventory-bound purposes evaluate seven required rows.

| Criterion | Passing condition |
| --- | --- |
| `add-bundle-contract` | Protocol admits the canonical JSON, sorted unique gates, references and summary relationships. The inclusive cap is 1 MiB (`/limits/examination/add/max_bundle_bytes` in capabilities). Both `domain_acceptance` and `release_authorized` are false. |
| `add-bundle-bindings` | Every delivery row and every bundle pin, including gate evidence and transformations, matches the original length and SHA-256. A supplied `infra_inventory` is a nonempty Wire inventory. Its entries resolve from its own directory and match the delivery rows and bytes. |
| `add-policy-lock` | The bound `critx-guidelines.lock` version equals `policy_version` (at least `1.3.0`). The commit has 40 or 64 hexadecimal digits. Both `policy_sha256` and `inventory_sha256` have 64 lowercase hexadecimal digits. |
| `add-assurance-argument` | The [GSN argument](/cert/assurance-cases/#add-argument) has valid structure, matching evidence and complete support. `trace_summary.unresolved_challenges` equals open challenges plus defeats of main-argument elements or relationships across all cases, plus non-approving critic verdicts. A successful rebuttal of a challenge resolves it. |
| `add-repo-graph-freshness` | The scan is complete, all required graph-impact pins agree with supplied originals, every citation matches and both the observed and declared stale counts are zero. |
| `add-trace-closure` | The complete graph has at least one requirement. Distinct implementation and verification targets each cover the full requirement set. All three counts match the summary and no note is stale or missing its target. |
| `add-gates-complete` | All six gates pass with a bounded claim and challenge evidence. Every `critx.critic-verdict/1` says `approve`. Every `critx.review/1` decodes and has no open blocking remarks. |

**Graph originals.** Foundation resolves a canonical `critx.repo-graph/2` with an optional canonical `critx.repo-graph-overlay/1` for the same workspace. The observed graph supplies the source bindings, targets and requirement edges. Overlay inputs resolve to exact files or subtrees of that snapshot. CERT checks the graph, selected overlay, source files and citation originals against both the inventory and the evidence of `CX-ADD-GRAPH-IMPACT`. It never searches a working tree for missing files.

**Trace and annotation checks.** Only observed module implementations and module or test verifications count toward requirement coverage. Multiple edges to the same requirement count once per kind. Structural coverage supplies no test result. Foundation compares each annotation binding with the current source digest or defining row, including a build target’s profile and features. Unbound notes supply commentary. Stale notes and missing targets each contribute one to `stale_overlay_notes`. A positive declared count fails both freshness and trace closure even when the bound overlay is missing.

**Cited bytes.** Each `SessionSpanRef` names an inventory key, a zero-based byte offset, a positive length and the SHA-256 of that exact slice. The end is exclusive and may equal the file length. CERT checks the full original before the slice and records each key, interval and outcome in `options.graph_citations`. For a chunked capture, include the full `captures/<manifest-sha256>/raw` pin in the inventory and gate. Under the same prefix supply `manifest` and one `chunks/<chunk-sha256>` body per distinct digest. CERT checks the manifest identity and origin, copies each chunk occurrence in order and verifies the total length and full raw SHA-256 before reading any span.

**Inclusive limits.** See `limits.examination.add` in capabilities. Graphs admit 16 MiB and overlays 4 MiB. The bundle, graph and overlay each consume one parsed tree from the shared node budget. Each distinct interval admits 1–16,384 bytes, with 64 MiB total range work. Each manifest admits 128 KiB and each chunk contains 1 byte to 256 KiB.

| Manifest format | Messages | Raw stream size | Chunk occurrences |
| --- | ---: | --- | --- |
| `critx.context.capture/1` | 1–10,000 | 1 byte to 8 MiB | 1–32 |
| `critx.context.observation-source/1` or `critx.context.pi-jsonl/1` | 0 | 1 byte to 64 MiB | Raw byte count divided by 262,144, rounded up |

All reconstructed streams share a 64 MiB allowance per examination (`max_raw_bytes`). Repeated chunks count at each occurrence. Before allocating a stream, CERT checks the per-file limit and reserves space for the matched originals and reconstructed streams within the remaining artifact byte budget. Transport limits still apply.

**Gates.** `CX-ADD-CLAIM-FIRST` needs a developed, supported root with a reachable context and assumption. `CX-ADD-CHALLENGE` requires zero unresolved challenges and at least one GSN challenge or applicable review. Accepting or deferring a blocking remark leaves it open. Supply the origin inventories and originals needed to check closure. Blocking remarks affect the gate separately from the challenge count. The other gates are `CX-ADD-GRAPH-IMPACT`, `CX-ADD-TRANSFORM`, `CX-ADD-SEPARATION` and `CX-ADD-BUNDLE-GATE`.

Read `options.supplied_reviews` alongside `options.challenge_basis`. A `review_backed` challenge requires an approving critic verdict for a plan cited by a gate, or a review with all judgments clean and at least one current judgment on a handoff original. Supply the critic run, its input inventory and answer for a verdict. For a review, supply the origin inventories and the reviewed bytes. CERT matches the key, length and SHA-256 against the case or assurance set, the policy lock or a graph source cited by a gate.

A clean review of an unrelated file contributes to the supplied count only. A GSN challenge alone yields `gsn_only`. With neither form of challenge evidence, the basis is `none`.

A missing body or chunk and a justified deferral yield `Unknown`. A conflicting pin, missing required gate evidence or contradicted summary yields `Fail` even if other originals are missing. Either outcome exits `1`. Malformed records, incompatible workspaces, duplicate or invalid ranges, exceeded limits and authority claims cause refusal (exit `2`).

Compare lock pins against your independently selected policy and examine [transformation receipts](/cert/transformation-receipts/) separately when their contents matter. These checks do not establish reviewer independence, domain acceptance or release authority.

:::heading level=3 id=assurance-set
Multi-case release arguments (`critx.assurance-set/1`)
:::

Bind `set.json` (up to 1 MiB, 1–32 cases), every member `critx.assurance-case/2` file (up to 1 MiB each, 16 MiB aggregate, `<= 1,024` nodes and links per case, `<= 4,096` aggregate), and every cited Solution or Context original in `package/inventory.json`:

```sh
critx-cert verify set.json --input package/inventory.json --reader critx.assurance-set/1 --format json > examination.json
```

`analyze`, `verify`, and `validate` enforce identical set completeness rules (over MCP, pass `reader: "critx.assurance-set/1"` in `options`). Each `cases[]` entry declares:

| Field | Required invariant |
|---|---|
| `id` | Unique ASCII `[A-Za-z][A-Za-z0-9_-]{0,63}` matching the member file's `case.id`. |
| `key` | Distinct portable forward-slash inventory key (no drives, `.` or `..` segments, reserved names, or symlinks). |
| `byte_len`, `sha256` | Exact byte count and 64 lowercase hex digits (unprefixed in `set.json`; Solution citations inside `/2` cases keep `sha256:`). |

Every Away Goal (`away.module` + `away.goal`) and Module (`away.module` -> target `root_goal`) must match a declared `case.modules[].id`, every member case must be reachable from `root` without cycles, and an imported goal earns credit only when its entire owning case is complete.

:::heading level=3 id=verify-a-durable-handoff
Durable orchestration handoffs (`critx.durable-handoff/1`)
:::

```sh
critx-cert verify status.json --reader critx.durable-handoff/1 --input inventory.json --format json
```

Bind canonical `status.json`, LF-delimited canonical `journal.jsonl` (up to 65,536 lines, 64 MiB default JSON ceiling), and every referenced `objects/<sha256>` body in `inventory.json`. CERT verifies step kinds, admitted write destinations/authorities, monotonically increasing sheet serials, answer timestamps (`said_at` / `answered_at`), projection digests (`history.project`), and clear secret-scan receipts (`history.scan` citing `critx.scan-report/2` with `exposure: "clear"`).

`durable-journal-status` passes when journal history, retries (`not_applied` / explicit return to intent, never direct retry from `uncertain`), and held fences agree with `status.json`. `durable-recorded-completion` passes only when `verified` closure is recorded with settled steps on the current head and post-effect probes; an interrupted round leaves `durable-recorded-completion` `Unknown` (exit `1`).

:::heading level=3 id=examine-a-delegated-review
Delegated cross-family reviews (`--independent`)
:::

Extract dispatch pins from the host's separate `critx-workflow decide WORK` record (held outside the review package), place `result.snapshot.key` at the package root with all bodies at their relative keys, and pass **all** witnessed routes to a single `critx-cert analyze` call:

```bash
host=/path/to/host.decide.json
review=$(jq -er '.result.examined_review.key' "$host")
snapshot=$(jq -er '.result.snapshot.key | split("/") | last' "$host")
requirements=$(jq -er '.result.requirements.key' "$host")
pins=(--examined-review "$(jq -ce .result.examined_review "$host")"
      --requirements-binding "$(jq -ce .result.requirements "$host")"
      --snapshot-binding "$(jq -ce .result.snapshot "$host")")
while IFS= read -r route; do
  pins+=(--route-admission "$(jq -c .admission <<<"$route")" --route-receipt "$(jq -c .receipt <<<"$route")")
done < <(jq -c '.result.selected_routes[]? | select(.witnessed | length > 0)' "$host")
critx-cert analyze "$review" --input "$snapshot" --requirements "$requirements" --independent "${pins[@]}"
```

On Windows PowerShell 5.1, pass these full JSON binding strings through [`critx-cert-mcp`](/cert/integrate/#case-check-mcp) (`options.examined_review`, `options.requirements_binding`, `options.snapshot_binding`, `options.route_admission`, `options.route_receipt`) to avoid quote stripping. Each admission and receipt digest may appear at most once; the first witnessing route satisfies `independent-review`, extra routes emit `independent-witness` without double counting, and denial reasons (`no_admission`, `unbound_run`, `another_run`, `ambiguous_origin`, `source_mismatch`, `unsupported_answer`, `stale_unit`, `limit`) pinpoint why an agent origin earned no dispatch credit.

:::heading level=2 id=output-and-exits
Output channels, archives, and exit semantics
:::

Stdout carries exclusively the requested `critx.examination/1` (rendered via `--format json|text|junit`, where `text` and `junit` embed the canonical JSON SHA-256) or refusal JSON (`CX-DOC-DIAG-EXIT`). Exit `0` means every required row passed; exit `1` means at least one required row is `fail`, `unknown`, or `not_checked`; exit `2` indicates refusal, CLI usage error, or a stdout write/flush failure reported on stderr (in which case partial stdout must be discarded). `--help` and `--version` exit `0` on both binaries.

With `--features archive`, `critx-cert verify KEY --input INVENTORY --reader archive` hashes `.tar` and `.tar.zst` regular members in memory (at most 64 MiB raw, 64 MiB decoded, 256 regular members, 8 MiB per member), failing with `missing_member` for any expected inventory key absent from the archive and refusing links, duplicate keys, prefix conflicts, GNU long names, and PAX extensions (RFC 6901 + `%HH` pointer encoding under `/archive/members/`). For guidelines proposals, run `assess --input PROPOSED_INVENTORY --policy BASE_POLICY --view baseline:guidelines.json=BASE_INVENTORY`.

:::heading level=2 id=evidence-records
Evidence, ReGen, and compliance record contracts
:::

Run `critx-cert verify KEY --reader FORMAT --input INVENTORY` to verify both schema invariants and internal `critx.inventory/1` byte bindings (`report` validates schema invariants without an inventory):

- **Directed requirement traces (`critx.trace-plan/1`).** Requires nonblank `scope`, unique approved requirement IDs (or a bound `regen.requirement-set/1`), bound JUnit or `critx.examination/1` `reports`, and unique `{requirement_id, test_key, test_case}` `links` with unique `serial` integers and `origin` in `recorded|inferred`. Every requirement needs at least one `recorded` pass; `inferred`-only links yield `inferred_link_unverified`.
- **Source-bound file coverage (`critx.coverage-report/1`).** Binds `tool`, distinct `files[].source` entries (`eligible_lines`, `covered_lines <= eligible_lines`, `excluded_regions`, and paired `eligible_branches`/`covered_branches`), and optional integer basis-point floors `minimum_line_percent` and `minimum_branch_percent` (`0..=10000`, where `9500` means 95.00%). Zero eligible lines require explicit exclusion and stay `unknown`.

| ReGen or deployment format | Verification invariants |
| --- | --- |
| `regen.roundtrip/2` | Requires `relation.verdict` (or `verdict`) `== "pass"` without contradictory failing `checks`, and cross-checks `input`, `forward_output`, `reconstructed_output`, and `preformat.formatted_output` against `inventory.json`. |
| `regen.requirement-set/1` | Requires unique nonblank `requirements[].id`, valid `V1`–`V5` `strength` when present, bound `sources`, and a bound `mapping` original whenever `mapped_claims` appear. |
| `critx.public-workload/1` | Requires `applied: false`, `projection_only: true`, `public_literals: true`, `supplement.evaluated: false`, `decision: "projection-only-review"`, passing `checks`, and matching `source`/`candidate`/`supplement` inventory digests. |
| `critx.workload-review/2` | Extends projection checks across ReGen's 10 deployment formats: fails closed on `blocked` or `partial-review-with-loss`, non-empty `dispositions.blocked`, `!secret_screen_passed`, `!readback_equal`, `port_conflicts`, `mount_conflicts`, or mismatched `element_trace` / artifact digests. |
| `critx.stack-verdict/1` | Requires `applied: false` on every route and `candidate: null` on blocked routes; fails on `status: "BLOCKED"` or non-empty `unresolved` `{need, basis}` obligations. |
| `critx.rollout-review/1` | Requires `applied: false`; passes `supported` only with empty `outstanding`, `diagnostics`, and `conflicts`, non-deadlocked `availability`, and bound `input`/`evidence`; keeps `proposal` `unknown` (`unobserved_proposal`). |

:::heading level=3 id=cyclonedx-sbom
CycloneDX 1.5 and 1.6 SBOMs (`cyclonedx@1.6`)
:::

Validates `bomFormat: "CycloneDX"` (`specVersion: "1.5"` or `"1.6"`) within `critx-wire` JSON budgets: every `bom-ref` across `metadata.component`, `components[]` (recursively), `services[]`, and `compositions[]` must be unique; all `dependencies[].ref`, `dependsOn[]`, and `provides[]` edges must resolve without self-cycles; `hashes[]` must match exact lowercase hex lengths (`SHA-256`: 64, `SHA-384`: 96, `SHA-512`: 128); and any `compositions[].aggregate != "complete"` withholds `Pass` with an `sbom-composition` `unknown` row.

:::heading level=3 id=open-test-reporting
Open Test Reporting XML (`otr@1`)
:::

Parses bounded Open Test Reporting event XML (`0.1.0`, `0.2.0`, `git/...`, or unprefixed `<events>`), refusing DTDs, processing instructions, unknown entities, duplicate `<started>` IDs, parent cycles, and orphan or duplicate `<finished>` tags. Any `FAILED` node fails the examination; any `SKIPPED` or `ABORTED` node, or zero leaf tests, remains `unknown`; only a closed non-empty tree with every node `SUCCESSFUL` passes.

## JUnit, SARIF, lint ratchets, runs, and packets

`report` records observations in `options.reports`. Use `test` or `assess` to apply a preset. The built-in readers below use ReGen 2.2.0 directly without `--mapping`.

| Reader | Input and decision boundary |
| --- | --- |
| `ctest-xml` | Read a CTest dashboard report. The `required-tests-passed` preset retains omitted and skipped tests, even when other results pass. |
| `cppcheck-xml`, `clang-tidy` | Read XML v2, text diagnostics or exported fixes. Use `--scan-subject KEY` to bind reported locations. A diagnostic stream alone leaves scan completion unknown under `no-error-findings` and `lint-ratchet`. |
| `cbmc-json`, `kani-json` | Read model-checking outcomes, including violated and undetermined properties. Use a recipe to check required properties, reachability and unwinding. |


- **JUnit (`junit`, `nextest-junit`).** CERT checks XML 1.0 syntax and reconciles each declared suite count (`tests`, `failures`, `errors`, `skipped`, `disabled`) with the reported cases. A suite that declares a disabled case without identifying it is inconsistent. Under `required-tests-passed`, `skipped` or `unavailable` discovery suites emit required `unknown` rows, nextest filter mismatches emit `filtered_out`, and execution attributes (`status="run"`, `result="completed"`, `disabled="false"`, `skipped="false"`, `executed="true"`, `enabled="true"`) must confirm execution or yield `not_executed`.
- **SARIF (`sarif@2.1.0`).** Under `no-error-findings` and `lint-ratchet`, error findings fail, producer-suppressed errors stay `unknown` (`suppressed_error_unreviewed`), `open`/`review` kinds yield `review_required`, and `executionSuccessful: false` or tool error notifications emit `reported_incomplete`. Clearing absent baseline sites under `lint-ratchet` requires a `whole-input` completed Clippy run matching target, exact features, and `scan_subjects`, plus bound single-attribute `#[expect]` / `cfg_attr` ranges for justification classification.
- **Decision support.** Each required passing row in a recorded examination needs matching originals for every citation. CERT compares the `policy_sha256` in the run plan’s guidelines lock with the current plan’s lock, even when their keys differ. A missing input lock, malformed digest or policy change leaves the criterion `Unknown`.
- **Runs (`critx.run/1`) and packets (`critx-wire.packet/1`).** Validate run outputs with `--output ROLE=KEY=VALIDATOR` and compare attempts via `--original RUN --relation exact-bytes|member-outcomes` across allowlisted environment constraints. Inspect packets with `--packet-plan-sha256 HEX` (plus optional `--packet-profile-sha256`, `--packet-level declared|content`, `--packet-base`, `--packet-review`, `--packet-openings`, `--packet-withheld`, and `--pins` for `dispose-findings` rejection checks).
