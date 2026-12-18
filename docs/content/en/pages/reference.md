+++
title = "CLI commands, purposes and exits"
description = "Reference for the whole-case command, seven examination purposes, inventory views, delegated review pins, diagnostics and report options."
template = "page.html"
slug = "reference"
nav = "reference"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Purposes and exits"
+++

`critx-cert capabilities` lists the readers available for each of the seven purposes under `purposes`. The caller selects the interpretation. To choose by task, see [Choose an examination](/cert/workflows/).

## Strict single-case command

```text
critx-cert assurance-case-check CASE --input INVENTORY [--gsn ID] [--format text|json|junit]
```

The [whole-case check](/cert/assurance-cases/#case-check) uses the `analyze` purpose. It accepts only `critx.assurance-case/2` and has no `--reader` option. `INVENTORY` is a required file path. `CASE` is a key relative to the inventory directory. `ID` adds a trace for a local node or link without filtering the graph or its required rows.

- Exit `0`: the argument is complete and all required rows pass.
- Exit `1`: a required obligation did not pass. If the case matches its inventory entry but cited evidence is missing or modified, inspect the `solution` or `citation` row. For unresolved support from another case, use the [set reader](#assurance-set).
- Exit `2`: refusal, usage error or [output failure](#output-and-exits). CERT cannot examine a missing or modified `CASE`. A `/1` case, an invalid selector or any `--reader` argument also returns `2`.

Exits `0` and `1` produce a `critx.examination/1` record, rendered as canonical JSON by default. Exit `2` produces no examination.

Focused `analyze` requires an inventory and an explicit reader. Use `--reader critx.assurance-case/2 --gsn ID` or `--reader critx.assurance-set/1 --gsn CASE:ID`. In the latter selector, `CASE` is the case **ID**, not a file key. See `gsn_selection` and `limits.examination.gsn` in `capabilities` for the supported selectors and budgets.

## Choose a purpose

| Command | What it checks |
|---|---|
| `audit INVENTORY` | Compares every selected key against its recorded byte length and SHA-256 digest, reporting missing and modified bodies on separate rows. |
| `report KEY --input INVENTORY --reader FORMAT` | Checks inventory byte bindings and validates the selected native record's typed structure. |
| `assess KEY --input INVENTORY --reader FORMAT --policy KEY` | Runs native report validation and evaluates every criterion in the selected, bound `critx-cert-policy/1` (or built-in preset). |
| `analyze KEY --input INVENTORY` | Compares a saved review against required units and reports open findings. For independent credit, [bind the examined review and requirements](#examine-a-delegated-review) to the dispatch host's decision and supply every witnessed admission/receipt pair in one invocation; without dispatch pins, CERT describes the supplied bytes without awarding independent-review credit. Other readers inspect packets, assurance cases, graphs, and recorded runs. |
| `validate KEY --input INVENTORY --reader FORMAT` | Checks lifecycle relationships across caller-selected views; external references remain byte-bound only unless you attach a content reader (`--native KEY=FORMAT`). The explicit [assurance set reader](#assurance-set) checks a single delivery instead. |
| `verify KEY --input INVENTORY --reader FORMAT` | Compares original bytes, [assurance sets](#assurance-set), proof bindings, recorded runs, [durable handoffs](#verify-a-durable-handoff), saved archives, or transformation receipts; a model proof receipt alone cannot establish V5 code agreement. |
| `test KEY --input INVENTORY [--run KEY ...]` | Compares recorded stage attempts, or applies `--preset required-tests-passed` to reconcile report members against bound test discovery. |

## Select an inventory and views

Pass the path to your inventory file with `--input`; positional `KEY`, policy, and requirements arguments all name logical keys inside that inventory. When examining lifecycle records, repeat `--view baseline:PLAN=INVENTORY`, `--view attempt:RUN=INVENTORY`, and (for an overwritten input) `--view inputs:RUN=INVENTORY`.

Each view resolves its members strictly relative to its own inventory; CERT never resolves an absent baseline from the delivery view, and no input record selects a reader or policy. Supply only views cited by the examination. `validate` checks each evidence-basis decision result against its cited canonical examination and judged run inputs while keeping other bound-only references required and unchecked. Use `audit --offered KEY` to declare an offered population explicitly without scanning a directory.

:::heading level=3 id=assurance-set
Check a release argument against product originals
:::

Use `critx.assurance-set/1` when a release goal depends on goals maintained in separate product cases. The `analyze`, `verify` and `validate` purposes apply the same completeness rule. Select the reader explicitly; none of these commands runs a producer or reads a rendered diagram.

For CI, [preserve the status and canonical bytes](/cert/integrate/) even when a required row does not pass. The following examples use a POSIX shell in the parent directory of `package/`:

```sh
critx-cert verify set.json --input package/inventory.json --reader critx.assurance-set/1 --format json > examination.json
```

Exit `0` requires every required row to pass. Exit `1` preserves the examination with gaps. Exit `2` returns refusal JSON, for example when the descriptor repeats a key or exceeds a bound. Do not rebuild the inventory from the files that arrived.

For an audit, check the entire delivered inventory first. Then inspect the argument separately, including the original that declares each unresolved dependency:

```sh
critx-cert audit package/inventory.json --format json > inventory-check.json
critx-cert analyze set.json --input package/inventory.json --reader critx.assurance-set/1 --format json > argument.json
jq '.obligations[] | select(.required and .outcome != "pass") | {criterion,target,reason,evidence}' argument.json
```

For dedicated validation, run `critx-cert validate set.json --input package/inventory.json --reader critx.assurance-set/1 --format json`. This selection takes no lifecycle views or `--native` readers. Without the explicit reader, `validate` still expects a decision. For MCP, call `critx_cert_evaluate` with `operation` set to the chosen purpose, `entry` set to `set.json` and `options` set to `{"input":"package/inventory.json","reader":"critx.assurance-set/1","format":"json"}`. Supply the inventory and members under `package/` inline or relative to the configured server root.

The `critx.inventory/1` entries bind `set.json` at the inventory root, every case original and every cited file. The descriptor is a closed JSON object with `format` (`critx.assurance-set/1`), `root` (one selected ID) and `cases` (1 to 32 entries, in any order). Each entry has exactly these fields:

| Field | Binding |
|---|---|
| `id` | Unique ASCII `[A-Za-z][A-Za-z0-9_-]{0,63}`, identical to the original's `case.id`. |
| `key` | Distinct portable inventory key such as `release/assurance-case.json`. Use forward slashes and no absolute paths, drives, `.` or `..` components, reserved names, aliases or symlinks. |
| `byte_len`, `sha256` | Integer length and 64 lowercase hexadecimal digits over the entire unmodified `critx.assurance-case/2` file, including its `authority_boundary`. Use the inventory spelling without a prefix. |

A Solution or Context in `sensor/assurance-case.json` that cites `checks/run.txt` needs `sensor/checks/run.txt` in the inventory. These `/2` digests retain the `sha256:` prefix. Parent components in evidence paths may not leave the inventory root. An unlisted file cannot supply evidence. Unrelated inventory entries do not select additional cases.

Every Away Goal or Module names both a declared `case.modules[].id` and a selected case through `away.module`; `node.module`, if present, must agree. An Away Goal references `away.goal` in that case, whereas a Module references its root goal. Every case must be reachable from `root` without cycles. A shared descendant is examined once. For a single product, select that case as the root.

`expected` records the case pins. Compare `case-original` rows with `case-reference` and `case-graph` before interpreting `case-support`. A target such as `sensor:G1` names a local element, not `release:G1`. `solution` and `citation` distinguish absent files from changed bytes. `open-element`, `challenge`, `claim-point`, `unsupported-goal` and `external-support` locate incomplete dependencies. A supported label cannot close an open child. A design record cannot supply observed execution. A pass establishes binding and argument support under these rules, not the truth or sufficiency of a claim, Domain Acceptance or release authority.

The inclusive limits are 1 MiB for the descriptor, 1 MiB per case and 16 MiB for all case originals. Each case admits at most 1,024 nodes and 1,024 links; the set admits 4,096 of each. Each JSON container admits at most 1,024 entries. Repeated keys are invalid. The active JSON depth, node and transport budgets also apply; inspect `capabilities` under `limits.examination` and `limits.examination.assurance_set`.

:::heading level=3 id=verify-a-durable-handoff
Verify a durable handoff
:::

```sh
critx-cert verify status.json --reader critx.durable-handoff/1 --input inventory.json --format json
```

`critx.durable-handoff/1` selects a CERT reader, not a `format` field in `status.json`. For MCP, call `critx_cert_evaluate` with `operation: "verify"`, `entry: "status.json"` and `options: {"reader":"critx.durable-handoff/1","input":"inventory.json","format":"json"}`. Without the selector, `verify` compares only the selected file's bytes.

The inventory must contain `status.json`, `journal.jsonl` and exactly the retained `objects/<sha256>` cited by the export. CERT resolves objects by digest and length, even when successive revisions reuse a logical key. It checks the product, version, environment, step IDs and kinds, and probe names against the admitted description and bindings. For each write, the destination and authority must resolve to the admitted service, coordinate, audience and authority. Each head binds membership and revision. A correction cites the old head; subsequent records use the new one.

CERT compares the final sequence, preparation, claims, observations, answer coverage and closure with status. It checks every sheet row's target and matches held writes by step and fence. Sheet numbers cannot decrease or name different sheets. Each answer needs a distinct ID and a later recorded time than the previous answer for each selected row (`said_at` for conversation answers, `answered_at` otherwise). These comparisons establish recorded order, not who answered or when.

Preparation links the recorded plan and approving verdict. A successful `history.project` read must match the claimed projection digest. A successful `history.scan` read must cite a `critx.scan-report/2` for the declared source with `exposure: "clear"` and no hits. CERT does not repeat the scan. Retained pins, corrections, cited decision records, probes and other adapter results receive byte checks only.

`durable-journal-status` can pass for an interrupted round. The separate required `durable-recorded-completion` row needs a recorded `verified` closure, settled steps on the current head and a nonempty set of declared probes sampled no earlier than the last recorded effect. Outstanding fences prevent completion even when a correction replaced the attempt or a later reading found matching bytes. A missing original leaves a check unknown; a contradiction fails it. Either prevents exit 0. A malformed record or unknown entry kind causes a refusal.

CERT reads canonical status JSON and up to 65,536 canonical journal records, each terminated by LF. The journal and the combined protocol records each have the JSON byte limit (64 MiB by default). The latter includes the round name and binding key repeated for each selected answer row. Status, journal rows, description, bindings, scan reports and preparation records share the JSON node budget. `capabilities` lists the other JSON and inventory limits.

After `not_applied` or an explicit return to intent, a retry must preserve the request, precondition, expected state and sealed entries, and respect any recorded `retry_after_ms`. On an uncertain write, a further observation on the same fence can report only `uncertain`, `applied` or `correspondence`. A new attempt directly from `uncertain` falls outside this reader, even with a recorded release. Neither that retry nor a retry that restores an earlier claim can pass `durable-journal-status`.

For replaced attempts CERT compares the revision head, correction sequence, step, claim, outcome and outstanding fences. It does not validate scheduling, retry permissions, handover details, lineage or version disposition. The later orchestration sample and enqueue flag do not establish delivery. Even a recorded completion neither authenticates an author nor authorizes release.

:::heading level=3 id=examine-a-delegated-review
Examine a delegated review
:::

Obtain the dispatch host’s saved decision (`critx-workflow decide WORK`) separately from the review package. Extract the bindings below from that decision; you do not need Workflow on the examining machine. Place the inventory named by `result.snapshot.key` at the package root under its original filename, with all retained bodies stored at their keys relative to it; never pass a nested manifest to `--input`.

Examine `result.examined_review`. It references delivered files and host-bound originals at their own keys and points each witnessed dispatch's source to the key pinned by its receipt; other cited bytes live under `.critx/work/WORK/review-context/<digest of the published key>/<digest of the bytes>`, where a stated judgment may describe an earlier revision rather than the current passage.

The dispatch host omits judgments and waivers lacking a host statement, closing dispositions lacking a receipt, and any closures that depend on them. Your invocation binds the examined input to that host decision. CERT applies the disposition rules in `critx-protocol` to the supplied review without checking for a separate closure receipt. When republishing a review, use the publication (`review`), never the examined input.

Pass every route with witnessed units to **one** `critx-cert analyze` invocation (running one invocation per route shows only that single route's coverage). From the package root in Bash with `jq`:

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

Windows PowerShell 5.1 can strip quotes from native JSON arguments. Use the [stdio interface](/cert/integrate/) to pass the bindings as strings without routing them through a shell. Keep the separate host decision outside the package.

`--examined-review` and `--requirements-binding` accept the full JSON binding objects from `result.examined_review` and `result.requirements`, not bare keys, and both are mandatory whenever you supply dispatch pins. `--snapshot-binding` verifies the inventory's original filename, byte length, and SHA-256 digest against `result.snapshot`; it also works standalone without granting independent credit. On MCP, pass these same JSON strings in `options.examined_review`, `options.requirements_binding`, and `options.snapshot_binding`.

Pair `--route-admission JSON` and `--route-receipt JSON` positionally, supplying each full binding (`key`, `format`, `byte_len`, `sha256`) rather than a filename. Use each admission digest and receipt digest at most once, even if identical bytes appear under another key. On MCP, pass ordered arrays of JSON strings in `options.route_admission` and `options.route_receipt` (a single string per field also works). Although the package's own review-credit record also lists `selected_routes`, it is part of the examined evidence and supplies no pins.

A passing `independent-review` row reports `clean by ORIGIN (PROVIDER/MODEL), witnessed by its dispatch` (or `finding` instead of `clean`) together with the witnessing receipt, using the provider and model observed by the dispatch host. The first matching pair satisfies the required row; each extra matching pair emits an `independent-witness` row so the unit is never double-counted. The dispatch witnesses the verdict, cited remark IDs, and note on the bound revision and item, while remark text, severity, and dispositions remain claims of the review; a pass neither accepts delivery nor closes a finding. `route_not_selected` indicates that no pin pair was supplied, `not_witnessed` indicates that no selected pair witnessed that required unit, and an advisory `independent-route: no_witnessed_units` row flags a selected receipt whose pair witnessed nothing.

Each `independent-origin` reason applies strictly to the cited dispatch pair and agent judgment rather than the actor's identity; human judgments present in the examined input receive attribution without triggering a dispatch denial.

| Code | Meaning and next step |
|---|---|
| `no_admission` | The origin lacks dispatch metadata, or the selected admission and receipt do not establish its review dispatch. Check the host's pair, or dispatch the reviewer if the judgment is only an imported claim. |
| `unbound_run` | The origin matches the selected dispatch, but its run reference or run body is missing. Supply the retained run and its binding. |
| `another_run` | The run, actor, or observed model disagrees with the dispatch, or the supplied run fails validation as its completed review. Check the retained run and obtain the intended dispatch; a separate turn by the same actor earns no credit. |
| `ambiguous_origin` | More than one origin resolves to the same dispatch. Obtain a review with unambiguous attribution. |
| `source_mismatch` | The input inventory or the bound unit revision does not match. Restore the dispatch's source inventory and originals. |
| `unsupported_answer` | The retained answer is missing, invalid, conflicting, or does not support this judgment. Supply the exact answer or dispatch the reviewer again. |
| `stale_unit` | The judgment or answer does not match the required item on this revision. Have the planned reviewer judge the updated item. |
| `limit` | A bounded reader hit its resource budget before finishing. Examine a smaller review or selection within the stated limits. |

The lifecycle validator evaluates one root at a time and may reread a shared plan or input inventory across runs; before validating each run, CERT charges the byte lengths of the run, its input inventory, and its cited plan against one examination-wide byte allowance (not a raw count of every byte read).

:::heading level=2 id=output-and-exits
Output and exits
:::

For an examination, exit `0` means all required obligations passed; exit `1` means a required row is `fail`, `unknown` or `not_checked`. Both yield examinations. Text marks optional rows with `(optional)` and escapes control characters within a line. Read the original field values from JSON.

The CLI writes only the selected result to stdout. Exit `2` with a JSON refusal means CERT rejected the request or input. If writing or flushing stdout fails, CERT exits `2` and reports the delivery error on stderr when possible. Discard any partial output and check the destination or pipe reader. Keep stderr separate from the record. See [findings and recovery](/cert/integration/) for worked examples.

`critx-cert --help` and `critx-cert --version` print the requested information and exit `0` on successful delivery. The same flags work on `critx-cert-mcp` without starting a session.

Select output rendering with `--format json|text|junit`; text and JUnit presentations include the canonical JSON digest, while refusals always stay JSON. MCP accepts the same option keys in `options`, returning the canonical examination in structured content and the chosen rendering in text content (defaulting to canonical JSON bytes on success, or refusal JSON on refusal). Run `capabilities` to inspect the readers and examination budgets for your build. Check the [stdio frame limit](/cert/integrate/#limits) separately.

## Archives and proposal baselines

With the `archive` feature, `critx-cert verify FILE --reader archive` inspects a saved tar or Zstandard-compressed tar without extraction. Use `verify KEY --input INVENTORY --reader archive` to compare members with independently selected bindings. A member without an expectation remains unchecked. An intact archive cannot establish that a restore succeeded.

The reader accepts at most 64 MiB of raw input, 64 MiB decoded, 256 regular members, 8 MiB per member and 64 MiB of member data in total. It refuses links, GNU long names and PAX extension headers. After `/archive/members/`, a refusal pointer encodes `~` as `~0`, `/` as `~1`, and `%` or any byte outside printable ASCII as `%HH`.

To assess a [CritX guidelines](https://critx.ai/guidelines/) proposal against a base release, run `assess --input PROPOSED_INVENTORY --policy BASE_POLICY --view baseline:guidelines.json=BASE_INVENTORY`. The selected base index provides the governing schema originals (proposal schemas are compared rather than compiled), while the selected base policy defines the obligations and expected pin values.

## Compare reports and runs

To examine a run record, pass `--reader critx.run/1` and repeat `--output ROLE=KEY=VALIDATOR`. When combining a run with a report preset, the frozen TOML entry, reader build, mapping, and policy keys must agree; `expected_members` lists bound `cargo-nextest` discovery files, and `scan_subjects` lists bound source files.

To compare against an earlier run, pass `verify` with `--original RUN --relation exact-bytes|member-outcomes` and its attempt view. CERT compares the `requested` object of the `environment` input field by field against the `observed` object of the `environment-observation` output (these hold allowlisted constraints rather than full host environment dumps); missing observations or validators produce no match, and CERT never executes either tool.

Under `required-tests-passed`, `options.reports[i].report_members` reports the selected (`discovered`) and distinct reported (`observed`) member counts and their `outcome` for that report alone (`discovered` is `null` when no discovery list is selected). Those counts never establish that discovery and tests came from the same attempt, that the receipt is complete, or that an entire stage or platform passed.

Under `lint-ratchet`, a successful Clippy `build-finished` event clears absent baseline sites only for a `whole-input` catalog invocation with matching receipt inputs, exit code `0`, and no omissions. Freeze the selected packages' source files in `scan_subjects`; each item must live in those files, be observable under the run target and exact feature set, and join on Cargo target name, file, and item. Other targets, other feature sets, and unselected files remain unexamined, and a direct report without explicit completed subjects receives no absent-site coverage.

For packet examination, pass `--packet-plan-sha256 HEX` and (when using a tailored vocabulary) `--packet-profile-sha256 HEX`. Choose inspection depth with `--packet-level declared|content` (default `content`). Compare against a bound base manifest with `--packet-base KEY` (adding `--view baseline:BASE=INVENTORY` for a distinct base vocabulary), and repeat `--packet-review ID` to select saved review occurrences.

For a public packet, supply `--packet-openings KEY` and repeat `--packet-withheld PUBLIC_PATH=PRIVATE_KEY`; opened bytes are compared for integrity rather than credited as reviewed private content. For a rejection of a blocking finding on a technical review, CERT checks that the disposition comes from the originating actor or an actor holding a caller-selected `dispose-findings` pin passed via `--pins KEY` (establishing entitlement for that examined disposition rather than general authority to act), while edit-backed resolutions are checked separately against the original bytes without disposition pins.
