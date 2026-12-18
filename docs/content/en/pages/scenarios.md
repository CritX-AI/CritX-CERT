+++
title = "Compare reports, runs and reviews"
description = "Walk through concrete CERT commands covering file audits, SARIF scans, lint ratchets, test discovery, run comparisons, and saved reviews."
template = "page.html"
slug = "scenarios"
nav = "scenarios"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Command walkthroughs"
+++

Use these examples to distinguish a missing observation from a failed check. For your own collection, substitute the [inventory paths and keys](/cert/inputs/) from the relevant revision. Keep the expected subjects, discovery and review requirements independent of the output under examination.

Run the examples from the CERT checkout with `critx-cert` on your `PATH`. Unless marked otherwise, the commands work in both PowerShell and POSIX shells. Inspect `criterion`, `target`, `outcome` and `reason` in `critx.examination/1`. On exit `2`, [resolve the refusal](/cert/integration/) before comparing findings.

## Audit four files

Check whether the shipped assurance-case files match the lengths and SHA-256 digests recorded in their flat inventory:

```sh
critx-cert audit examples/assurance-case/inventory.json
```

CERT exits `0` with four passing `bytes` rows covering `case.json`, `policy.json`, and both evidence files; byte agreement confirms file integrity without inspecting the argument inside `case.json`.

:::heading level=2 id=prepare-the-report-examples
Prepare the report examples
:::

Skip this step for an existing collection. For the scan, lint, test and run examples, use Python 3 once to unpack the synthetic originals and inventories:

Windows PowerShell:

```powershell
py examples/report-inputs/prepare.py report-inputs
```

POSIX shell:

```sh
python3 examples/report-inputs/prepare.py report-inputs
```

The script writes inventories beneath `report-inputs` and refuses to overwrite an existing directory; it never launches a scanner or test runner.

:::heading level=2 id=assess-a-mapped-scan
Assess a mapped scan
:::

An empty SARIF findings array can look clean even when the scanner skipped half your codebase. Evaluate `scan.json` against two declared subjects, `A` and `B`, using a ReGen mapping and the `no-error-findings` preset:

```sh
critx-cert assess scan.json --input report-inputs/reports/inventory.json --reader sarif@2.1.0 --preset no-error-findings --mapping map.toml --scan-subject A --scan-subject B
```

CERT exits `1`: `no-error-findings` passes for `A` and reports `unknown` for `B`, because the scan recorded completion only for `A` and an empty findings array gives no coverage for `B`.

:::heading level=2 id=assess-a-lint-baseline
Assess a lint baseline
:::

Check a Clippy JSON Lines stream against a scoped lint baseline (`lint-ratchet`) on a Linux scan:

```sh
critx-cert assess scoped.jsonl --input report-inputs/reports/inventory.json --reader sarif@2.1.0 --preset lint-ratchet --mapping scoped.toml --lint-context lint.json
```

CERT exits `1`: `clippy::needless_bool` is new in `a.rs`, still present and listed in `b.rs`, fixed yet stale in the baseline for `c.rs`, and unexamined in `win.rs`, while the suppression at `c.rs:0` stays unclassified. Only primary spans count as lint sites, and a Linux scan cannot verify a fix in Windows-only code.

:::heading level=2 id=test-against-discovery
Test against discovery
:::

Compare a saved `cargo-nextest` JUnit report (`suite.xml`) against its bound test discovery list (`list.json`):

```sh
critx-cert test suite.xml --input report-inputs/reports/inventory.json --reader nextest-junit --preset required-tests-passed --discovery list.json
```

CERT exits `1`: binary `A`'s `tests::parse` fails with reason `divergent` because the report records both a failure and a passing retry on unchanged inputs, while binary `B`'s test has no recorded result, failing coverage (`missing_result`) and leaving its outcome `unknown` (`missing_member`).

:::heading level=2 id=compare-two-recorded-runs
Compare two recorded runs
:::

Verify that two distinct recorded attempts (`run-1.json` and `original.json`) agree on their selected baseline plan, inputs, allowlisted environment constraints, and reported member outcomes:

```sh
critx-cert verify run-1.json --input report-inputs/runs/inventory.json --reader critx.run/1 --view baseline:plan.json=report-inputs/baseline/inventory.json --view attempt:run-1.json=report-inputs/runs/inventory.json --view attempt:original.json=report-inputs/runs/inventory.json --original original.json --relation member-outcomes --output report=suite.xml=nextest-junit
```

CERT exits `0` with a passing `receipt-comparison` row for `run-1.json` carrying reason `member-outcomes`; the two saved attempts match on environment, inputs, and outcomes without CERT rerunning or authenticating either execution.

:::heading level=2 id=analyze-a-saved-review
Analyze a saved review
:::

Select the required review units before examining the judgments. The first command prepares a new `review-inputs` directory with [the pinned source libraries](/cert/getting-started/). The second compares the saved review with the requirements:

```sh
cargo --config ci/cargo-siblings.toml run --locked --no-default-features --example prepare -- review-inputs
critx-cert analyze review.json --input review-inputs/fix/inventory.json --requirements requirements.json
```

CERT exits `1`: although the `still-blocked` finding carries a recorded resolution and the `fix` edit checks out against both before and after originals, two independently required review units are missing, so the review neither covers the full selection nor establishes reviewer independence.

When a fix is committed at `HEAD`, extract both revisions directly from Git before inventorying the review package. Set `PKG` to your review package directory and write to the exact storage keys named by your review (use Git Bash on Windows, because Windows PowerShell 5.1 re-encodes redirected output):

```sh
mkdir -p "${PKG:?set PKG to the review package directory}/originals"
git show HEAD^:repo/draft.md > "$PKG/originals/draft-1.md"
git show HEAD:repo/draft.md > "$PKG/originals/draft-2.md"
```

Place `result.snapshot` at the package root under its original filename. Using the dispatch host's separate `critx-workflow decide WORK` output, supply the full `snapshot`, `examined_review`, and `requirements` bindings together with every witnessed `selected_routes` admission/receipt pair to [one examination](/cert/reference/#examine-a-delegated-review). Without dispatch pins, CERT describes only the supplied bytes and awards no independent credit; a separate turn by the same actor earns no credit, and a witnessed judgment never closes another origin's blocking finding (including when it cites only a deferred finding).

To check which items inside a packet are covered by a saved review occurrence (`clean`), supply the packet's plan digest, the review occurrence ID, and the reviewer pins:

```sh
critx-cert analyze packet.json --input review-inputs/packet/inventory.json --reader critx-wire.packet/1 --packet-plan-sha256 aef0c4bf59fdde743cb84b7995bf08807639cf407f64bfc4be6ccaadecc32da1 --pins pins.json --packet-review clean --format text
```

CERT exits `1` and emits the aggregate and per-item review rows:

```text
packet-review-set [packet.json] Unknown: selected records, not independent route credit
packet-review [kernel] Pass: current_clean_judgement; review=clean.json unit="whole-file" user="reviewer" revision=src/kernel.rs@d55d9a30ba9aa3be07ffea8a54f09907916b5c043e4e74e9c556aa5301f7fadc
packet-review [spec] Unknown: in review set; not shown reviewed
```

The `kernel` row cites `clean.json` and the exact judged bytes attributed to a user listed as a person in `pins.json`, while `spec` stays `Unknown` because no record shows it reviewed; the row neither authenticates that user nor establishes an independent review route.
