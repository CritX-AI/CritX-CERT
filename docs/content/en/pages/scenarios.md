+++
title = "Examine reports, SBOMs, and runs"
description = "Run concrete CERT procedures across inventories, SARIF scans, lint ratchets, test discovery, Open Test Reporting, CycloneDX SBOMs, ReGen deployment reviews, run comparisons, and saved reviews."
template = "page.html"
slug = "scenarios"
nav = "scenarios"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Reports, SBOMs, and runs"
assurance = ["critx-cert:G2", "critx-cert:G3", "critx-cert:G4", "critx-cert:G11", "assurance:Archive"]
+++

A CTest run that skips a suite and a bounded proof that leaves a property unverified both need follow-up. Read the original reports first, then compare them with the required population.

## Examine C, C++ and Rust reports

For a delivery with a CMake build, C and C++ diagnostics and a Rust proof harness, select the matching readers directly.

```sh
critx-cert test reports/ctest.xml --reader ctest-xml --input delivery/inventory.json --discovery discovery.json
critx-cert report reports/cppcheck.xml --reader cppcheck-xml --input delivery/inventory.json
critx-cert report reports/tidy.yaml --reader clang-tidy --input delivery/inventory.json
critx-cert report reports/cbmc.json --reader cbmc-json --input delivery/inventory.json
critx-cert report reports/kani.json --reader kani-json --input delivery/inventory.json
```

Inspect the reported locations and the scope in `completed_subjects` and `omissions`. A successful decode can expose a failing property. [Examine the recipe](/cert/repeat-verification/) to check the required properties and the exact input revision before repeating any step.

For an existing repository, retain the baseline and source items for each configuration. The [lint comparison](#assess-a-lint-baseline) identifies new diagnostics and entries that remain listed after a fix. For an external assessment, place the same files in a separate delivery directory and leave the assessed checkout untouched.

Run the remaining commands from the CERT checkout root with `critx-cert` on your `PATH`.

## Audit a flat inventory

1. Compare the four files in `examples/assurance-case/` against their sealed byte lengths and SHA-256 digests. Expect exit `0` and four `bytes` `Pass: matched` rows; if any file fails with `missing_body` or `binding_mismatch` (exit `1`), restore the exact original before inspecting `case.json`:

```sh
critx-cert audit examples/assurance-case/inventory.json --format text
```

:::heading level=2 id=prepare-the-report-examples
Prepare the report examples
:::

1. Materialize the disposable SARIF, Clippy, nextest, and two-run fixtures beneath a fresh `report-inputs` directory (skip this step when examining your own delivery). Expect exit `0` without running any external scanner or test harness; if `report-inputs` already exists, remove it or pick a new folder name:

Windows PowerShell:

```powershell
py examples/report-inputs/prepare.py report-inputs
```

POSIX shell:

```sh
python3 examples/report-inputs/prepare.py report-inputs
```

:::heading level=2 id=assess-a-mapped-scan
Assess a mapped scan
:::

1. Evaluate `scan.json` (which carries an empty `findings` list yet completed only subject `A`) against declared scan subjects `A` and `B` under `no-error-findings`. Expect exit `1`: `A` passes while `B` stays `Unknown`, preventing an empty findings array from masking an unscanned target:

```sh
critx-cert assess scan.json --input report-inputs/reports/inventory.json --reader sarif@2.1.0 --preset no-error-findings --mapping map.toml --scan-subject A --scan-subject B --format text
```

:::heading level=2 id=assess-a-lint-baseline
Assess a lint baseline
:::

1. Check the Clippy JSON Lines stream (`scoped.jsonl`) against the scoped Linux lint baseline (`lint.json`) under `lint-ratchet`. Expect exit `1`: `clippy::needless_bool` fails as a new violation in `a.rs`, matches the ratified baseline in `b.rs`, flags a stale baseline entry in fixed `c.rs` alongside an unclassified `#[expect]` at `c.rs:0`, and leaves Windows-only `win.rs` unexamined:

```sh
critx-cert assess scoped.jsonl --input report-inputs/reports/inventory.json --reader sarif@2.1.0 --preset lint-ratchet --mapping scoped.toml --lint-context lint.json --format text
```

:::heading level=2 id=test-against-discovery
Test against discovery
:::

1. Reconcile `suite.xml` against the independent `cargo-nextest` discovery manifest `list.json`. Expect exit `1`: `["A", "tests::parse"]` fails with `divergent` (a failure followed by a passing retry on identical inputs), while omitted `["B", "tests::parse"]` fails `test-coverage` (`missing_result`) and leaves `test-member` `Unknown` (`missing_member`):

```sh
critx-cert test suite.xml --input report-inputs/reports/inventory.json --reader nextest-junit --preset required-tests-passed --discovery list.json --format text
```

## Check Open Test Reporting, CycloneDX SBOMs, and ReGen deployment receipts

Run these checks directly against the compliance fixtures shipped under `tests/fixtures/compliance/` ([browsable in the catalog](/cert/explore/)).

1. Verify a closed Open Test Reporting XML event stream (`otr@1`). Expect exit `0` with `otr-test [["monitor-suite","deadline_alarm"]] Pass: successful` and `otr@1 [events-otr-1.xml] Pass: all_successful`; orphan `<started>` tags cause a refusal (exit `2`), while `SKIPPED`, `ABORTED`, or zero-leaf histories stay `Unknown` (exit `1`):

```sh
critx-cert test tests/fixtures/compliance/events-otr-1.xml --reader otr@1 --format text
```

2. Validate a CycloneDX 1.6 JSON SBOM (`cyclonedx@1.6`). Expect exit `0` with `cyclonedx@1.6 [sbom-cyclonedx-1.6.json] Pass: complete_sbom`; duplicate `bom-ref` identifiers, dangling dependency edges, or any `compositions[].aggregate` value other than `complete` withhold `Pass`:

```sh
critx-cert report tests/fixtures/compliance/sbom-cyclonedx-1.6.json --reader cyclonedx@1.6 --format text
```

3. Check a ten-format ReGen deployment projection receipt (`critx.workload-review/2`) such as `critx-workflow infra` consumes before provisioning verification runners, together with ReGen `/2` conversion metrics from a transferred requirements package. Expect exit `0` (`Pass: projection-only-review` and `Pass` on `native`); blocked dispositions, failed secret screens, port/mount conflicts, or `applied: true` fail closed:

```sh
critx-cert report tests/fixtures/compliance/workload-review-v2.json --reader critx.workload-review/2 --format text
critx-cert report examples/score-exchange/delivery/after/receive-metrics.json --reader regen.transformation-metrics/2 --format text
```

For inventory-bound requirement traces (`critx.trace-plan/1`) and integer basis-point source coverage (`critx.coverage-report/1`), pass `--input INVENTORY` under `critx-cert verify` as shown in the [monitoring requirements](/cert/examples/cfs-monitor/) and [health-check coverage](/cert/examples/fprime-health/) workbenches.

:::heading level=2 id=compare-two-recorded-runs
Compare two recorded runs
:::

1. Compare two recorded `critx.run/1` attempts (`run-1.json` and `original.json`) across separate baseline and attempt views using `--relation member-outcomes`. Expect exit `0` with a passing `receipt-comparison` row on `run-1.json`, confirming matching baseline plan, input digests, allowlisted environment observations, and JUnit member outcomes without rerunning either job (`--relation exact-bytes` requires byte-for-byte identical report outputs):

```sh
critx-cert verify run-1.json --input report-inputs/runs/inventory.json --reader critx.run/1 --view baseline:plan.json=report-inputs/baseline/inventory.json --view attempt:run-1.json=report-inputs/runs/inventory.json --view attempt:original.json=report-inputs/runs/inventory.json --original original.json --relation member-outcomes --output report=suite.xml=nextest-junit --format text
```

:::heading level=2 id=analyze-a-saved-review
Analyze a saved review
:::

1. Materialize the disposable review package (`review-inputs`) using the [pinned sibling crates](/cert/getting-started/) and analyze `review.json` against independently selected `requirements.json`. Expect exit `1`: even though the edit-backed resolution checks out against before-and-after originals, two required review units are absent from the review:

```sh
cargo --config ci/cargo-siblings.toml run --locked --no-default-features --example prepare -- review-inputs
critx-cert analyze review.json --input review-inputs/fix/inventory.json --requirements requirements.json --format text
```

2. Check item-level review coverage inside a wire packet (`review-inputs/packet/inventory.json`) against caller-selected `pins.json` and `--packet-plan-sha256`. Expect exit `1` with `kernel` passing (`current_clean_judgement`) and `spec` remaining `Unknown` (`in review set; not shown reviewed`):

```sh
critx-cert analyze packet.json --input review-inputs/packet/inventory.json --reader critx-wire.packet/1 --packet-plan-sha256 aef0c4bf59fdde743cb84b7995bf08807639cf407f64bfc4be6ccaadecc32da1 --pins pins.json --packet-review clean --format text
```

```text
packet-review-set [packet.json] Unknown: selected records, not independent route credit
packet-review [kernel] Pass: current_clean_judgement; review=clean.json unit="whole-file" user="reviewer" revision=src/kernel.rs@d55d9a30ba9aa3be07ffea8a54f09907916b5c043e4e74e9c556aa5301f7fadc
packet-review [spec] Unknown: in review set; not shown reviewed
```

:::details summary="Extracting before-and-after Git originals and passing delegated review pins"
When packaging an edit-backed review fix committed at `HEAD`, export exact pre-fix and post-fix bytes into the keys cited by the review (use POSIX `sh` or Git Bash rather than Windows PowerShell 5.1 redirection):

```sh
mkdir -p "${PKG:?set PKG to the review package directory}/originals"
git show HEAD^:repo/draft.md > "$PKG/originals/draft-1.md"
git show HEAD:repo/draft.md > "$PKG/originals/draft-2.md"
```

To verify independent cross-family delegation credit (`critx-workflow delegate`), pass the dispatch host's separate `critx-workflow decide WORK` bindings (`--examined-review`, `--requirements-binding`, `--snapshot-binding`, and every witnessed `--route-admission` / `--route-receipt` pair) in [one `analyze` invocation](/cert/reference/#examine-a-delegated-review).
:::
