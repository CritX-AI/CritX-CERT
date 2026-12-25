+++
title = "Choose an examination purpose"
description = "Select the right CERT purpose for CI gates, independent review audits, supplier transfers, infrastructure and release readiness, or durable recovery handoffs."
template = "page.html"
slug = "workflows"
nav = "workflows"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Examination purposes"
+++

Pick the examination purpose that can falsify the specific hazard or omission you need to catch. An [inventory audit](#audit) detects altered or missing files, a [discovery-backed test check](#ci) catches skipped suites and flaky retries, a [review analysis](#assessor) checks witnessed code judgments, and a [release or workload verification](#release) separates static deployment projections from observed execution.

In the White Rabbit suite, **ReGen 2.2** transforms requirements and ten deployment or configuration formats, **CritX Workflow 0.2** generates deterministic assessment policies (`critx-workflow add policy`), stages verification infrastructure (`critx-workflow infra`), executes pinned runners, orchestrates cross-family review delegation, and exports handoff bundles, and **CritX CERT 0.3** examines those frozen records offline. Query `critx-cert capabilities` to inspect every compiled reader and compatible run-reader contract series (`0.2`, `0.3`) on your binary; no CERT command ever contacts a runner, opens a database socket, or invokes a producer.

:::heading level=2 id=stepwise-adoption
Stepwise adoption for solo engineers and organizations
:::

Teams can adopt CERT incrementally without restructuring existing CI pipelines up front. Each step keeps examination offline and deterministic while broadening the set of omissions it catches.

1. **Step 1 — Standalone report and transfer auditing (day one):** Seal existing JUnit XML, Open Test Reporting XML (`otr@1`), SARIF 2.1.0, or CycloneDX 1.6 (`cyclonedx@1.6`) artifacts into a `critx.inventory/1` manifest and run `critx-cert audit`, `test`, `assess`, or `verify` offline. Pair JUnit outputs with a `critx.test-discovery/1` manifest so skipped binaries and exit-77 test suites register as explicit failures rather than silent passes.
2. **Step 2 — Generated policy gates and deployment checks in CI:** Generate `critx-cert-policy/1` and `critx.inventory/1` bundles directly from imported requirements (ReqIF, Sphinx-Needs, SysML v2), ten deployment formats, or GSN `/2` cases via `critx-workflow add policy` (or ReGen normalization), review and pin the policy SHA-256 in CI, and verify `critx.workload-review/2` alongside `critx-cert assess` on every pull request.
3. **Step 3 — Full Assurance-Driven Design handoffs and linked GSN `/2` sets:** Verify `critx.add-bundle/1` packages across guidelines `policy_sha256` locks, repository trace freshness, six lifecycle gates, and Dialectical GSN `/2` arguments (`critx.assurance-case/2`), and join separately maintained subsystem arguments offline with `critx.assurance-set/1`.

:::heading level=2 id=ci
CI: reconcile assurance arguments, test populations, and scans
:::

Run the [strict whole-case gate](/cert/integrate/) when CI requires a complete `critx.assurance-case/2` argument, and pair it with independent test-population reconciliation so a cited report cannot silently drop a binary.

1. Unpack the sample report originals once (in real CI, pass your staged delivery inventory directly). Expect exit `0` and fresh inventories under `report-inputs/`:

```sh
python3 examples/report-inputs/prepare.py report-inputs
```

2. Reconcile `suite.xml` against the independent discovery list `list.json`. Expect exit `1` for the sample fixture, and retain the canonical JSON stdout artifact even when the step exits nonzero:

```sh
critx-cert test suite.xml --input report-inputs/reports/inventory.json --reader nextest-junit --preset required-tests-passed --discovery list.json
```

3. Inspect the [divergent retry on `A` and missing binary `B`](/cert/setup/#tool); if both discovery and reporting shared a filter that dropped `B`, compare `list.json` against your frozen plan selection (`XPopulation`).

### Verify mixed-language suites, OTR streams, traces, and coverage

For C, C++, Python, or polyglot builds, bind a [portable `critx.test-discovery/1` manifest](/cert/inputs/#discovery) (keeping `unavailable` suites listed, as in [A Scanner, Darkly](/cert/examples/medical/)) or inspect closed [Open Test Reporting XML histories](/cert/reference/#open-test-reporting) (`otr@1`), directed requirement trace plans, and source-bound coverage reports separately:

```sh
critx-cert test report.xml --input inventory.json --reader junit --discovery discovery.json
critx-cert test events.xml --input inventory.json --reader otr@1
critx-cert verify trace.json --input inventory.json --reader critx.trace-plan/1
critx-cert verify coverage.json --input inventory.json --reader critx.coverage-report/1
```

For static analysis and lint baselines (such as `cppcheck` in the [cFS monitor workbench](/cert/examples/cfs-monitor/) or Clippy under `lint-ratchet`), `sarif@2.1.0` keeps error findings, unreviewed suppressions, and crashed or incomplete invocations (`reported_incomplete`) non-passing.

:::heading level=2 id=assessor
Independent assessment: verify reviewed revisions and delegated pins
:::

1. Choose required [review units](term:review-unit) from your independent baseline; for example, require both `monitor.c` and the time-source adapter in the [spacecraft audit](/cert/examples/satellite/).
2. Obtain the saved `critx.review/1` artifact together with before-and-after originals for every edit-backed resolution, then [compare the review against your required units](/cert/scenarios/#analyze-a-saved-review).
3. When Workflow dispatched isolated cross-family critics (`critx-workflow delegate`), pass the dispatch host's [decision bindings and admission/receipt pairs](/cert/reference/#examine-a-delegated-review) in a single `analyze` call; without external host pins, CERT reports attributed judgments and open blockers without awarding independent-route credit.

:::heading level=2 id=audit
Audit: verify transfer integrity, archives, and SBOMs
:::

1. Receive `inventory.json` (or compare its SHA-256 against a separately retained transfer pin) rather than generating a fresh manifest from whichever files arrived on disk.
2. Audit the flat inventory. Expect exit `0` when all byte lengths and SHA-256 digests match; on exit `1`, recover absent originals (`missing_body`) and quarantine altered files (`binding_mismatch`):

```sh
critx-cert audit examples/assurance-case/inventory.json --format text
```

3. When a handoff bundles internal dependencies, tar archives, CycloneDX SBOMs, or ReGen format exchanges, inspect each layer explicitly:
   - Wire packets: follow the [Eclipse S-CORE packet examination](/cert/examples/score-delivery/) (`critx-wire.packet/1`) with receiver-owned `pins.json` and `--packet-plan-sha256`.
   - Tar or `.tar.zst` bundles: run `critx-cert verify package.tar --input inventory.json --reader archive` to hash regular members in memory without extracting files or following links.
   - Software bills of materials: run `critx-cert verify sbom.json --input inventory.json --reader cyclonedx@1.6` to verify unique `bom-ref` nodes, resolved dependency edges, hash lengths, and `complete` composition declarations.
   - Format conversions: [verify ReGen `/2` metrics, element traces, round trips, and native receipts](/cert/transformation-receipts/).

:::heading level=2 id=add
Verify an Assurance-Driven Design handoff
:::

1. From the CERT checkout, audit the synthetic alarm delivery. Expect exit `0` and seven passing `bytes` rows. On exit `1`, recover missing originals or quarantine mismatches. On exit `2`, check the inventory path and the reported input error.

   ```sh
   critx-cert audit examples/add-bundle/inventory.json --format text
   ```

2. Verify the handoff against the same inventory. Expect exit `0` and [seven passing ADD rows](/cert/reference/#add-bundle). On exit `1`, inspect the failing or unknown row. Changing `>= 80` to `> 80` and refreshing the source pins leaves the graph and its annotation stale. Request a reviewed graph and note even if `add-trace-closure` still passes. On exit `2`, check the bundle key, reader and canonical encoding.

   ```sh
   critx-cert verify bundle.json --input examples/add-bundle/inventory.json --reader critx.add-bundle/1 --format text
   ```

3. For a Workflow delivery in `delivery/`, validate its original `add-bundle.json` and retain the JSON examination with the originals. Exit `0` requires all seven rows to pass. On exit `1`, compare the lock with your policy baseline and resolve [open challenges](/cert/assurance-cases/#add-argument) or deferred gates before relying on the handoff. On exit `2`, correct the reported input or output problem and rerun the command.

   ```sh
   critx-cert validate add-bundle.json --input delivery/inventory.json --reader critx.add-bundle/1 --format json
   ```

:::heading level=2 id=release
Release and infrastructure readiness: separate projections from observations
:::

1. Compare the candidate's frozen plan, target [cells](term:cell), guidelines `policy_sha256` lock, and feature matrix against your release baseline; a container job on another OS never satisfies a native platform cell.
2. Check the [single GSN `/2` case](/cert/assurance-cases/#case-check) or [linked `critx.assurance-set/1` argument](/cert/reference/#assurance-set), and attach any open system obligations — such as [`G5` and `G6` in Isolette](/cert/examples/isolette/#argument) — directly to the release record.
3. When `critx-workflow infra` uses ReGen's ten-format deployment transformations to stage runner or service topologies, verify each static projection and rollout review record offline:

```sh
critx-cert verify workload.json --reader critx.public-workload/1 --input inventory.json
critx-cert verify review.json --reader critx.workload-review/2 --input inventory.json
critx-cert verify stack.json --reader critx.stack-verdict/1 --input inventory.json
critx-cert verify rollout.json --reader critx.rollout-review/1 --input inventory.json
```

`critx.workload-review/2` fails closed on blocked dispositions, secret-screen failures, read-back drift, or port and mount conflicts, while `critx.rollout-review/1` keeps an unexecuted startup wave `Unknown` (`unobserved_proposal`) and flags service-scoped availability deadlocks. Every record guarantees `applied: false`; CERT never deploys infrastructure.

:::heading level=2 id=durable
Durable handoff: separate interrupted and resumed campaigns
:::

Workflow distributes execution across enrolled runners (`AoU-2`) and uses durable journals for restartable orchestration. A resumed worker executes a new attempt; its completion status never backfills missing observations from an interrupted run.

1. Stage the baseline plan, both [`critx.run/1`](term:run-record) records, and their respective inventories in [distinct baseline and attempt views](/cert/inputs/), then [compare the two runs](/cert/scenarios/#compare-two-recorded-runs).
2. Test what happens when the resumed run lacks an allowlisted `os` environment observation (after preparing `report-inputs` above). Expect exit `1` with `environment [os]` reported `Unknown` (`missing_constraint`) even though the JUnit outcomes match:

```sh
critx-cert verify run-1.json --input report-inputs/missing-env/inventory.json --reader critx.run/1 --view baseline:plan.json=report-inputs/baseline/inventory.json --view attempt:run-1.json=report-inputs/missing-env/inventory.json --view attempt:original.json=report-inputs/runs/inventory.json --original original.json --relation member-outcomes --output report=suite.xml=nextest-junit --format text
```

3. For an exported durable orchestration round (`status.json`, `journal.jsonl`, and content-addressed `objects/<sha256>`), reconcile the journal against declared completion offline:

```sh
critx-cert verify status.json --reader critx.durable-handoff/1 --input inventory.json --format json
```

`durable-journal-status` verifies journal consistency, secret-scan clearances (`critx.scan-report/2`), and held write fences, while `durable-recorded-completion` stays `Unknown` (exit `1`) until verified closure and post-effect probes are recorded.

:::details summary="Database stream snapshots and lossless conversation context"
CERT's optional [`db-snapshots` reader](/cert/features/) verifies exported ReGen database streams against schemas and policies without opening live database connections. Workflow's [lossless context management](https://critx.ai/workflow/context/) preserves host-normalized agent turns for provenance; retrieved dialogue never substitutes for an independent test selection or runner receipt.
:::
