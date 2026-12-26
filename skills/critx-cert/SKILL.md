---
name: critx-cert
description: Examine inventory bindings, reviews and verification evidence offline. Compare a selected step with a fresh CLI run.
license: SUL-1.0
---

# CritX CERT

Query `critx-cert capabilities` or `critx_cert_capabilities` for readers and limits. Pass `audit`, `report`, `assess`, `analyze`, `validate`, `verify` or `test` to `critx_cert_evaluate`. Its default text matches the CLI's canonical `critx.examination/1` JSON. `options.format` (`text` or `junit`) changes presentation only. Structured content retains the examination or refusal.

## Examine originals

1. Select the purpose, `critx.inventory/1` and readers independently of the subject. For `audit`, pass only the inventory. Never follow references in members.
2. For saved reviews, supply bound originals and independent requirements to `analyze`. Separate open blockers from attributed judgments. For `validate`, keep baseline, attempt and delivery views distinct. Never substitute delivery bytes for a missing baseline.
3. Cite the examination and report every required outcome. Missing evidence cannot pass. A binding does not authenticate a claim. No pass grants certification, Domain Acceptance or release authority.

Exit 0 means every required row passed, 1 means unmet or unknown obligations, and 2 means refusal, usage error or failed output. Report a refusal's `code`, key, pointer and `next` action. Discard partial output on a write error.

## Check verification steps

Use `critx-cert verify RECIPE --reader critx.verification-recipe/1 --input INVENTORY` offline. `analyze` and `validate` accept the same reader. An outer inventory must bind the recipe and its input inventory. For C, C++ and Rust reports, select `ctest-xml`, `cppcheck-xml`, `clang-tidy`, `cbmc-json` or `kani-json` as appropriate.

Only `critx-cert repeat RECIPE --input INVENTORY --allow-exec --tool DRIVER=ABS_PATH` runs producers. Supply a trusted executable per selected driver. Use `--step ID` to limit execution. MCP and all other CLI commands remain producer-free.

## Check a complete argument in CI

Use `critx-cert assurance-case-check CASE --input INVENTORY [--gsn ID] [--format text|json|junit]`. Give the `critx.assurance-case/2` key relative to the inventory directory. CERT checks evidence, citations, strategy support, confidence dependencies and challenges. An unresolved external reference leaves the case incomplete. Focus adds a trace without changing obligations.

Workflow's `assurance-case-inspect` can succeed on a valid draft. CERT needs neither Workflow nor a workspace.

With an MCP root containing the originals, call `critx_cert_evaluate` with `{"operation":"analyze","entry":"case.json","options":{"input":"inventory.json","assurance_case_check":true,"gsn":"S1"}}`. Omit `gsn` for no trace. In Rust, set `Selection::gsn` to `Some(GsnSelection::case_check(None)?)` and bind one `/2` subject and its inventory for `Purpose::Analyze`.

## Examine linked claims and handoffs

Use `critx-cert verify bundle.json --reader critx.add-bundle/1 --input inventory.json` to check the lock, GSN challenges, graph freshness, trace counts and six ADD gates. Deferred gates exit 1.

Use `critx-cert verify set.json --reader critx.assurance-set/1 --input inventory.json --format json` for linked cases. `analyze` and `validate` accept the same reader. Check each local goal with its case ID. A matched reference does not establish support.

Trace an inference with `critx-cert analyze case.json --input inventory.json --reader critx.assurance-case/2 --gsn S1`. For a set, use `--reader critx.assurance-set/1 --gsn monitor:S1`. Distinguish a possible counterexample from a demonstrated failure.

For an exported round, use `critx-cert verify status.json --reader critx.durable-handoff/1 --input inventory.json --format json`. Compare `durable-journal-status` with `durable-recorded-completion`. A consistent journal can end before work finishes. Never start a worker to fill a missing observation.
