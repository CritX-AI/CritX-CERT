---
name: critx-cert
description: Examine original bytes for a selected purpose, compare inventory bindings, read technical reviews and report unmet obligations without running their producers.
license: SUL-1.0
---

# CritX CERT

Examine frozen originals against `critx.inventory/1` without running their producers.

## Interfaces

Query `critx-cert capabilities` or `critx_cert_capabilities` for readers and limits. Pass `audit`, `report`, `assess`, `analyze`, `validate`, `verify` or `test` to `critx_cert_evaluate`. Its default text matches the CLI's canonical `critx.examination/1` JSON. `options.format` (`text` or `junit`) changes only the presentation. Structured content retains the examination or refusal.

## Fail-closed discipline

Report a refusal's `code`, key, pointer and `next` action. A non-passing row is an examination result. Never count missing or unexamined evidence as a pass or treat a bound assertion as authentication.

## Examination workflow

1. Choose the examination purpose, original `critx.inventory/1`, and expected readers independently of the examined subject; for `audit`, supply only the inventory and never follow internal references inside an inventory member.
2. When running `analyze` on a saved review, pass its bound originals together with independently selected requirements, and inspect open blockers separately from attributed judgments. When running `validate`, supply distinct baseline, attempt, and delivery views, and never resolve a missing baseline against the delivery.
3. Return every required obligation together with its outcome and cite the canonical examination record; never promise producer execution, certification, owner acceptance, or authorization.

## Check a complete argument in CI

Use `critx-cert assurance-case-check CASE --input INVENTORY [--gsn ID] [--format text|json|junit]`. Give the `critx.assurance-case/2` key relative to the inventory directory. CERT checks evidence, citations, support through strategies, confidence dependencies and challenges. An unresolved external reference leaves the case incomplete. Focus adds a trace without changing obligations.

Exit 0 means every required row passed, 1 means unmet or unknown obligations, and 2 means refusal, usage error or failed output. Discard partial output on a write error. Workflow's `assurance-case-inspect` can succeed on a valid draft. CERT needs neither Workflow nor a workspace.

With an MCP root containing the inventory and originals, call `critx_cert_evaluate` with `{"operation":"analyze","entry":"case.json","options":{"input":"inventory.json","assurance_case_check":true,"gsn":"S1"}}`. Omit `gsn` for no trace. For Rust, set `Selection::gsn` to `Some(GsnSelection::case_check(None)?)` and bind one `/2` subject and its inventory for `Purpose::Analyze`.

## Examine linked claims and handoffs

Use `critx-cert verify bundle.json --reader critx.add-bundle/1 --input inventory.json` to check the lock, GSN challenges, graph freshness, trace counts and six ADD gates offline. Deferred gates exit 1. A pass grants no release authority.

From the inventory directory, use `critx-cert verify set.json --reader critx.assurance-set/1 --input inventory.json --format json` for an argument with separately maintained cases. `analyze` and `validate` accept the same explicit reader. Check each local goal together with its case ID. A matched reference does not establish support.

Trace a disputed inference with `critx-cert analyze case.json --input inventory.json --reader critx.assurance-case/2 --gsn S1`. For a set, use `--reader critx.assurance-set/1 --gsn monitor:S1`. Distinguish a possible counterexample from a demonstrated failure.

For an exported round, use `critx-cert verify status.json --reader critx.durable-handoff/1 --input inventory.json --format json`. Compare `durable-journal-status` with `durable-recorded-completion`. A consistent journal can end before the work finishes. Keep the originals and examination together; never start a worker to fill a missing observation.
