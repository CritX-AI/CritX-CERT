+++
title = "CERT assurance case"
description = "Inspect revision 36 of CERT’s assurance case and the evidence for offline examination, independent repetition, target measurements and probe effects."
template = "page.html"
slug = "product-case"
nav = "product-case"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "CERT assurance case"
assurance = ["critx-cert:G1", "critx-cert:S1", "critx-cert:G20", "critx-cert:CG10", "assurance:DocCert"]
+++

CERT’s [product argument](/cert/artifacts/cert-product-case.json) links each examiner claim to the implementation and tests that support it. Run the full gate from the source checkout after building the CLI in the default target directory.

```sh
python3 -B ci/cert_gate.py case --repo . --cert target/debug/critx-cert
```

The gate checks the case and cited files against size and digest limits, stages the originals and evaluates the full argument. Rehearsal verifies the crates.io checksums in the committed lockfile and checks that the packaged lockfile retains the same versions, sources, and checksums. It checks the same originals with the checkout build and the CLI installed offline from the packaged crate.

Publication requires a successful run of the full CI matrix at the tagged commit. The workflow verifies the transfer against the sealed inventory, compares any requested rebuild and uploads the sealed archive unchanged. After verifying the registry download, it installs the CLI from crates.io and checks the case again.

## What revision 36 covers

Revision 36 contains 11 counter-goals and 52 solutions. The case binds 42 distinct evidence files and 71 context citations.

CERT examines evidence offline and grants credit only when the originals are complete, apply to the claimed subject and satisfy the selected checks. Repeating a step on the host can establish agreement with a recorded result. A required device measurement still needs observations from the device. Both the measurement and instrumentation equivalence readers check the original bytes and the declared environment before crediting an observation.

An ADD delivery can match a new inventory while its graph or overlay still cites an earlier source. CERT checks both against the originals. For a source delivered in chunks, CERT verifies chunk order, lengths and digests before checking the reconstructed bytes against the original binding. In `tests/add_bundle.rs`, a missing chunk leaves the citation unknown. A conflicting digest fails the check even if the outer inventory matches.

When you supply a discovery list, CERT compares it with the reported tests. In `tests/verification.rs`, the same passing CTest report leaves the recipe incomplete once the list reveals an omitted test. In a recipe result, `population_checked: true` confirms that reconciliation ran. Inspect `missing_result` rows and step obligations for coverage. A test absent from both discovery and reporting still requires a separate check against the plan.

When replaying a decision, CERT matches each result to the planned check and target and verifies the risk profile, policy and verifier inputs. In `tests/examination.rs`, duplicating a pass for one target leaves the other uncovered. Renaming the lock file alone preserves credit. The criterion remains `Unknown` if the historical lock is missing, the policy has changed or a citation lacks a matching original.

The case binds the Lean model and generator, 518 comparison cases, the production sources and the run record. The comparison in `tests/lean_agreement.rs` includes the admission predicate that Audit, Report and Assess use to determine completion. [Lean and Rust agree](/cert/testing/) on all 16 combinations of the four gate values for each purpose. The proof starts after CERT classifies the required rows.

The run in `proofs/results.md` reached all 45 cover properties across 29 bounded Kani harnesses on Linux x86_64. The verification readers, process controls and MCP frame checks rely on design inspection and example tests at V2.

| Examiner claim | Fault the checks address |
| --- | --- |
| Archive and report closure | A missing tar member, omitted binary, unreviewed finding or incomplete report can disappear when the reader counts only observed entries. |
| Target and view isolation | Duplicate results for one target cannot cover another. A delivery file cannot replace a missing baseline at the same path. |
| Receipt and policy checks | An overall success can conceal a failed provider check, stale policy or weaker profile. |
| Offline handoffs | A package can bind its manifest while omitting cited evidence or carrying unresolved challenges. |
| Recorded verification and [independent repetition](/cert/repeat-verification/) | A successful summary can conceal an unresolved property. A stale output can mimic a fresh result unless CERT isolates and checks the repeated step. |
| Transport and release checks | MCP bounds request frames before decoding. The release workflow checks the full argument and cited originals. |
| [Target measurements and probe effects](/cert/repeat-verification/#target-observations) | A sample budget can pass in simulation while the required device remains unobserved. Probes can alter control state within a timing budget. |

## Inspect the counterevidence

For V4, each claimed property needs a satisfied reachability cover and a passing unwinding assertion from its harness. In `tests/verification.rs`, CERT rejects witnesses that name the expected harness in the property ID but explicitly belong to another harness. Ordinary assertions count as neither witness, even when their descriptions say otherwise.

For V5, the primary proof must establish every requested theorem. A model checker can report the same ID while the theorem remains unproved. The separate result must establish exhaustive agreement for the same model, implementation inputs, configuration and bounds. In the CLI repetition tests, changing a proof bound breaks parity even when the theorem IDs match. Changing only the timestamp preserves parity.

A review can replace a GSN challenge only if it applies to the handoff. The tests in `tests/add_bundle.rs` compare a clean review of the bound source with a clean review of identical bytes under another key. Only the review of the bound source earns challenge credit.

The [simulation declaration](/cert/artifacts/cert-target-measurement.json) binds a stream within both channel budgets. [Requiring a device for the same stream](/cert/artifacts/cert-target-required.json) leaves the environment row `Unknown`. The trace in the [probe-effect example](/cert/artifacts/cert-probe-effect.json) keeps the deadline and changes one fault latch. The example verifier requires a behavior failure on that stimulus and a passing timing row. A generic refusal would fail the regression check.

## Verify CERT's product case offline

1. [Open the product case in the catalog explorer](/cert/artifacts/explore/cert-product-case/) and locate the `Sn22` binding for `tests/verification.rs`.
2. From the CERT checkout, bind `assurance-case.json` and its 113 cited originals in a [local `critx.inventory/1` manifest](/cert/inputs/#local-inventory), then run the standalone case check and focused trace.

```sh
critx-cert assurance-case-check assurance-case.json --input inventory.json --gsn G17 --format text
critx-cert analyze assurance-case.json --input inventory.json --reader critx.assurance-case/2 --gsn S1 --format text
```

Expect exit `0` for both commands, with `structure`, `evidence-binding`, and `completeness` satisfied. Compare these repository verification records with [Verification and formal bounds](/cert/testing/) when qualifying a target deployment.
