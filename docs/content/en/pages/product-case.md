+++
title = "CERT assurance case"
description = "Inspect revision 35 of CERT’s assurance case and the evidence for offline examination, independent repetition, target measurements and probe effects."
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

## What revision 35 covers

Revision 35 contains 11 counter-goals and 52 solutions. The case binds 42 distinct evidence files and 71 context citations. Start at `G1` for the claim and `S1` for the conditions for credit. Follow `G24` to distinguish host repetition from target measurements. `G25` covers the binding checks shared by both observation readers.

For an ADD delivery, follow `G14` to `G13`. The challenge `CG-ADD1` asks whether a matching inventory can hide a changed source or citation. `Sn14` checks the graph and overlay against each original. `Sn42` covers reconstruction when the delivery carries chunks. A missing chunk leaves the citation unknown. A conflicting digest fails the check even if the outer inventory matches. `Sn15` links to the adversarial tests and `C5` states the proof limits.

For a missing test, follow `G16` to `CG6`. The reconciliation logic in `Sn7` compares discovery with reported cases. The counterexample in `Sn22` shows how a passing summary can hide an omission. In a recipe result, `population_checked: true` confirms that reconciliation ran. Inspect `missing_result` rows and step obligations for coverage. A test absent from both discovery and reporting still requires a separate check against the plan.

For a decision, follow `G4` to `Sn5` for target coverage and `G11` to `Sn43` for the normative basis. `CG14` tests whether a renamed or missing lock or a citation without a matching original can preserve a recorded pass.

`C5` binds the Lean model, generator, 518 cases, Rust comparison, production sources and run record. Audit, Report and Assess use the admission predicate when checking completion. [Lean and Rust agree](/cert/testing/) on all 16 combinations of the four gate values for each purpose. The proof starts after CERT classifies the required rows.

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

`CG11` tests V4 witness ownership and class. A harness name in a property ID cannot override an explicit owner. `CG12` tests whether a model checker can supply a theorem missing from the primary proof. The agreement must also use the same implementation, configuration and bounds. `CG13` changes the proof bound during repetition. A timestamp change alone preserves parity.

`CG15` tests whether an unrelated review can replace a GSN challenge. `Sn15` compares a clean review of the handoff source with a clean review of the same bytes under another key. Only the bound source earns challenge credit.

The measurement challenge `CG10` tests the inference behind `G20`. The [simulation declaration](/cert/artifacts/cert-target-measurement.json) binds a stream within both channel budgets. [Requiring a device for the same stream](/cert/artifacts/cert-target-required.json) leaves the environment row `Unknown`. The trace in the [probe-effect example](/cert/artifacts/cert-probe-effect.json) keeps the deadline and changes one fault latch. The example verifier requires a behavior failure on that stimulus and a passing timing row. A generic refusal would fail the regression check.

## Verify CERT's product case offline

1. [Open the product case in the catalog explorer](/cert/artifacts/explore/cert-product-case/) and locate the `Sn22` binding for `tests/verification.rs`.
2. From the CERT checkout, bind `assurance-case.json` and its 113 cited originals in a [local `critx.inventory/1` manifest](/cert/inputs/#local-inventory), then run the standalone case check and focused trace.

```sh
critx-cert assurance-case-check assurance-case.json --input inventory.json --gsn G17 --format text
critx-cert analyze assurance-case.json --input inventory.json --reader critx.assurance-case/2 --gsn S1 --format text
```

Expect exit `0` for both commands, with `structure`, `evidence-binding`, and `completeness` satisfied. Compare these repository verification records with [Verification and formal bounds](/cert/testing/) when qualifying a target deployment.
