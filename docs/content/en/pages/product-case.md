+++
title = "CERT assurance case"
description = "Inspect revision 15 of CERT’s assurance case and the evidence for offline examination, independent repetition, target measurements and probe effects."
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

The gate checks the case and cited files against size and digest limits, stages the originals and evaluates the full argument. The release workflow runs this gate before registry publication.

## What revision 15 covers

Revision 15 contains 6 counter-goals and 42 solutions. The case binds 38 distinct evidence files and 59 context citations. Begin at `G24` to distinguish repeated host checks from target measurements — for example, a missing duration leaves timing unknown without cancelling an observed budget breach — and follow `G25` for the interface and binding checks shared by both observation readers.

For an ADD delivery, follow `G14` to `G13`. The challenge `CG-ADD1` asks whether a matching inventory can hide a changed source or citation. `Sn14` checks the graph and overlay against each original. `Sn42` covers reconstruction when the delivery carries chunks. A missing chunk leaves the citation unknown. A conflicting digest fails the check even if the outer inventory matches. `Sn15` links to the adversarial tests and `C5` states the proof limits.

For a missing test, follow `G16` to `CG6`. The reconciliation logic in `Sn7` compares discovery with reported cases. The counterexample in `Sn22` shows how a passing summary can hide an omission. In a recipe result, `population_checked: true` confirms that reconciliation ran. Inspect `missing_result` rows and step obligations for coverage. A test absent from both discovery and reporting still requires a separate check against the plan.

The argument assumes a trusted host and toolchain, one writer and an assessor who selects policies, tools and expected populations independently.

The 29 bounded Kani harnesses in `proofs/results.md` cover specific Linux x86_64 kernels. The verification readers, process controls and MCP frame checks rely on design inspection and example tests at V2. See [verification and formal bounds](/cert/testing/) for the exercised conditions.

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

The handoff and recipe challenges test whether matching pins can conceal missing evidence or a substituted recipe. Other challenges supply an unresolved property, a producer that writes nothing and an oversized request without a newline.

The measurement challenge `CG10` tests the inference behind `G20`. The [simulation declaration](/cert/artifacts/cert-target-measurement.json) binds a stream within both channel budgets. [Requiring a device for the same stream](/cert/artifacts/cert-target-required.json) leaves the environment row `Unknown`. The trace in the [probe-effect example](/cert/artifacts/cert-probe-effect.json) keeps the deadline and changes one fault latch. The example verifier requires a behavior failure on that stimulus and a passing timing row. A generic refusal would fail the regression check.

## Verify CERT's product case offline

1. [Open the product case in the catalog explorer](/cert/artifacts/explore/cert-product-case/) and locate the `Sn22` binding for `tests/verification.rs`.
2. From the CERT checkout, bind `assurance-case.json` and its 97 cited originals in a [local `critx.inventory/1` manifest](/cert/inputs/#local-inventory), then run the standalone case check and focused trace.

```sh
critx-cert assurance-case-check assurance-case.json --input inventory.json --gsn G17 --format text
critx-cert analyze assurance-case.json --input inventory.json --reader critx.assurance-case/2 --gsn S1 --format text
```

Expect exit `0` for both commands, with `structure`, `evidence-binding`, and `completeness` satisfied. Compare these repository verification records with [Verification and formal bounds](/cert/testing/) when qualifying a target deployment.
