+++
title = "CERT assurance case"
description = "Inspect CERT's complete GSN /2 assurance argument (revision 5), trace its nineteen Solution bindings across eighteen SHA-256-bound repository originals, and audit its producer-free boundaries."
template = "page.html"
slug = "product-case"
nav = "product-case"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "CERT assurance case"
+++

Evaluate an assessment tool by asking which verification gap a defect in the tool itself could hide. A flawed examiner might credit duplicate passes on target `A` for missing target `B`, drop missing archive members, trust a passing receipt envelope over a failed provider dimension, or invoke an unpinned producer silently.

CERT's [own GSN `/2` product case](/cert/artifacts/cert-product-case.json) lives at `assurance-case.json` in the repository root. Unlike the instructional [release-index fixture](/cert/examine/) or [Isolette alarm case](/cert/examples/isolette/), `assurance-case.json` establishes the fail-closed examination rules and producer independence of `critx-cert` itself.

## What revision 5 establishes and bounds

Revision 5 is a complete `critx.assurance-case/2` argument (`complete: true`, zero open challenges) backed by nineteen `Solution` bindings (`Sn1` through `Sn19`) across eighteen SHA-256-bound repository source, fixture, and integration-test originals. Context `C1`, assumption `A1`, and justification `J1` anchor the operational boundary once: the assessor fixes expected targets, baseline and delivery inventories, readers, comparison relations, and policy independently of supplied reports, while the 26 bounded Kani harnesses in `proofs/results.md` cover Linux `x86_64` attestation, promotion, logical-error, and admission kernels rather than parsers or signature verification.

| Supported goal | Bound solutions | Fault prevented by the design and tests |
| --- | --- | --- |
| `G2` (in-memory archive closure) | `Sn1`, `Sn2`, `Sn6`, `Sn12` | Iterating only over observed tar members would omit `missing_member` failures for absent inventory keys or extract symlinks to disk. |
| `G3` (report and SBOM completeness) | `Sn3`, `Sn7`, `Sn12` | Disabled GoogleTest cases, `unavailable` suites, incomplete Open Test Reporting histories, unreviewed SARIF suppressions, or partial CycloneDX 1.5/1.6 SBOMs cannot earn `Pass`. |
| `G4` (target isolation and comparison relations) | `Sn4`, `Sn5`, `Sn11`, `Sn12` | Duplicate passes for `A` never cover target `B`, inferred links earn zero trace credit, and `exact-bytes` distinguishes trailing-newline drift from `member-outcomes`. |
| `G9` and `G5` (cross-view baselines, packets, and CLI/MCP parity) | `Sn13`, `Sn16`, `Sn17`, `Sn18` | Validation refuses missing baselines and wrong citations, packet analysis keeps signer counts separate from declared dependencies, review inspection withholds missing origins, and CLI/MCP emit byte-identical examinations in a cleared environment without producers. |
| `G10` (receipt and rollout decomposition) | `Sn8`, `Sn9`, `Sn10`, `Sn11` | A completed transformation or `critx.workload-review/2` receipt cannot conceal failed provider dimensions, missing dimensions, port conflicts, unverified `element_trace` originals, or rollout deadlocks. |
| `G11` (policy and profile freshness) | `Sn5` | Decision assessment withholds credit when a cited run used a weaker risk profile, a changed guidelines `policy_sha256`, or superseded verifier inputs. |
| `G12` (verified examples and producer-free GSN `/2` sets) | `Sn13` | Cataloged artifacts and documentation workbenches bind to verified CLI contracts and SHA-256 originals while `critx.assurance-case/2` and `critx.assurance-set/1` run offline without Workflow or Git state. |
| `G13` and defeated `CG-ADD1` (ADD handoff gate) | `Sn14`, `Sn15` | Matching outer pins cannot conceal uninventoried sources, stale repository-graph notes, phantom or cyclic requirement edges, non-approving critics, or open blocking reviews. |

### Dialectical defeat on the ADD handoff examiner

Counter-goal `CG-ADD1` asks whether matching outer bundle pins could conceal an uninventoried source, a stale graph note, a phantom requirement edge, a non-approving critic verdict, or an open blocking review. `CG-ADD1` is developed from the multi-file manifest exposure (`Sn19`, `src/add_bundle.rs`) and defeated directly by the adversarial handoff test suite (`Sn15`, `tests/add_bundle.rs`), which verifies that every injected fault withholds completion.

## Verify CERT's product case offline

1. [Open `cert-product-case` in the catalog explorer](/cert/artifacts/explore/cert-product-case/), locate `Sn4`, and match its `sha256` against [`tests/fixtures/examination-check.json`](/cert/artifacts/explore/cert-check-targets/), where `AC-1` passes on `A` and remains `unknown` on `B`.
2. From the CERT checkout, bind `assurance-case.json` and its eighteen cited originals in a [local `critx.inventory/1` manifest](/cert/inputs/#local-inventory), then run the standalone case check and focused trace:

```sh
critx-cert assurance-case-check assurance-case.json --input inventory.json --gsn G13 --format text
critx-cert analyze assurance-case.json --input inventory.json --reader critx.assurance-case/2 --gsn S1 --format text
```

Expect exit `0` for both commands, with `structure`, `evidence-binding`, and `completeness` satisfied. Compare these repository verification records with [Verification and formal bounds](/cert/testing/) when qualifying a target deployment.
