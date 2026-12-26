+++
title = "CERT assurance case"
description = "Inspect revision 7 of CERT’s assurance case and its bound evidence for offline examination, independent repetition and MCP request limits."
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

## What revision 7 covers

The case contains 32 solutions bound to 28 distinct originals. It assumes a trusted host and toolchain, one writer and an assessor who selects policies, tools and expected populations independently.

The offline examiner reads original bytes. [Independent repetition](/cert/repeat-verification/) adds a separate process observation under the caller’s host privileges.

The 26 bounded Kani harnesses in `proofs/results.md` cover specific Linux x86_64 kernels. The verification reader, process control and MCP frame claims below rely on design inspection and example tests at V2. See [verification and formal bounds](/cert/testing/) for the exercised conditions.

| Supported goal | Bound solutions | Fault prevented by the design and tests |
| --- | --- | --- |
| `G2` (in-memory archive closure) | `Sn1`, `Sn2`, `Sn6`, `Sn12` | Iterating only over observed tar members would omit `missing_member` failures for absent inventory keys or extract symlinks to disk. |
| `G3` (report and SBOM completeness) | `Sn3`, `Sn7`, `Sn12` | Disabled GoogleTest cases, `unavailable` suites, incomplete Open Test Reporting histories, unreviewed SARIF suppressions, or partial CycloneDX 1.5/1.6 SBOMs cannot earn `Pass`. |
| `G4` (target isolation and comparison relations) | `Sn4`, `Sn5`, `Sn11`, `Sn12` | Duplicate passes on one target cannot cover a missing target. Inferred links leave trace obligations open. Byte and member comparisons retain distinct meanings. |
| `G9` and `G5` (cross-view baselines, packets, and CLI/MCP parity) | `Sn13`, `Sn16`, `Sn17`, `Sn18` | Validation refuses missing baselines and wrong citations, packet analysis keeps signer counts separate from declared dependencies, review inspection withholds missing origins, and CLI/MCP emit byte-identical examinations in a cleared environment without producers. |
| `G10` (receipt and rollout decomposition) | `Sn8`, `Sn9`, `Sn10`, `Sn11` | A completed transformation or `critx.workload-review/2` receipt cannot conceal failed provider dimensions, missing dimensions, port conflicts, unverified `element_trace` originals, or rollout deadlocks. |
| `G11` (policy and profile freshness) | `Sn5` | Decision assessment withholds credit when a cited run used a weaker risk profile, a changed guidelines `policy_sha256`, or superseded verifier inputs. |
| `G12` (verified examples and producer-free GSN `/2` sets) | `Sn13` | Cataloged artifacts and documentation workbenches bind to verified CLI contracts and SHA-256 originals while `critx.assurance-case/2` and `critx.assurance-set/1` run offline without Workflow or Git state. |
| `G13` and defeated `CG-ADD1` (ADD handoff gate) | `Sn14`, `Sn15` | Matching outer pins cannot conceal uninventoried sources, stale repository-graph notes, phantom or cyclic requirement edges, non-approving critics, or open blocking reviews. |
| `G16` (recorded verification) | `Sn3`, `Sn7`, `Sn20` through `Sn22` | Recipe checks bind the inventory and recorded outputs, retain unresolved properties and enforce forbidden assumptions independently of model agreement. V5 requires separate agreement evidence. |
| `G17` (CLI repetition) | `Sn22` through `Sn24` | Execution requires `--allow-exec` and an absolute `--tool` mapping. CERT checks tool identity separately from exit status. Clean destinations, post-run input digests and semantic comparisons prevent a stale result from passing. |
| `G18` (bounded transport and release checks) | `Sn25` through `Sn28` | MCP enforces the 8 MiB frame limit before decoding. The release workflow examines the complete case and its bound originals. |
| `G19` (recipe binding) | `Sn21` through `Sn23` via `G16` and `G17` | Offline examination and repetition require the outer inventory to bind both the selected recipe and its input inventory. |

## Inspect the counterevidence

The handoff challenge `CG-ADD1` asks whether matching outer pins could conceal stale or unlisted evidence. `Sn19` identifies the exposure and `Sn15` tests the examiner against altered handoffs.

`CG6` pairs an overall success with an unresolved property. `CG7` places the recorded product at the expected output path and tests a producer that writes nothing. `CG8` withholds the newline from an oversized request.

`CG9` challenges the shared recipe binding. The file loader accepts an explicit key outside the inventory to support detached recipes (`Sn32`). The regression test supplies a substitute under an unlisted key while retaining the original inner inventory (`Sn22`). Both offline examination and repetition must refuse the substitute.

## Verify CERT's product case offline

1. [Open the product case in the catalog explorer](/cert/artifacts/explore/cert-product-case/) and locate the `Sn22` binding for `tests/verification.rs`.
2. From the CERT checkout, bind `assurance-case.json` and its 28 cited originals in a [local `critx.inventory/1` manifest](/cert/inputs/#local-inventory), then run the standalone case check and focused trace.

```sh
critx-cert assurance-case-check assurance-case.json --input inventory.json --gsn G17 --format text
critx-cert analyze assurance-case.json --input inventory.json --reader critx.assurance-case/2 --gsn S1 --format text
```

Expect exit `0` for both commands, with `structure`, `evidence-binding`, and `completeness` satisfied. Compare these repository verification records with [Verification and formal bounds](/cert/testing/) when qualifying a target deployment.
