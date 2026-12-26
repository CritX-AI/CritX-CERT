+++
title = "Select assessment policies"
description = "Choose independent critx-cert-policy/1 criteria or built-in report presets without letting producer metadata weaken your checks."
template = "page.html"
slug = "assessment"
nav = "assessment"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Assessment policies"
assurance = ["critx-cert:G3", "critx-cert:G11", "critx-cert:G12"]
+++

Use `assess` when you want one explicit obligation row for each criterion in a caller-selected `critx-cert-policy/1` file or built-in tool preset. Define acceptable criteria independently of the delivery; when a policy file travels inside the delivery inventory, verify its SHA-256 digest against your retained copy before running `assess`.

When CI requires complete support across an entire single-case GSN `/2` argument (including claim points and external module dependencies), run [`critx-cert assurance-case-check`](/cert/assurance-cases/#case-check) directly; a custom policy that checks only `assurance_case_structure` will exit `0` even on an undeveloped draft.

## Match policy checks and presets to their boundaries

| Check or preset | What CERT verifies | Boundary to keep in mind |
| --- | --- | --- |
| `artifact_valid` | Inventory digest match and native structural validation for the selected reader | A valid schema can legitimately report open gaps or failures. |
| `binding_matches` | Inventory byte-length and SHA-256 agreement for a named artifact key | Confirms intact raw bytes without parsing internal record semantics. |
| `binding_field_equals` | Exact JSON value at a RFC 6901 pointer (keeping absent pointers distinct from `null`) | Matches a declared field value, never an independent execution observation. |
| `assurance_case_structure` | Unique IDs, legal GSN links, acyclic support, and `false` authority flags | Undeveloped goals and open challenges remain structurally legal. |
| `assurance_case_evidence_binding` | Byte length and SHA-256 agreement for every Solution and `/2` Context citation | Matching bytes confirm file identity, never experimental sufficiency. |
| `assurance_case_completeness` | Bound evidence down to Solutions across the main argument with zero open challenges | Away Goals defer local Solutions to their owning module ([use `critx.assurance-set/1`](/cert/reference/#assurance-set) to close them). |
| `no-error-findings` / `lint-ratchet` | SARIF / Clippy error absence, baseline ratification, and invocation completion | Requires explicit `--scan-subject` or a bound whole-input `critx.run/1` to prove subject coverage. |

## Consume policies generated from requirements, deployments, and GSN cases

Authoring teams can generate schema-valid `critx-cert-policy/1` (`release: "Hephaestus"`) files from structured specifications instead of writing JSON pointers by hand. `critx-workflow add policy` normalizes ReqIF, Sphinx-Needs, or SysML v2 requirements and ten deployment manifest formats through ReGen, refuses unpinned `:latest` container tags or unstructured prose fail-closed, and emits `policy.json` alongside a sealed `inventory.json`.

- **Requirement and plan policies:** Check explicit verification bindings with `artifact_valid`, `binding_matches`, and `binding_field_equals` criteria derived from `critx.plan/1` or `regen.requirement-set/1` records.
- **Normalized deployment policies:** Evaluate `binding_field_equals` pins over every service's SHA-256 image digest, `read_only_rootfs` flag, and published ports in `workload.json` (`critx.workload-spec/2`), and pair `critx-cert assess --input inventory.json --policy policy.json` with `critx-cert verify review.json --reader critx.workload-review/2 --input inventory.json`.
- **GSN `/2` case policies:** Combine `artifact_valid`, `assurance_case_structure`, `assurance_case_evidence_binding`, and `assurance_case_completeness` with per-solution `binding_matches` checks on every bound `Sn*` artifact path.

Review the generated `policy.json` once, retain its SHA-256 digest outside the producer workspace, and verify that digest in CI before running `critx-cert assess`.

## Apply a bound policy to an assurance case

1. Inspect `examples/assurance-case/policy.json` in the CERT checkout to confirm it requires `case-valid`, `structure`, `evidence-binding`, and `completeness` on `case.json`.
2. Run `assess` from the repository root, passing the filesystem path to `--input` and the inventory key `policy.json` to `--policy`. Expect exit `1` because `completeness` is `Unknown`; on exit `2`, follow the refusal's `pointer` and `next` remedy:

```sh
critx-cert assess case.json --input examples/assurance-case/inventory.json --policy policy.json --format text
```

3. Inspect every required obligation row — including native subject validity — before [tracing the open `G-restart` goal](/cert/examine/). For JUnit test-population checks, pair `test --preset required-tests-passed` with an [independent discovery manifest](/cert/scenarios/#test-against-discovery) rather than checking static fields alone.
