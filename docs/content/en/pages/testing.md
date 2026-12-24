+++
title = "Verification and formal bounds"
description = "Run CERT's six-configuration Cargo test matrix, bounded Kani proof digest checks, lint-site ratchet, offline manual verification, and worked-example reproducer."
template = "page.html"
slug = "testing"
nav = "testing"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Verification and formal bounds"
+++

Cross-check [CERT's GSN `/2` product case](/cert/product-case/) against the exact requirement matrix (`docs/requirements.md`), bounded Kani proof records (`proofs/results.md`), and integration suites for your target triple and enabled crate features. Passing design tests on one host never substitute for native observations on another [qualified platform](/cert/getting-started/#supported-systems).

## Trace examiner invariants to tests and bounded proofs

| Examiner question | Repository evidence | Scope boundary |
| --- | --- | --- |
| Can passing model proofs mask an omitted JUnit test? | `docs/requirements.md` (`AC-11-4`) and `tests/support/report_cases.rs` | Verifies that duplicate `critx-native/2` proof receipts earn zero test-member credit and never prove V5 source-to-model equivalence. |
| Can delivery bytes silently stand in for an absent baseline? | `docs/requirements.md` (`AC-04-3`) and `tests/acceptance.rs` | Exercises isolated `Baseline`, `Attempt`, and `Delivery` views alongside explicit `--native` content validators. |
| Which frozen kernel bytes did Kani verify? | `proofs/results.md` and `tests/proof_digests.rs` | Verifies exact SHA-256 digests across 26 bounded Kani harnesses (`src/attest.rs` unwind 4, `src/promotion.rs` unwind 6, `src/kernels.rs` unwind 22) and Lean 4 specifications without re-executing Kani. |
| Do CLI and MCP run offline without ambient producers? | `G12` / `Sn13` (`tests/parity.rs`) and `examples/verify_examples.py` | Runs `critx-cert` and `critx-cert-mcp` with cleared environments in isolated temp directories over GSN `/2`, OTR, CycloneDX, and ReGen workload originals. |

## Run the feature-matrix and trace checks

1. From the CERT repository root with the [pinned Foundation and ReGen checkouts](/cert/getting-started/) in place, run the pure library suite first, then exercise each shipped feature slice (`cli`, `mcp`, `cli,mcp,archive,review-graph`, `db-snapshots`, and `transformation-receipts`). Expect exit `0` across every slice:

```sh
cargo --config ci/cargo-siblings.toml test --locked --no-default-features
cargo --config ci/cargo-siblings.toml test --locked --no-default-features --features cli,mcp,archive,review-graph
cargo --config ci/cargo-siblings.toml test --locked --all-features
```

2. Run the requirement-to-test traceability matcher and first-use command verifier. Expect exit `0` confirming every `AC-*` row in `docs/requirements.md` matches its `#[test]` annotations and every documented first-use block matches live CLI output:

```sh
python3 -B ci/test_check_trace.py
python3 ci/check_trace.py
python3 -B ci/test_first_use.py
python3 ci/first-use.py
```

`ci/lint-sites.py` enforces zero Clippy warnings on proof-frozen kernels (`src/{attest,kernels,promotion}.rs`) and ratchets existing lint sites in `ci/lint-sites.toml` downward across all six feature combinations. On Windows, filesystem tests exercise `mklink /J` junctions, `compact.exe` LZX compression, and local Cloud Files placeholders, failing closed rather than skipping if host policy blocks setup.

:::heading level=2 id=build-the-manual
Build and verify the documentation manual
:::

Render and statically verify the full CERT manual — including all eight interactive flagship workbenches, requirement conversion chains, and SHA-256 corpus records — with `critx-regen`:

1. From the CERT repository root, pass `--atlas-root` pointing to the frozen project corpus (alongside optional `--case-book FILE` from `regen gsn` to embed the interactive GSN product-case viewer) and write to a new directory outside the source trees. Expect exit `0` and zero broken links, missing fragments, or unmarked glossary ambiguities:

```sh
critx-regen --suite-shell --source docs --artifact-root . --atlas-root ../critx-workflow/examples/projects/corpus --offline --output ../cert-manual
critx-regen verify --root ../cert-manual --source docs
```

:::heading level=2 id=reproduce
Reproduce the saved project examinations
:::

1. Compile `critx-cert` with `--all-features` and run `examples/verify_examples.py` to check catalog bindings, all eight flagship workbench diagrams (including verbatim GSN node/link parity between `examples/isolette.md` and `examples/isolette-assurance/case.json`), the saved Isolette and Eclipse S-CORE canonical examination digests, and all five tampered S-CORE transfer variants. Expect exit `0`:

```sh
python3 examples/verify_examples.py --cert target/debug/critx-cert
```
