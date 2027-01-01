+++
title = "Verification and formal bounds"
description = "Run CERT's six-configuration Cargo test matrix, bounded Kani proof digest checks, lint-site ratchet, offline manual verification, and worked-example reproducer."
template = "page.html"
slug = "testing"
nav = "testing"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Verification and formal bounds"
assurance = ["critx-cert:G12", "critx-cert:G18", "critx-cert:G20", "assurance:DocCert"]
+++

A verification reader can accept a well-formed file and still miss an untested subject. Check that the examiner withholds credit for omitted members and that a repeated step cannot reuse a recorded file.

```sh
cargo --config ci/cargo-siblings.toml test --locked --offline --all-features --test verification --test tool_reports
```

The tests use synthetic originals and local test executables. They exercise the reader and comparison logic. A passing result supplies no new proof about a delivered C, C++ or Rust program.

## Trace examiner invariants to tests and bounded proofs

| Examiner question | Repository evidence | Scope boundary |
| --- | --- | --- |
| Can passing model proofs mask an omitted JUnit test? | `docs/requirements.md` (`AC-11-4`) and `tests/support/report_cases.rs` | Verifies that duplicate `critx-native/2` proof receipts earn zero test-member credit and never prove V5 source-to-model equivalence. |
| Can delivery bytes silently stand in for an absent baseline? | `docs/requirements.md` (`AC-04-3`) and `tests/acceptance.rs` | Exercises isolated `Baseline`, `Attempt`, and `Delivery` views alongside explicit `--native` content validators. |
| Which frozen kernel bytes did Kani verify? | `proofs/results.md` and `tests/proof_digests.rs` | Checks source digests for the Kani and Lean inputs and compares the recorded cover counts with the Rust sources. The Kani run reached 45 cover properties across 29 bounded harnesses. |
| Do CLI and MCP run offline without ambient producers? | `tests/parity.rs` and `examples/verify_examples.py` | Runs `critx-cert` and `critx-cert-mcp` with cleared environments in isolated temp directories over GSN `/2`, OTR, CycloneDX, and ReGen workload originals. |
| Can a report hide an unverified property? | `AC-14-2` and `AC-14-3` in [the product case](/cert/product-case/) and `docs/requirements.md` | Exercises all five ReGen mappings, proof receipt checks and offline parity for the recipe reader. |
| Can a step pass with a stale output or changed input? | `AC-14-4` in `tests/verification.rs` | Unix CLI tests check opt-in, tool paths, post-run input hashes, fresh results, timeouts and stream limits. |
| Can simulated samples or coverage probes conceal a target gap? | `AC-14-5` and `AC-14-6` in `tests/observations.rs` and `tests/parity.rs` | Tests exact decimal limits, missing or reordered observations, behavioral differences, deadlines, overhead and environment levels on synthetic recordings. |
| Can an unterminated request grow without bound? | `AC-14-1` in `src/mcp/stdio.rs` and `tests/mcp.rs` | Checks newline reset and rejection above 8 MiB before request decoding. |

The ADD harnesses check outcome precedence, chunk ranges, length and digest comparisons, and the copy of every byte in a crossing span for a four-byte stream. `tests/add_bundle.rs` checks reconstruction across 256 KiB chunks, reordered data, repeated chunks and citations ending at EOF.

`tests/lean_agreement.rs` compares the Rust kernels with 518 results from Lean 4.33.0. The comparison covers all 48 admission inputs, 245 logical inputs and 225 ADD inputs. It bounds lists at four operands and stale counts at two, including an absent observation. The proof boundary starts after CERT groups required outcomes into gates and decodes operands and findings.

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

1. Build `critx-cert` with `--all-features` and run the example checker. It compares catalog bindings, diagram nodes and links, saved examination digests and altered transfer variants. Expect exit `0`.

```sh
python3 examples/verify_examples.py --cert target/debug/critx-cert
```
