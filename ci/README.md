# Verification checks

Run these checks during local development and release candidate validation to verify traceability, first-use documentation, lint baselines, proofs, and fuzz campaigns.

| Candidate activity | What runs and what it establishes |
| --- | --- |
| Traceability | `python3 ci/check_trace.py` matches criteria cited by test names and `Verifies:` comments against [the requirements record](../docs/requirements.md), and `python3 -B ci/test_check_trace.py` tests that matcher. Matching trace links confirm linkage only, never that a test passed. |
| Documentation and drift | `python3 ci/first-use.py` executes the documented first-use commands and compares stdout and exit codes against `README.md` and `getting-started.md`. Workflow's shared manual renderer builds the full CERT mount from `docs/`; `first-use.py` does not check the entire site or glossary. |
| Worked examples | [`examples/verify_examples.py`](../examples/verify_examples.py) runs the CLI on recorded and altered deliveries and compares the findings, digests and exit codes with the expected results. |
| Cargo package | [`ci/check_package.py`](check_package.py) checks the exact file list in the crate archive and tests the unpacked sources offline with default features disabled, with the CLI and with all features. |
| Miri | CERT forbids `unsafe` Rust across the crate, so there is no allowlisted product code for Miri. |
| Dependency policy | `cargo deny --locked check advisories bans licenses sources` runs over all features; advisory results reflect the current advisory database. |
| Formatting | `cargo fmt --all -- --check` verifies formatting under the pinned Rust toolchain. |
| Rust lints | `python3 ci/lint-sites.py` runs Clippy across all targets for six feature configurations and compares both sections of CERT's baseline: marked source expectations and actual diagnostics keyed by lint, file, enclosing item, source spelling hash, and count. Both new and stale baseline sites fail the check. Pass `--config PATH` to supply a Cargo overlay, and use `--write` only to refresh the source record after fixing a site; never add a new site to silence a failure. |
| Nextest, portable, and extended suites | CI builds, lists tests, runs `cargo-nextest` and doctests, and checks CLI capabilities. Native portable and extended rounds execute through the runner catalog on enrolled hosts; hosted runner images never substitute for an untested native cell. |
| CERT checks | [`ci/cert_gate.py`](cert_gate.py) compares JUnit results with test discovery, checks the assurance case against its bound originals or verifies an ADD bundle. |
| Kani harnesses | [Kani 0.68.0 verified 29 harnesses](../proofs/results.md) in `attest.rs`, `kernels.rs` and `promotion.rs` with 45 satisfied `kani::cover!` properties. Each result depends on the harness’s assertions, input domain and unwind bound. |
| Lean model | From `proofs/lean`, run `lean CertKernels.lean` with Lean 4.33.0 to check mode-specific report admission, fail-closed logical error propagation and ADD graph-impact outcome precedence. |
| Proof input digests | `tests/proof_digests.rs` compares the checkout's file digests against [the proof record](../proofs/results.md). Published packages omit `proofs/kani` and this test; update a recorded digest only after rerunning the proofs it covers. |
| Lean-Rust correspondence | No executable agreement checker ships for this model; neither a passing Lean build nor a passing Kani harness establishes Lean-to-Rust correspondence. |
| Fuzzing | `fuzz/run.py` builds a shared libFuzzer executable with independently selected reader targets under `nightly-2026-11-15` and ASan on Linux `x86_64`. Run 60 seconds per changed target and 3,600 seconds per candidate target. |
| Independent review | A reviewer inspects delivered changes and binds findings to the reviewed sources; CI never replaces this review. |
| Assurance-case completeness | Assess the candidate assurance case against its bound evidence; a test fixture passing CERT's case reader is not the product's assurance case. |

## Running Kani harnesses

Run Kani from `proofs/kani`. For sibling checkouts, first copy the Cargo overlay with `mkdir -p .cargo && cp cargo-siblings.toml .cargo/config.toml`.

```sh
CARGO_BUILD_BUILD_DIR="${CARGO_TARGET_DIR:-$PWD/target}/kani" cargo --locked --offline kani -j 2 --output-format=terse
```

## Running a fuzz campaign

From the repository root on an `x86_64` Linux host with a Clang libFuzzer runtime installed, target either a single reader or the full suite:

```sh
python3 fuzz/run.py junit --output /tmp/cert-junit-candidate
python3 fuzz/run.py all --jobs 4 --output /tmp/cert-all-candidate
```

Always point `--output` at a new directory, and pass `--config PATH` when building against unpublished sibling dependencies via a Cargo overlay. Use `--seconds 60` for a quick change check; the default campaign runs three 1,200-second sessions per target while preserving each evolved corpus, and parallel execution yields the same campaign structure. Budget 8 GiB of RAM for compilation and 1,536 MiB per fuzzer process plus headroom (8 GiB for four concurrent workers). To enforce host resource limits, append `--runner` followed by your runner prefix and limits so the wrapper applies to both compilation and each fuzz batch.

Each target writes a `result.json` recording the job count, command, elapsed seconds, execution count, and SHA-256 digests of initial and final corpora and artifacts; reproducer inputs land in `artifacts/`, and per-session logs appear in `libfuzzer-N.log`. On Linux, run `python3 -B fuzz/test_run.py` to test campaign scheduling without compiling a fuzzer.
