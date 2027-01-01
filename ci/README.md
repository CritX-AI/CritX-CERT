# Verification checks

Run these checks during local development and release-candidate validation for CritX CERT 0.3.0 (Ares⁻¹) to verify requirement traceability, first-use documentation, lint baselines, bounded proofs, and fuzz campaigns against CritX Foundation 0.4.0, ReGen 2.2.0, CritX Workflow 0.2.0, and CritX Guidelines 1.3.0.

| Candidate activity | What runs and what it establishes |
| --- | --- |
| Traceability | `python3 ci/check_trace.py` matches criteria cited by test names and `Verifies:` comments against [the requirements record](../docs/requirements.md), and `python3 -B ci/test_check_trace.py` tests that matcher. Matching trace links confirm linkage only, never that a test passed. |
| Documentation and drift | `python3 ci/first-use.py` executes the documented first-use commands and compares stdout and exit codes against `README.md` and `docs/content/en/pages/getting-started.md`. CritX Workflow 0.2.0's `critx-regen` publisher builds the full CERT manual mount from `docs/` using the shared shell and glossary; `first-use.py` does not check the entire site or glossary. |
| Worked examples | [`examples/verify_examples.py`](../examples/verify_examples.py) runs `critx-cert` (installed via `cargo install critx-cert --locked --features cli,mcp,archive,review-graph,db-snapshots,transformation-receipts` or built locally) on recorded and altered deliveries and compares the findings, digests, and exit codes with expected results. |
| Cargo package | [`ci/check_package.py`](check_package.py) verifies the exact file list in the crate archive and tests the unpacked sources offline with default features disabled, with `cli`, and with all features. |
| Miri | CERT forbids `unsafe` Rust across the crate, so there is no allowlisted product code for Miri. |
| Dependency policy | `cargo deny --locked check advisories bans licenses sources` runs over all features. Advisory results reflect the current advisory database. |
| Formatting | `cargo fmt --all -- --check` verifies formatting under the pinned Rust toolchain. |
| Rust lints | `python3 ci/lint-sites.py` runs Clippy across all targets for six feature configurations and compares both sections of CERT's baseline: marked source expectations and actual diagnostics keyed by lint, file, enclosing item, source spelling hash, and count. Both new and stale baseline sites fail the check. Use `--write` only to refresh the source record after fixing a site; never add a new site to silence a failure. |
| Nextest, portable, and extended suites | CI builds, lists tests, runs `cargo-nextest` and doctests, and checks CLI capabilities. Native portable and extended rounds execute via CritX Workflow 0.2.0's `critx-runners` catalog (`cargo install critx-workflow critx-runners --locked`) on enrolled hosts; hosted runner images never substitute for an untested native cell. |
| CERT checks | [`ci/cert_gate.py`](cert_gate.py) reconciles JUnit reports against test discovery (`junit`), verifies the Dialectical GSN `/2` assurance case against its bound originals (`case`), and validates sealed `critx.add-bundle/2` handoffs (`add-bundle`). |
| Kani harnesses | [Kani 0.68.0 verified 29 bounded harnesses](../proofs/results.md) (`V4` in CritX Guidelines 1.3.0) in `src/attest.rs`, `src/kernels.rs`, and `src/promotion.rs` with 45 satisfied `kani::cover!` properties. Each result holds only for the harness's assertions, input domain, and unwind bound. |
| Lean model | From `proofs/lean`, run `lean CertKernels.lean` with Lean 4.33.0 to check admission for Audit, Report and Assess, logical error propagation and ADD graph-impact precedence. |
| Proof input digests | `tests/proof_digests.rs` (`cargo test --locked --test proof_digests`) compares the checkout's file digests against [the proof record](../proofs/results.md). Published packages omit `proofs/kani` and this test; update a recorded digest only after rerunning the proofs it covers. |
| Lean-Rust correspondence | [Regenerate the 518 cases](../proofs/lean/README.md) with Lean 4.33.0 and compare the bytes. [The agreement test](../tests/lean_agreement.rs) checks each result against the production kernels and requires every input in the stated finite domains exactly once. |
| Fuzzing | `fuzz/run.py` builds a shared libFuzzer executable with independently selected reader targets under `nightly-2026-11-15` and ASan on Linux `x86_64`. Run 60 seconds per changed target and 3,600 seconds per candidate target. |
| Independent review | A reviewer inspects delivered changes and binds findings to the reviewed sources; CI never replaces this review. |
| Assurance-case completeness | Assess the candidate assurance case against its bound evidence; a test fixture passing CERT's case reader is not the product's assurance case. |

## Fetch locked dependencies

The root and `fuzz/` lockfiles pin the crates.io versions and SHA-256 checksums for Foundation 0.4.0, ReGen 2.2.0, and their dependencies. From the CERT checkout root, populate the Cargo cache while connected, then run the tests and package check offline (`AoU-3`).

```sh
cargo fetch --locked
cargo fetch --locked --manifest-path fuzz/Cargo.toml
cargo test --locked --offline --all-features
python3 -B ci/check_package.py
```

CI checks the public Guidelines revision recorded in `critx-guidelines.lock`. To repeat the check with that revision in `../critx-guidelines`, install Workflow 0.2.0 from crates.io.

```sh
cargo install critx-workflow --version "=0.2.0" --locked --bin critx-workflow
critx-workflow guidelines update --from ../critx-guidelines --check
```

## Running Kani harnesses

The standalone Kani workspace retains the lockfile bound to the [proof record](../proofs/results.md). For replay, use Foundation `v0.4.0` in `../critx-foundation` relative to the CERT checkout. Activate `proofs/kani/cargo-siblings.toml` only in that workspace to resolve `critx-wire` locally. Omit `--offline` on the first run if the other crates are missing from the cache.

```sh
cd proofs/kani
mkdir -p .cargo && cp cargo-siblings.toml .cargo/config.toml
CARGO_BUILD_BUILD_DIR="${CARGO_TARGET_DIR:-$PWD/target}/kani" cargo --locked --offline kani -j 2 --output-format=terse
```

## Running a fuzz campaign

From the repository root on `x86_64` Linux with the Clang libFuzzer runtime installed, select one reader or the full suite. The runner builds offline with `fuzz/Cargo.lock`.

```sh
python3 -B fuzz/run.py junit --output /tmp/cert-junit-candidate
python3 -B fuzz/run.py all --jobs 4 --output /tmp/cert-all-candidate
```

Always point `--output` at a new directory. Use `--seconds 60` for a quick change check; the default campaign runs three 1,200-second sessions per target while preserving each evolved corpus, and parallel execution yields the same campaign structure. Budget 8 GiB of RAM for compilation and 1,536 MiB per fuzzer process plus headroom (8 GiB for four concurrent workers). To enforce host resource limits, append `--runner` followed by your runner prefix and limits so the wrapper applies to both compilation and each fuzz batch.

Each target writes a `result.json` recording the job count, command, elapsed seconds, execution count, and SHA-256 digests of initial and final corpora and artifacts; reproducer inputs land in `artifacts/`, and per-session logs appear in `libfuzzer-N.log`. On Linux, run `python3 -B fuzz/test_run.py` to test campaign scheduling without compiling a fuzzer.
