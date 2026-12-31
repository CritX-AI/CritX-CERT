# Verification checks

Run these checks during local development and release-candidate validation for CritX CERT 0.3.0 (Ares⁻¹) to verify requirement traceability, first-use documentation, lint baselines, bounded proofs, and fuzz campaigns against CritX Foundation 0.4.0, ReGen 2.2.0, CritX Workflow 0.2.0, and CritX Guidelines 1.3.0.

| Candidate activity | What runs and what it establishes |
| --- | --- |
| Traceability | `python3 ci/check_trace.py` matches criteria cited by test names and `Verifies:` comments against [the requirements record](../docs/requirements.md), and `python3 -B ci/test_check_trace.py` tests that matcher. Matching trace links confirm linkage only, never that a test passed. |
| Documentation and drift | `python3 ci/first-use.py` executes the documented first-use commands and compares stdout and exit codes against `README.md` and `docs/content/en/pages/getting-started.md`. CritX Workflow 0.2.0's `critx-regen` publisher builds the full CERT manual mount from `docs/` using the shared shell and glossary; `first-use.py` does not check the entire site or glossary. |
| Worked examples | [`examples/verify_examples.py`](../examples/verify_examples.py) runs `critx-cert` (installed via `cargo install critx-cert --locked --features cli,mcp,archive,review-graph,db-snapshots,transformation-receipts` or built locally) on recorded and altered deliveries and compares the findings, digests, and exit codes with expected results. |
| Cargo package | [`ci/check_package.py`](check_package.py) verifies the exact file list in the crate archive and tests the unpacked sources offline with default features disabled, with `cli`, and with all features. |
| Miri | CERT forbids `unsafe` Rust across the crate, so there is no allowlisted product code for Miri. |
| Dependency policy | `cargo deny --locked check advisories bans licenses sources` runs over all features once `.cargo/config.toml` is copied from `ci/cargo-siblings.toml`; advisory results reflect the current advisory database. |
| Formatting | `cargo fmt --all -- --check` verifies formatting under the pinned Rust toolchain. |
| Rust lints | `python3 ci/lint-sites.py --config ci/cargo-siblings.toml` runs Clippy across all targets for six feature configurations and compares both sections of CERT's baseline: marked source expectations and actual diagnostics keyed by lint, file, enclosing item, source spelling hash, and count. Both new and stale baseline sites fail the check. Omit `--config` once `.cargo/config.toml` is active, and use `--write` only to refresh the source record after fixing a site; never add a new site to silence a failure. |
| Nextest, portable, and extended suites | CI builds, lists tests, runs `cargo-nextest` and doctests, and checks CLI capabilities. Native portable and extended rounds execute via CritX Workflow 0.2.0's `critx-runners` catalog (`cargo install critx-workflow critx-runners --locked`, or built from a sibling checkout as below) on enrolled hosts; hosted runner images never substitute for an untested native cell. |
| CERT checks | [`ci/cert_gate.py`](cert_gate.py) reconciles JUnit reports against test discovery (`junit`), verifies the Dialectical GSN `/2` assurance case against its bound originals (`case`), and validates sealed `critx.add-bundle/2` handoffs (`add-bundle`). |
| Kani harnesses | [Kani 0.68.0 verified 29 bounded harnesses](../proofs/results.md) (`V4` in CritX Guidelines 1.3.0) in `src/attest.rs`, `src/kernels.rs`, and `src/promotion.rs` with 45 satisfied `kani::cover!` properties. Each result holds only for the harness's assertions, input domain, and unwind bound. |
| Lean model | From `proofs/lean`, run `lean CertKernels.lean` with Lean 4.33.0 to check mode-specific report admission, fail-closed logical error propagation, and ADD graph-impact outcome precedence. |
| Proof input digests | `tests/proof_digests.rs` (`cargo --config ci/cargo-siblings.toml test --locked --test proof_digests`) compares the checkout's file digests against [the proof record](../proofs/results.md). Published packages omit `proofs/kani` and this test; update a recorded digest only after rerunning the proofs it covers. |
| Lean-Rust correspondence | No executable agreement checker ships for this model; neither a passing Lean build nor a passing Kani harness establishes `V5` Lean-to-Rust correspondence. |
| Fuzzing | `fuzz/run.py` builds a shared libFuzzer executable with independently selected reader targets under `nightly-2026-11-15` and ASan on Linux `x86_64`. Run 60 seconds per changed target and 3,600 seconds per candidate target. |
| Independent review | A reviewer inspects delivered changes and binds findings to the reviewed sources; CI never replaces this review. |
| Assurance-case completeness | Assess the candidate assurance case against its bound evidence; a test fixture passing CERT's case reader is not the product's assurance case. |

## Source-checkout Cargo overlays and sibling tools

Published `.crate` releases resolve CritX Foundation 0.4.0 (`critx-wire`, `critx-protocol`) and ReGen 2.2.0 (`regen-core`, `regen-formats`, `regen-db`, `regen-build`) from crates.io, so downstream users install companion binaries and containers directly from public registries (`cargo install critx-cert --locked --features cli`, `cargo install regen-cli --locked` or `ghcr.io/critx-ai/regen:v2.2.0`, and `cargo install critx-workflow critx-runners --locked`).

Inside a Git source checkout, the committed lockfiles (`Cargo.lock`, `proofs/kani/Cargo.lock`, and `fuzz/Cargo.lock`) resolve CritX Foundation 0.4.0 (`../critx-foundation` at `v0.4.0`) and ReGen 2.2.0 (`../ReGen` at `v2.2.0`) as local sibling path dependencies; release staging strips those path patches only when packaging `.crate` archives. Any `--locked` Cargo command run directly in a Git checkout therefore requires both sibling checkouts and [ci/cargo-siblings.toml](cargo-siblings.toml) (`AoU-3`). CI activates the overlay once per checkout before running Cargo, `cargo-deny`, `ci/lint-sites.py`, and Python checks:

```sh
mkdir -p .cargo && cp ci/cargo-siblings.toml .cargo/config.toml
```

For single commands from the repository root without modifying `.cargo/config.toml`, pass `--config ci/cargo-siblings.toml` to `cargo` or `ci/lint-sites.py`:

```sh
cargo --config ci/cargo-siblings.toml test --locked --all-features
```

For local cross-repo CI checks (such as `critx-workflow guidelines update --from ../critx-guidelines --check`) before or without crates.io installs, build `critx-workflow` from a sibling checkout alongside the public crates.io option (`cargo install critx-workflow --locked` and `cargo install critx-runners --locked`):

```sh
cargo --config ../critx-workflow/ci/cargo-siblings.toml build --locked --manifest-path ../critx-workflow/Cargo.toml --bin critx-workflow
```

## Running Kani harnesses

Because `proofs/kani/Cargo.lock` resolves `critx-wire` 0.4.0 through the pinned sibling checkout (`../critx-foundation` from the repository root), activate `proofs/kani/cargo-siblings.toml` before running locked Kani harnesses from `proofs/kani` (omit `--offline` on the first run if crates are not yet cached):

```sh
cd proofs/kani
mkdir -p .cargo && cp cargo-siblings.toml .cargo/config.toml
CARGO_BUILD_BUILD_DIR="${CARGO_TARGET_DIR:-$PWD/target}/kani" cargo --locked --offline kani -j 2 --output-format=terse
```

## Running a fuzz campaign

Because `fuzz/Cargo.lock` also resolves Foundation and ReGen through local sibling paths, ensure `.cargo/config.toml` is copied from `ci/cargo-siblings.toml` at the repository root (or pass `--config PATH` with an overlay whose paths resolve from `fuzz/`). From the repository root on an `x86_64` Linux host with a Clang libFuzzer runtime installed, target either a single reader or the full suite:

```sh
python3 fuzz/run.py junit --output /tmp/cert-junit-candidate
python3 fuzz/run.py all --jobs 4 --output /tmp/cert-all-candidate
```

Always point `--output` at a new directory. Use `--seconds 60` for a quick change check; the default campaign runs three 1,200-second sessions per target while preserving each evolved corpus, and parallel execution yields the same campaign structure. Budget 8 GiB of RAM for compilation and 1,536 MiB per fuzzer process plus headroom (8 GiB for four concurrent workers). To enforce host resource limits, append `--runner` followed by your runner prefix and limits so the wrapper applies to both compilation and each fuzz batch.

Each target writes a `result.json` recording the job count, command, elapsed seconds, execution count, and SHA-256 digests of initial and final corpora and artifacts; reproducer inputs land in `artifacts/`, and per-session logs appear in `libfuzzer-N.log`. On Linux, run `python3 -B fuzz/test_run.py` to test campaign scheduling without compiling a fuzzer.
