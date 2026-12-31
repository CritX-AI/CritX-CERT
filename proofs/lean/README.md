# CERT formal kernels

[`CertKernels.lean`](CertKernels.lean) independently models three kernel subsystems of CritX CERT 0.3.0 (Ares⁻¹) from [`src/kernels.rs`](../../src/kernels.rs): mode-specific report admission, fail-closed logical error propagation, and ADD graph-impact outcome precedence. The model depends only on Lean's pinned `Std` library.

## Running the Lean model

`lean-toolchain` pins Lean **4.33.0**. After editing kernel logic or the model, run the type checker from the CERT checkout:

```sh
cd proofs/lean
lean CertKernels.lean
```

The five ADD theorems characterize a passing result and establish outcome precedence: a failure dominates missing evidence, a positive observed or declared stale count fails the check, missing pins or citations preclude a pass, and a missing citation alone leaves the outcome unknown. The recorded `#print axioms` output lists only `propext` for each theorem.

## Running the Kani harnesses

The [proof record](../results.md) reports 29 bounded Rust harnesses (`V4` in CritX Guidelines 1.3.0) verified by Kani **0.68.0** alongside 45 satisfied `kani::cover!` properties. The proof crate compiles [`src/attest.rs`](../../src/attest.rs), [`src/kernels.rs`](../../src/kernels.rs), and [`src/promotion.rs`](../../src/promotion.rs) directly against the production `critx-wire` 0.4.0 digest type from CritX Foundation 0.4.0; [`proof-tools.toml`](../proof-tools.toml) pins the verifier versions.

Because `proofs/kani/Cargo.lock` resolves `critx-wire` 0.4.0 through the pinned sibling checkout (`../critx-foundation` from the repository root), activate `proofs/kani/cargo-siblings.toml` before running locked Kani harnesses from `proofs/kani` (add `--offline` once crates are cached; see [ci/README.md](../../ci/README.md) for the repository's `ci/cargo-siblings.toml` overlay):

```sh
cd proofs/kani
mkdir -p .cargo && cp cargo-siblings.toml .cargo/config.toml
CARGO_BUILD_BUILD_DIR="${CARGO_TARGET_DIR:-$PWD/target}/kani" cargo --locked kani -j 2 --output-format=terse
```

## Proof scope and boundaries

`not_preserves_errors` checks fail-closed error propagation rather than successful Boolean negation. The admission harnesses exercise `admit` and `Mode`, which compile only under tests and Kani and are never called by any CERT purpose; consequently, neither those harnesses nor the Lean admission model establishes a property of a production CERT result.

The metric expression evaluator uses `LogicalAccumulator` and `logical_not`, and the ADD reader uses `combine` and `reconcile` to resolve graph-impact outcomes. No mechanical check links the Lean model to this Rust implementation, so the model does not claim `V5` equivalence. Neither the model nor the bounded harnesses prove JSON decoding, SHA-256 hashing, numeric comparisons, filesystem containment, native CritX Workflow 0.2.0 validators, runtime tailoring parsing, compiler/Kani/Lean soundness, or whole-program correspondence.

Model and harness source files are never execution receipts, and a proof result over different source bytes establishes nothing about this checkout. In a source checkout, `tests/proof_digests.rs` (`cargo --config ci/cargo-siblings.toml test --locked --test proof_digests`) verifies the exact file digests listed in [the proof record](../results.md) (published packages omit `proofs/kani` and this test); update a recorded digest only after rerunning every proof it covers.
