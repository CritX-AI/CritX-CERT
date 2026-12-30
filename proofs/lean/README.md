# CERT formal kernels

[`CertKernels.lean`](CertKernels.lean) independently models three parts of [`src/kernels.rs`](../../src/kernels.rs). It specifies mode-specific report admission, fail-closed logical error propagation and ADD graph-impact outcome precedence. The model depends only on Lean’s pinned `Std` library.

## Running the Lean model

`lean-toolchain` pins Lean **4.33.0**. After editing kernel logic or the model, run the following commands from the CERT checkout.

```sh
cd proofs/lean
lean CertKernels.lean
```

The five ADD theorems characterize a pass and establish which outcome takes precedence. A failure dominates missing evidence, and a positive observed or declared stale count fails the check. Missing pins or citations preclude a pass. A missing citation alone leaves the outcome unknown. The recorded `#print axioms` output lists only `propext` for each theorem.

## Running the Kani harnesses

The [proof record](../results.md) reports 29 bounded Rust harnesses verified by Kani 0.68.0 and 45 satisfied `kani::cover!` properties. The proof crate compiles `src/attest.rs`, `src/kernels.rs` and `src/promotion.rs` directly against the production `critx-wire` digest type. [`proof-tools.toml`](../proof-tools.toml) pins the tools.

Run Kani separately from `proofs/kani`. For sibling checkouts, first copy the Cargo overlay with `mkdir -p .cargo && cp cargo-siblings.toml .cargo/config.toml`.

```sh
CARGO_BUILD_BUILD_DIR="${CARGO_TARGET_DIR:-$PWD/target}/kani" cargo --locked --offline kani -j 2 --output-format=terse
```

## Proof scope and boundaries

`not_preserves_errors` checks fail-closed error propagation rather than successful Boolean negation. The admission harnesses exercise `admit` and `Mode`, which compile only under tests and Kani and are never called by any CERT purpose; consequently, neither those harnesses nor the Lean admission model establishes a property of a production CERT result.

The metric expression evaluator uses `LogicalAccumulator` and `logical_not`. The ADD reader uses `combine` and `reconcile` to resolve graph-impact outcomes. No mechanical check ties the Lean model to this Rust code. Neither model nor harnesses prove JSON decoding, SHA-256 hashing, numeric comparisons, filesystem containment, native Workflow validators, runtime tailoring parsing, compiler/Kani/Lean soundness, or whole-program correspondence.

Model and harness source files are never execution receipts, and a proof result over different source bytes establishes nothing about this checkout. In a source checkout, `tests/proof_digests.rs` verifies the exact file digests listed in [the proof record](../results.md) (published packages omit `proofs/kani` and this test); update a recorded digest only after rerunning every proof it covers.
