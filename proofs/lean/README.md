# CERT formal kernels

This directory holds an independent Lean 4 model of the two small kernels implemented in `src/kernels.rs`: mode-specific report admission and fail-closed logical error propagation. The model depends only on Lean's pinned `Std` library.

## Running the Lean model

`lean-toolchain` pins Lean **4.33.0**. After editing kernel logic or the model, verify the Lean file from the CERT checkout:

```sh
cd proofs/lean
lean CertKernels.lean
```

## Running the Kani harnesses

The Rust proof harnesses in `src/kernels.rs`, `src/attest.rs`, and `src/promotion.rs` compile directly under `proofs/kani` against the production `critx-wire` digest type; running Lean alone does not execute them. Tool pins live in `../proof-tools.toml`. When building against sibling checkouts, copy the Cargo overlay first (`mkdir -p .cargo && cp cargo-siblings.toml .cargo/config.toml`) from `proofs/kani`, then run Kani:

```sh
CARGO_BUILD_BUILD_DIR="${CARGO_TARGET_DIR:-$PWD/target}/kani" cargo kani -j 2 --output-format=terse
```

## Proof scope and boundaries

`not_preserves_errors` checks fail-closed error propagation rather than successful Boolean negation. The admission harnesses exercise `admit` and `Mode`, which compile only under tests and Kani and are never called by any CERT purpose; consequently, neither those harnesses nor the Lean admission model establishes a property of a production CERT result.

While the metric expression evaluator calls the Rust `LogicalAccumulator` and `logical_not` predicates directly, the Lean model remains independent of the Rust implementation. Neither model nor harnesses prove JSON decoding, SHA-256 hashing, numeric comparisons, filesystem containment, native Workflow validators, runtime tailoring parsing, compiler/Kani/Lean soundness, or whole-program correspondence.

Model and harness source files are never execution receipts, and a proof result over different source bytes establishes nothing about this checkout. In a source checkout, `tests/proof_digests.rs` verifies the exact file digests listed in [the proof record](../results.md) (published packages omit `proofs/kani` and this test); update a recorded digest only after rerunning every proof it covers.
