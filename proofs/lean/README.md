# CERT formal kernels

[The Lean model](CertKernels.lean) specifies mode admission, logical error propagation and ADD graph-impact precedence. [The generator](Conformance.lean) evaluates those definitions directly. The [Rust agreement test](../../tests/lean_agreement.rs) compiles the private [production kernels](../../src/kernels.rs) by path and checks each result in [the table](cases.tsv). The model uses only Lean 4.33.0 and its standard library.

## Agreement domains

| Operation | Inputs | Rust implementation | Cases |
| --- | --- | --- | ---: |
| `admit` | Report, Audit and Assess, each with all 16 combinations of integrity, native validity, policy coverage and criteria | `admit` | 48 |
| `all` | Every list of zero to four operands | `LogicalAccumulator::new(true)`, `observe`, `finish` | 121 |
| `any` | Every list of zero to four operands | `LogicalAccumulator::new(false)`, `observe`, `finish` | 121 |
| `not` | Each single operand | `logical_not` | 3 |
| `join` | Every pair of pin and citation findings | `combine` | 9 |
| `impact` | Each pair, observed stale count absent or 0–2, declared count 0–2, both closure states | `combine` followed by `reconcile` with `contradicted = !closed` | 216 |

The table has an LF-terminated header and 518 data rows. Each row gives the operation, comma-separated inputs in argument order and the expected result, separated by tabs. An empty operand field represents the empty list. Logical operands are `ok_true`, `ok_false` and `err`. The model abstracts error details into one value. Findings `pass`, `unknown` and `fail` correspond to `Match`, `MissingBody` and `BindingMismatch`. An absent observed count is `none`.

[`Examination::complete`](../../src/examination.rs) groups unmet required rows into active gates. Audit checks integrity. Report also checks native outcomes. Assess requires all four gates. Every required row contributes to an active gate even when a caller chooses the criterion name. Optional rows leave the gates unchanged.

## Reproduce the comparison

1. From the repository root, compile the pinned model into a scratch directory. The two admission and five ADD theorems use only `propext`. The four logical theorems use no axioms. Investigate any other dependency before using the result.

```sh
cd proofs/lean
build=$(mktemp -d)
lean -o "$build/CertKernels.olean" CertKernels.lean
```

2. Generate the table in the same shell and compare it byte for byte. Expect `cmp` to exit 0. If the bytes differ, inspect the model, generator and toolchain before replacing the table.

```sh
LEAN_PATH="$build" lean --run Conformance.lean > "$build/cases.tsv"
cmp cases.tsv "$build/cases.tsv"
```

3. Run the Rust comparison and source checks after [fetching the locked dependencies](../../ci/README.md#fetch-locked-dependencies). Both suites must pass. A discrepancy identifies a mismatched input or binding. Update a digest in the [proof record](../results.md) only after rerunning the affected checks.

```sh
cd ../..
cargo test --locked --offline --test lean_agreement --test proof_digests
```

## Run the Kani harnesses

The proof crate includes [attestation](../../src/attest.rs), [kernel](../../src/kernels.rs) and [promotion](../../src/promotion.rs) sources directly. It uses the production digest type from `critx-wire` 0.4.0 with default features disabled. [The tool manifest](../proof-tools.toml) pins Kani 0.68.0 and its nightly compiler.

1. From the repository root, activate the proof crate’s Foundation overlay in a checkout without a local Cargo configuration.

```sh
cd proofs/kani
mkdir -p .cargo
cp cargo-siblings.toml .cargo/config.toml
```

2. Run the locked harnesses. Expect 29 verified harnesses and 45 satisfied cover properties. Check failed assertions, unwinding and unreachable witnesses before crediting a result.

```sh
CARGO_BUILD_BUILD_DIR="${CARGO_TARGET_DIR:-$PWD/target}/kani" cargo --locked --offline kani -j 2 --output-format=terse
```

## Proof boundaries

The Lean theorems cover arbitrary operand lists and natural stale counts. Agreement transfers their conclusions to Rust only on the finite domains above (`CX-VERIFY-TIE`). Kani checks the assertions and bounds in each harness independently. Its negation harness checks error propagation. The agreement table also exercises both successful Boolean inputs.

The proofs start with supplied gate values, decoded operands and findings. Row classification, parsers, JSON decoding, numeric metric comparisons, SHA-256 hashing, filesystem containment, signature verification and whole examinations lie outside the proofs. The published crate omits the proof workspaces and the two integration tests.
