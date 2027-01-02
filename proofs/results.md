# Proof runs

The [tool manifest](proof-tools.toml) pins the tools for Linux x86_64. Each Kani result applies only to the assertions, input domain and unwinding bound of the named harness. Seconds are the verifier's per-harness times.

Run Kani from `proofs/kani`. For sibling checkouts, first run `mkdir -p .cargo && cp cargo-siblings.toml .cargo/config.toml`.

```sh
CARGO_BUILD_BUILD_DIR="${CARGO_TARGET_DIR:-$PWD/target}/kani" cargo --locked --offline kani -j 2 --output-format=terse
```

Kani 0.68.0 verified all 29 harnesses on x86_64 Linux with CBMC 6.11.0 and Rust 1.100.0-nightly (8925ea358, 2026-08-20). The guarded run took 6 min 37.138 s and peaked at 3.2 GiB under an 8 GiB limit with swap disabled. The proof crate compiles the three named source files under `cfg(kani)` with Wire default features disabled. It excludes the frontends and parsers.

Kani reported unsupported `caller_location` and foreign function constructs in the compiled dependency closure. Neither caused a verification failure. The nightly build warned about unstable features and trailing semicolons in macros in Wire and `src/promotion.rs`.

All 45 cover properties were satisfied. Every harness reached at least one witness within its assumptions. Kani separately reported 169 unreachable checks among 13,872 non-cover properties and zero failures. Attestation harnesses use unwind 4, promotion harnesses 6 and the negation harness 22.

The three admission harnesses vary all four gate values independently. They check integrity for Audit, integrity and native validity for Report, and both of those plus policy coverage and criteria for Assess. The logical fold harness places an error before and after a Boolean child. The negation harness checks preservation of the error label.

The three ADD harnesses use unwind 1. The outcome check varies missing and inconsistent evidence, scan completeness, count disagreement and stale-note counts. A positive declared count establishes failure even when the overlay is missing. The range check covers machine-width offsets and lengths, including overflow and an independent digest comparison result. The copy check considers every interior split and every byte of a crossing span in a four-byte stream. Tests exercise full-size chunks and SHA-256 bindings separately.

| Harness | Result | Seconds | Covers reached | Production and harness source SHA-256 |
| --- | --- | ---: | ---: | --- |
| `attest::proofs::a_counting_attestation_satisfies_every_part` | verified | 3.3775394 | 1/1 | `c5fdabd3a6ba687f3076b00cdfbfe5f00f0af07a2c351df0b952b12e9579059b` |
| `attest::proofs::a_declared_signature_never_counts_where_a_verified_one_is_required` | verified | 1.1847818 | 1/1 | `c5fdabd3a6ba687f3076b00cdfbfe5f00f0af07a2c351df0b952b12e9579059b` |
| `attest::proofs::a_further_attestation_never_unmeets_a_rule` | verified | 90.42522 | 2/2 | `c5fdabd3a6ba687f3076b00cdfbfe5f00f0af07a2c351df0b952b12e9579059b` |
| `attest::proofs::a_met_rule_has_its_number_of_distinct_signers` | verified | 152.55766 | 1/1 | `c5fdabd3a6ba687f3076b00cdfbfe5f00f0af07a2c351df0b952b12e9579059b` |
| `attest::proofs::a_rule_for_no_signer_is_never_met` | verified | 5.3116126 | 2/2 | `c5fdabd3a6ba687f3076b00cdfbfe5f00f0af07a2c351df0b952b12e9579059b` |
| `attest::proofs::a_signer_in_a_separated_role_never_counts` | verified | 2.641208 | 1/1 | `c5fdabd3a6ba687f3076b00cdfbfe5f00f0af07a2c351df0b952b12e9579059b` |
| `attest::proofs::a_tool_never_counts_where_a_person_is_required` | verified | 1.8357081 | 1/1 | `c5fdabd3a6ba687f3076b00cdfbfe5f00f0af07a2c351df0b952b12e9579059b` |
| `attest::proofs::an_authorization_of_another_action_never_counts` | verified | 1.186319 | 1/1 | `c5fdabd3a6ba687f3076b00cdfbfe5f00f0af07a2c351df0b952b12e9579059b` |
| `attest::proofs::an_expired_or_early_attestation_never_counts` | verified | 1.4183183 | 2/2 | `c5fdabd3a6ba687f3076b00cdfbfe5f00f0af07a2c351df0b952b12e9579059b` |
| `attest::proofs::an_unpinned_signer_never_counts` | verified | 1.6205369 | 1/1 | `c5fdabd3a6ba687f3076b00cdfbfe5f00f0af07a2c351df0b952b12e9579059b` |
| `attest::proofs::another_digest_under_the_same_identifier_is_not_covered` | verified | 2.5358777 | 2/2 | `c5fdabd3a6ba687f3076b00cdfbfe5f00f0af07a2c351df0b952b12e9579059b` |
| `attest::proofs::another_result_never_counts_where_the_rule_names_one` | verified | 1.0077134 | 1/1 | `c5fdabd3a6ba687f3076b00cdfbfe5f00f0af07a2c351df0b952b12e9579059b` |
| `attest::proofs::attestations_of_one_signer_never_meet_a_rule_for_two` | verified | 108.438896 | 1/1 | `c5fdabd3a6ba687f3076b00cdfbfe5f00f0af07a2c351df0b952b12e9579059b` |
| `attest::proofs::one_unmet_rule_leaves_the_plan_unmet` | verified | 22.045218 | 1/1 | `c5fdabd3a6ba687f3076b00cdfbfe5f00f0af07a2c351df0b952b12e9579059b` |
| `kernels::kani_harnesses::add_contradictions_dominate_absence` | verified | 0.09116924 | 3/3 | `5b98084036b58dc0ca8208cae1441288031e9540373d1c413b7ddc24d61574da` |
| `kernels::kani_harnesses::all_and_any_errors_cannot_be_masked` | verified | 0.072004355 | 2/2 | `5b98084036b58dc0ca8208cae1441288031e9540373d1c413b7ddc24d61574da` |
| `kernels::kani_harnesses::assess_admission_retains_all_failure_gates` | verified | 0.02710571 | 1/1 | `5b98084036b58dc0ca8208cae1441288031e9540373d1c413b7ddc24d61574da` |
| `kernels::kani_harnesses::audit_admission_retains_integrity_only` | verified | 0.02663587 | 1/1 | `5b98084036b58dc0ca8208cae1441288031e9540373d1c413b7ddc24d61574da` |
| `kernels::kani_harnesses::capture_offsets_and_chunk_pins` | verified | 0.30038258 | 3/3 | `5b98084036b58dc0ca8208cae1441288031e9540373d1c413b7ddc24d61574da` |
| `kernels::kani_harnesses::crossing_span_preserves_each_byte` | verified | 0.95933795 | 2/2 | `5b98084036b58dc0ca8208cae1441288031e9540373d1c413b7ddc24d61574da` |
| `kernels::kani_harnesses::not_preserves_errors` | verified | 0.08885878 | 1/1 | `5b98084036b58dc0ca8208cae1441288031e9540373d1c413b7ddc24d61574da` |
| `kernels::kani_harnesses::report_admission_retains_integrity_and_native_gates` | verified | 0.026634205 | 1/1 | `5b98084036b58dc0ca8208cae1441288031e9540373d1c413b7ddc24d61574da` |
| `promotion::proofs::a_sequence_of_operations_never_changes_an_earlier_basis` | verified | 24.680754 | 3/3 | `76e11f2b729eabd330a42821c58d9546ec07e4f8e3516332b4e5ddb44af5a44e` |
| `promotion::proofs::a_sidecar_needs_a_passing_check_of_a_held_item` | verified | 0.95268863 | 1/1 | `76e11f2b729eabd330a42821c58d9546ec07e4f8e3516332b4e5ddb44af5a44e` |
| `promotion::proofs::admitted_mappings_name_one_contract_per_revision` | verified | 6.813682 | 3/3 | `76e11f2b729eabd330a42821c58d9546ec07e4f8e3516332b4e5ddb44af5a44e` |
| `promotion::proofs::fold_keeps_items_and_adds_only_recorded_evidence` | verified | 35.52863 | 1/1 | `76e11f2b729eabd330a42821c58d9546ec07e4f8e3516332b4e5ddb44af5a44e` |
| `promotion::proofs::fold_refuses_the_stronger_basis` | verified | 1.6125588 | 1/1 | `76e11f2b729eabd330a42821c58d9546ec07e4f8e3516332b4e5ddb44af5a44e` |
| `promotion::proofs::strict_import_needs_its_own_passing_check` | verified | 21.777021 | 2/2 | `76e11f2b729eabd330a42821c58d9546ec07e4f8e3516332b4e5ddb44af5a44e` |
| `promotion::proofs::the_revision_bound_and_the_capacity_refuse` | verified | 2.7987227 | 2/2 | `76e11f2b729eabd330a42821c58d9546ec07e4f8e3516332b4e5ddb44af5a44e` |

## Shared inputs

- `proofs/kani/lib.rs`: `793acdbfb63d755ea9e09863781ec5576e4cbcb86211bae454705277c4efefd8`
- `proofs/kani/Cargo.toml`: `9a62a173b76d48f2ee62652ec82d36999f8c5772014407050d02fdd6dd0e920e`
- `proofs/kani/Cargo.lock`: `801e49320b4966f5c7204457d64d8c19c74b79bb3dda1c9cd8f8c87d41ceb996`
- `proofs/proof-tools.toml`: `600a1c0ff8368c8c432a282bc2942256a1821f962b67237daad3a8908f99d041`
- `critx-wire` 0.4.0 `src/kernel/digest.rs` (attestation and promotion): `9177fd5933bf5cc83a5fe8fff84cafdaf81415e5347b47610070bdebdeee4bbb` from the Foundation `v0.4.0` checkout.

## Lean model and Rust agreement

Lean 4.33.0 checked all 11 theorems in `CertKernels.lean` on x86_64 Linux. The two admission and five ADD theorems depend only on `propext`. The four logical theorems use no axioms. Admission requires integrity in every mode. A logical error dominates any Boolean result. For ADD, failure dominates missing evidence, missing pins or citations preclude a pass and a positive observed or declared stale count fails the check.

[`Conformance.lean`](lean/Conformance.lean) reproduced [the table](lean/cases.tsv) byte for byte. The [agreement test](../tests/lean_agreement.rs) compiles `src/kernels.rs` by path, checks the table digest and compares each expected result with the Rust result. It rejects duplicate inputs, values outside the [finite domains](lean/README.md) and incorrect counts.

On x86_64 Linux with Rust 1.100.1, all 518 cases agreed. The test covered all 48 admission inputs, 121 lists each for `all` and `any`, three negations, nine joins and 216 impact inputs. Both empty lists returned their Boolean identities. All 181 logical inputs containing an error returned an error.

Under `CX-VERIFY-TIE`, the Lean conclusions transfer to Rust only for these gate values, lists of up to four operands, individual negations and findings with counts from zero to two or an absent observation. Row classification, parsing, JSON decoding, SHA-256 hashing, filesystem containment and signature verification lie outside the kernel proofs.

- `proofs/lean/CertKernels.lean`: `75bf1fd65002ee33ae608102727aace80d5729c59f921c0ded3d1e8b7a6f8d29`
- `proofs/lean/Conformance.lean`: `de963a2daddb1a28562191ed23e1d94d6ceca7ae6e1693b397ad60b36715665f`
- `proofs/lean/cases.tsv`: `9f34c20e959b9deff766e625d0c48838491a63ce9a2f6eb8d9128003fd85e0d3`
- `proofs/lean/lean-toolchain`: `302cd63c54178885b89e669f33b38f12f4dd7ae7e5cac537b3203e3768d8fb2b`
- `tests/lean_agreement.rs`: `2f47124b70b0fde7e2e7695d494ae0511b1b4c17d188b74b58a5888dc86d8bb8`

## Source bindings

`tests/proof_digests.rs` compares the recorded SHA-256 digests and cover totals with this checkout. The package omits `proofs/kani`, so the test does not run there. Change a digest only after rerunning the proofs it covers.
