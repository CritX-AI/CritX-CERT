# Proof runs

Linux x86_64. Tool versions: [proof-tools.toml](proof-tools.toml). Each Kani result applies only to the assertions, input domain and unwinding bound of the named harness. Seconds are the verifier's per-harness times.

From `proofs/kani`, run `mkdir -p .cargo && cp cargo-siblings.toml .cargo/config.toml` first if building from sibling checkouts, then run Kani:

```sh
CARGO_BUILD_BUILD_DIR="${CARGO_TARGET_DIR:-$PWD/target}/kani" cargo kani -j 2 --output-format=terse
```

26 verified, 0 failed. Total 7 min 41 s, peak 3.3 GiB.

| Harness | Result | Seconds | Production and harness source SHA-256 |
| --- | --- | ---: | --- |
| `attest::proofs::a_counting_attestation_satisfies_every_part` | verified | 3.6063638 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::a_declared_signature_never_counts_where_a_verified_one_is_required` | verified | 1.1409825 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::a_further_attestation_never_unmeets_a_rule` | verified | 65.75332 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::a_met_rule_has_its_number_of_distinct_signers` | verified | 228.47397 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::a_rule_for_no_signer_is_never_met` | verified | 3.853955 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::a_signer_in_a_separated_role_never_counts` | verified | 1.8917236 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::a_tool_never_counts_where_a_person_is_required` | verified | 1.6057234 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::an_authorization_of_another_action_never_counts` | verified | 1.1747091 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::an_expired_or_early_attestation_never_counts` | verified | 1.1678541 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::an_unpinned_signer_never_counts` | verified | 1.591285 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::another_digest_under_the_same_identifier_is_not_covered` | verified | 1.6270875 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::another_result_never_counts_where_the_rule_names_one` | verified | 0.99179465 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::attestations_of_one_signer_never_meet_a_rule_for_two` | verified | 131.75414 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::one_unmet_rule_leaves_the_plan_unmet` | verified | 12.777667 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `kernels::kani_harnesses::all_and_any_errors_cannot_be_masked` | verified | 0.060794983 | `6492ed60aafb8dcd29a4ab10aaf2547769b6f35e94d8e551053ae04c6c90b82a` |
| `kernels::kani_harnesses::assess_admission_retains_all_failure_gates` | verified | 0.0228714 | `6492ed60aafb8dcd29a4ab10aaf2547769b6f35e94d8e551053ae04c6c90b82a` |
| `kernels::kani_harnesses::audit_admission_retains_integrity_only` | verified | 0.022817267 | `6492ed60aafb8dcd29a4ab10aaf2547769b6f35e94d8e551053ae04c6c90b82a` |
| `kernels::kani_harnesses::not_preserves_errors` | verified | 0.07639431 | `6492ed60aafb8dcd29a4ab10aaf2547769b6f35e94d8e551053ae04c6c90b82a` |
| `kernels::kani_harnesses::report_admission_retains_integrity_and_native_gates` | verified | 0.023045681 | `6492ed60aafb8dcd29a4ab10aaf2547769b6f35e94d8e551053ae04c6c90b82a` |
| `promotion::proofs::a_sequence_of_operations_never_changes_an_earlier_basis` | verified | 34.880787 | `02c5ea018f7755bd7a2b2433ae5c86cb1bc2b4beeb33585a3cc59a63023edda3` |
| `promotion::proofs::a_sidecar_needs_a_passing_check_of_a_held_item` | verified | 1.5339808 | `02c5ea018f7755bd7a2b2433ae5c86cb1bc2b4beeb33585a3cc59a63023edda3` |
| `promotion::proofs::admitted_mappings_name_one_contract_per_revision` | verified | 8.263314 | `02c5ea018f7755bd7a2b2433ae5c86cb1bc2b4beeb33585a3cc59a63023edda3` |
| `promotion::proofs::fold_keeps_items_and_adds_only_recorded_evidence` | verified | 51.090942 | `02c5ea018f7755bd7a2b2433ae5c86cb1bc2b4beeb33585a3cc59a63023edda3` |
| `promotion::proofs::fold_refuses_the_stronger_basis` | verified | 1.688002 | `02c5ea018f7755bd7a2b2433ae5c86cb1bc2b4beeb33585a3cc59a63023edda3` |
| `promotion::proofs::strict_import_needs_its_own_passing_check` | verified | 31.24317 | `02c5ea018f7755bd7a2b2433ae5c86cb1bc2b4beeb33585a3cc59a63023edda3` |
| `promotion::proofs::the_revision_bound_and_the_capacity_refuse` | verified | 3.1552358 | `02c5ea018f7755bd7a2b2433ae5c86cb1bc2b4beeb33585a3cc59a63023edda3` |

Inputs shared by the harnesses:

- `proofs/kani/lib.rs`: `793acdbfb63d755ea9e09863781ec5576e4cbcb86211bae454705277c4efefd8`
- `proofs/kani/Cargo.toml`: `11310c24d216f39a07ffff2ce664d58a60196abcbb169d0fca16eefd30f75ada`
- `proofs/kani/Cargo.lock`: `9dc0ae561b02005fc4e39d5371d3dc1a4d03652091fc51d4bfed98d59a336937`
- `proofs/proof-tools.toml`: `600a1c0ff8368c8c432a282bc2942256a1821f962b67237daad3a8908f99d041`
- `critx-wire` 0.3.0 `src/kernel/digest.rs` (attestation and promotion): `9177fd5933bf5cc83a5fe8fff84cafdaf81415e5347b47610070bdebdeee4bbb` at `53f6449f84d812f6216c180079c96ef2f23a71d3`.

Lean: from `proofs/lean`, `lean CertKernels.lean` succeeded (exit 0; wall time 2.657 s). No Rust agreement result follows from this build.

- `proofs/lean/CertKernels.lean`: `9aad8276f53c9b985cfbfc83e48d8cd12a12c5bd93e890e92c5da1efc601ce79`
- `proofs/lean/lean-toolchain`: `302cd63c54178885b89e669f33b38f12f4dd7ae7e5cac537b3203e3768d8fb2b`

`tests/proof_digests.rs` compares the recorded SHA-256 digests for files in this checkout. The package omits `proofs/kani`, so the test does not run there. Change a digest only after rerunning the proofs it covers.
