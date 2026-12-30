# Proof runs

Linux x86_64. Tool versions: [proof-tools.toml](proof-tools.toml). Each Kani result applies only to the assertions, input domain and unwinding bound of the named harness. Seconds are the verifier's per-harness times.

From `proofs/kani`, run `mkdir -p .cargo && cp cargo-siblings.toml .cargo/config.toml` first if building from sibling checkouts, then run Kani:

```sh
CARGO_BUILD_BUILD_DIR="${CARGO_TARGET_DIR:-$PWD/target}/kani" cargo --locked --offline kani -j 2 --output-format=terse
```

Kani 0.68.0 verified all 29 harnesses on x86_64 Linux with CBMC 6.11.0 and Rust 1.100.0-nightly (8925ea358, 2026-08-20). The guarded run took 7 min 46 s and peaked at 3.7 GiB. The proof crate compiles the three named source files under `cfg(kani)` with Wire default features disabled. It excludes the frontends and parsers. Kani reported unsupported `caller_location` and foreign function constructs in the compiled dependency closure. Neither caused a verification failure. The nightly build also warned about unstable features and trailing semicolons in macros.

The three ADD harnesses use unwind 1. All eight cover properties were satisfied. The outcome check varies missing and inconsistent evidence, scan completeness, count disagreement and stale-note counts. A positive declared count establishes failure even when the overlay is missing. The range check covers machine-width offsets and lengths, including overflow and an independent digest comparison result. The copy check considers every interior split and every byte of a crossing span in a four-byte stream. Tests exercise full-size chunks and SHA-256 bindings separately.

| Harness | Result | Seconds | Production and harness source SHA-256 |
| --- | --- | ---: | --- |
| `attest::proofs::a_counting_attestation_satisfies_every_part` | verified | 4.292456 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::a_declared_signature_never_counts_where_a_verified_one_is_required` | verified | 1.2066371 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::a_further_attestation_never_unmeets_a_rule` | verified | 63.976448 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::a_met_rule_has_its_number_of_distinct_signers` | verified | 257.4019 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::a_rule_for_no_signer_is_never_met` | verified | 3.97496 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::a_signer_in_a_separated_role_never_counts` | verified | 1.9754219 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::a_tool_never_counts_where_a_person_is_required` | verified | 1.6762838 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::an_authorization_of_another_action_never_counts` | verified | 1.1248822 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::an_expired_or_early_attestation_never_counts` | verified | 1.039824 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::an_unpinned_signer_never_counts` | verified | 1.5131364 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::another_digest_under_the_same_identifier_is_not_covered` | verified | 2.0250916 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::another_result_never_counts_where_the_rule_names_one` | verified | 0.83150095 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::attestations_of_one_signer_never_meet_a_rule_for_two` | verified | 109.1565 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `attest::proofs::one_unmet_rule_leaves_the_plan_unmet` | verified | 12.493472 | `b5920e49b842fc2cddc5fb018d66fd7268413bc32132da478ae368bc01a6b08c` |
| `kernels::kani_harnesses::add_contradictions_dominate_absence` | verified | 0.0958227 | `3f25f20cc69c8e2b60cc6605a4686e98a1a4167c45b01d40201b799421427e5b` |
| `kernels::kani_harnesses::all_and_any_errors_cannot_be_masked` | verified | 0.065758385 | `3f25f20cc69c8e2b60cc6605a4686e98a1a4167c45b01d40201b799421427e5b` |
| `kernels::kani_harnesses::assess_admission_retains_all_failure_gates` | verified | 0.025180517 | `3f25f20cc69c8e2b60cc6605a4686e98a1a4167c45b01d40201b799421427e5b` |
| `kernels::kani_harnesses::audit_admission_retains_integrity_only` | verified | 0.0217467 | `3f25f20cc69c8e2b60cc6605a4686e98a1a4167c45b01d40201b799421427e5b` |
| `kernels::kani_harnesses::capture_offsets_and_chunk_pins` | verified | 0.30911836 | `3f25f20cc69c8e2b60cc6605a4686e98a1a4167c45b01d40201b799421427e5b` |
| `kernels::kani_harnesses::crossing_span_preserves_each_byte` | verified | 1.0210781 | `3f25f20cc69c8e2b60cc6605a4686e98a1a4167c45b01d40201b799421427e5b` |
| `kernels::kani_harnesses::not_preserves_errors` | verified | 0.07863838 | `3f25f20cc69c8e2b60cc6605a4686e98a1a4167c45b01d40201b799421427e5b` |
| `kernels::kani_harnesses::report_admission_retains_integrity_and_native_gates` | verified | 0.0238619 | `3f25f20cc69c8e2b60cc6605a4686e98a1a4167c45b01d40201b799421427e5b` |
| `promotion::proofs::a_sequence_of_operations_never_changes_an_earlier_basis` | verified | 31.959654 | `02c5ea018f7755bd7a2b2433ae5c86cb1bc2b4beeb33585a3cc59a63023edda3` |
| `promotion::proofs::a_sidecar_needs_a_passing_check_of_a_held_item` | verified | 1.3008767 | `02c5ea018f7755bd7a2b2433ae5c86cb1bc2b4beeb33585a3cc59a63023edda3` |
| `promotion::proofs::admitted_mappings_name_one_contract_per_revision` | verified | 8.082601 | `02c5ea018f7755bd7a2b2433ae5c86cb1bc2b4beeb33585a3cc59a63023edda3` |
| `promotion::proofs::fold_keeps_items_and_adds_only_recorded_evidence` | verified | 52.688633 | `02c5ea018f7755bd7a2b2433ae5c86cb1bc2b4beeb33585a3cc59a63023edda3` |
| `promotion::proofs::fold_refuses_the_stronger_basis` | verified | 1.5827122 | `02c5ea018f7755bd7a2b2433ae5c86cb1bc2b4beeb33585a3cc59a63023edda3` |
| `promotion::proofs::strict_import_needs_its_own_passing_check` | verified | 26.844656 | `02c5ea018f7755bd7a2b2433ae5c86cb1bc2b4beeb33585a3cc59a63023edda3` |
| `promotion::proofs::the_revision_bound_and_the_capacity_refuse` | verified | 3.080557 | `02c5ea018f7755bd7a2b2433ae5c86cb1bc2b4beeb33585a3cc59a63023edda3` |

Inputs shared by the harnesses:

- `proofs/kani/lib.rs`: `793acdbfb63d755ea9e09863781ec5576e4cbcb86211bae454705277c4efefd8`
- `proofs/kani/Cargo.toml`: `9a62a173b76d48f2ee62652ec82d36999f8c5772014407050d02fdd6dd0e920e`
- `proofs/kani/Cargo.lock`: `801e49320b4966f5c7204457d64d8c19c74b79bb3dda1c9cd8f8c87d41ceb996`
- `proofs/proof-tools.toml`: `600a1c0ff8368c8c432a282bc2942256a1821f962b67237daad3a8908f99d041`
- `critx-wire` 0.4.0 `src/kernel/digest.rs` (attestation and promotion): `9177fd5933bf5cc83a5fe8fff84cafdaf81415e5347b47610070bdebdeee4bbb` at `1a674f73f234fba2af7e07bf792c46e5b5d8a68c`.

Lean 4.33.0 checked `lean CertKernels.lean` in `proofs/lean` (exit 0). The ADD model characterizes a pass and proves that failure dominates missing evidence and missing pins or citations preclude a pass. A positive observed or declared stale count fails the check, including a positive declaration when the observed count is unavailable. Each of the five axiom reports lists only `propext`. The model has no mechanical agreement check against Rust.

- `proofs/lean/CertKernels.lean`: `cf11174fcb54af2f82ddd2a0713c01d66049deee189276bf8c6cb3a56c08aa5f`
- `proofs/lean/lean-toolchain`: `302cd63c54178885b89e669f33b38f12f4dd7ae7e5cac537b3203e3768d8fb2b`

`tests/proof_digests.rs` compares the recorded SHA-256 digests for files in this checkout. The package omits `proofs/kani`, so the test does not run there. Change a digest only after rerunning the proofs it covers.
