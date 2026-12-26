# CERT requirements

Each design decision (DD) groups the acceptance criteria (AC) cited by CERT tests. The identifiers are stable and need not be consecutive. Acceptance names the Cargo test target and function.

`V2` requires examples. A passing test covers the stated case. `ci/check_trace.py` compares these rows with `Verifies:` comments and criterion identifiers in test names. A criterion with no local test is marked “Not traced in this repository”.

### DD-02 — Reviews of original bytes

| ID | Shall | Acceptance | Strength |
| --- | --- | --- | --- |
| AC-02-2 | A resolution citing a fix shall be checked against before and after originals for the same logical path. Delivery cannot stand in for the baseline. | `critx-cert::acceptance::ac02_2_originals_support_resolution` checks the endpoints; `critx-cert::parity::ac02_2_analyze_resolution_from_git_originals` examines originals taken from `git show` output; it does not run the documented shell recipe. | ![](ranks/v2.svg) `V2` |
| AC-02-3 | The examiner shall compare the review to separately selected requirements, report omitted units and give attribution only for current judgments, not for rendering a passage. | `critx-cert::parity::ac02_3_published_requirements_expose_omitted_and_stale_judgements` examines Workflow's published requirements; CERT does not derive them. `critx-cert::acceptance::ac02_3_4_independent_denominator_and_attribution` distinguishes current attribution from independent credit. | ![](ranks/v2.svg) `V2` |
| AC-02-4 | Independent credit shall bind a judgment to its own admitted dispatch and answer. A separate turn by the same actor earns no credit. Another origin's blocking finding stays open, including when it cites only a deferred finding. With a selected dispatch, the examined review and the requirements shall be those bound by the dispatch host's decision; a supplied inventory row that differs, or a missing binding, is refused. | `critx-cert::acceptance::ac02_4_analyze_packaged_review_in_either_order` checks both publication orders; `critx-cert::acceptance::ac02_4_missing_run_does_not_hide_a_different_turn` and `critx-cert::acceptance::ac02_4_claim_and_wrong_dispatch_do_not_earn_credit` exercise denials. `critx-cert::acceptance::ac02_3_4_independent_denominator_and_attribution` checks unpinned attribution. `critx-cert::parity::decision_bindings_refuse_changes_to_the_examination_input` checks the decision against a re-inventoried package. CERT does not inspect the dispatch journal or authenticate the actor. | ![](ranks/v2.svg) `V2` |

### DD-04 — Original bytes and selected views

| ID | Shall | Acceptance | Strength |
| --- | --- | --- | --- |
| AC-04-2 | Auditing a flat inventory shall report bodies by key without opening unselected packet references. | `critx-cert::acceptance::ac04_2_ac11_2_inventory_is_flat` checks a missing key, a changed body and 254 matches including `docs/Review notes.md`. | ![](ranks/v2.svg) `V2` |
| AC-04-3 | Validation shall distinguish baseline, judged attempt and delivery at the same logical path, refuse missing or mismatched originals, and withhold credit for the wrong required native kind. | `critx-cert::acceptance::ac04_3_views_and_selected_native` checks the foundation validator through CERT with separate views, a wrong native reader and an unsupported record revision. | ![](ranks/v2.svg) `V2` |

### DD-11 — Audit and assessment coverage

| ID | Shall | Acceptance | Strength |
| --- | --- | --- | --- |
| AC-11-2 | Audit shall report missing, mismatched and matching bodies together against the caller-selected inventory. | `critx-cert::acceptance::ac04_2_ac11_2_inventory_is_flat` checks individual outcomes on one inventory. | ![](ranks/v2.svg) `V2` |
| AC-11-4 | A passing model with sampled agreement shall not establish V5 Rust agreement. Passing proof rows shall not replace a required test on the same target. | `critx-cert::parity::report_cases::ac11_4_v5_model_and_duplicate_proof_outputs_do_not_establish_test_credit` compares an empty and a passing JUnit report beside the same two passing proof receipts. | ![](ranks/v2.svg) `V2` |
| AC-11-5 | A failure and a passing retry on unchanged inputs shall remain divergent. A pass after a source fix shall support only the changed inputs. | `critx-cert::acceptance::ac11_5_all_attempts_on_their_inputs` compares recorded attempts, not a re-execution. | ![](ranks/v2.svg) `V2` |

### DD-13 — Assurance-Driven Design handoffs

| ID | Shall | Acceptance | Strength |
| --- | --- | --- | --- |
| AC-13-1 | CERT shall check a canonical `critx.add-bundle/1` against every delivery and relative infrastructure inventory entry, verify lock pins and reconcile GSN challenges and critic verdicts. It shall check `critx.repo-graph/1` file-backed nodes and evaluated annotations against inventoried originals and any `critx.repo-graph-forge/1` annotations, then count distinct requirement targets of valid `implements_requirement` and `verifies_requirement` edges. It shall withhold completion for missing, deferred or unmet gates, unsupported claims, absent challenge evidence, non-approving critics or open blocking remarks and refuse authority claims. | `critx-cert::add_bundle::seven_required_checks_and_explicit_native_reader` and `critx-cert::add_bundle::cli_and_inline_mcp_match_the_library` exercise the interfaces. `critx-cert::add_bundle::refuses_noncanonical_contracts_and_authority` and `critx-cert::add_bundle::every_delivery_and_relative_infrastructure_member_is_checked` test admission and delivery. `critx-cert::add_bundle::changed_source_or_forged_target_defeats_freshness`, `critx-cert::add_bundle::embedded_notes_and_file_nodes_need_current_originals`, `critx-cert::add_bundle::distinct_requirement_targets_defeat_inflated_counts` and `critx-cert::add_bundle::trace_rejects_phantom_self_loop_and_wrong_kind_edges` test graph evidence. `critx-cert::add_bundle::hidden_open_challenge_and_substituted_solution_fail_in_cases_and_sets`, `critx-cert::add_bundle::passing_gates_need_a_bounded_claim_and_a_real_challenge`, `critx-cert::add_bundle::critic_objections_and_main_argument_defeats_add_up`, `critx-cert::add_bundle::blocking_remarks_need_protocol_closure` and `critx-cert::add_bundle::gate_status_review_and_pin_checks_are_independent` test the argument and gates. | ![](ranks/v2.svg) `V2` |

### DD-14 — Bounded verification evidence and execution

| ID | Shall | Acceptance | Strength |
| --- | --- | --- | --- |
| AC-14-1 | The MCP transport shall reject a frame exceeding 8 MiB before decoding, even without a newline. | `critx-cert::mcp::oversized_unterminated_request_fails_closed` checks the server exit and diagnostic. | ![](ranks/v2.svg) `V2` |
| AC-14-2 | Built-in CTest, Clang-Tidy, Cppcheck, CBMC and Kani readers shall retain scope, omissions, locations and mapping faults and withhold credit for incomplete results. | `critx-cert::tool_reports::verification_mappers_preserve_scope_locations_and_unverified_properties` checks the report and preset paths. | ![](ranks/v2.svg) `V2` |
| AC-14-3 | Explicit offline examination shall bind inputs and recorded outputs without invoking producers. An outer inventory shall bind both the recipe and its input inventory. Missing subjects, incomplete runs, unresolved properties, forbidden proof assumptions and V5 claims without a proved agreement shall withhold credit. | `critx-cert::verification::explicit_recipe_requires_originals_and_closed_results`, `critx-cert::verification::outer_inventory_binds_the_packaged_recipe`, `critx-cert::verification::property_coverage_and_formal_challenges`, `critx-cert::verification::static_analysis_needs_positive_completion`, `critx-cert::verification::explicit_lint_context_matches_only_bound_primary_sites`, `critx-cert::verification::v4_enforces_forbidden_assumptions_without_mechanical_tie`, `critx-cert::verification::v5_requires_separate_proved_agreement_on_matching_inputs` and `critx-cert::verification::offline_cli_and_mcp_share_recipe_results` cover these bounds. | ![](ranks/v2.svg) `V2` |
| AC-14-4 | Only the CLI shall repeat steps with explicit execution consent and caller-bound tools on verified copies. An outer inventory shall bind the recipe before tool selection. Replay shall distinguish tool pin mismatches from incomplete execution. Parity shall require fresh, bounded observations, unchanged inputs and matching semantic outcomes. | `critx-cert::verification::outer_inventory_binds_the_packaged_recipe`, `critx-cert::verification::repeat_requires_opt_in_verified_inventory_and_explicit_tools`, `critx-cert::verification::repeat_compares_fresh_rows_and_rechecks_inputs`, `critx-cert::verification::repeat_distinguishes_tool_pin_from_exit_status`, `critx-cert::verification::repeat_rejects_stale_outputs_timeouts_and_stream_overflow` and `critx-cert::verification::repeat_preflights_every_selected_step_before_execution` exercise Unix processes. | ![](ranks/v2.svg) `V2` |

**Verification strength:** ![](ranks/v2.svg) `V2` — Example-tested.
