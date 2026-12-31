# Examine a recorded delivery

This directory holds offline evidence bundles for CritX CERT 0.3.0 (Ares⁻¹), spanning CritX Foundation 0.4.0 inventories and Assurance-Driven Design handoffs, target-measurement and instrumentation-equivalence traces, Dialectical GSN `/2` cases, ReGen 2.2.0 transformation receipts, and wire-packet exchanges. CERT examines the supplied bytes against caller-selected expectations without invoking upstream producers (`CX-ADD-SEPARATION`), granting domain acceptance (`CX-ADD-BUNDLE-GATE`), or authorizing external publication (`AoU-5` in CritX Guidelines 1.3.0).

## Read the walkthrough and reproduce its findings

The [CERT manual](../docs/content/en/pages/integrations.md) pairs the Isolette assurance argument and the S-CORE exchange in one chapter; follow [Verification and formal bounds](../docs/content/en/pages/testing.md) to build the manual offline and open `integrations/index.html`. The [system stories](../docs/content/en/pages/examples.md) trace deliveries produced by the [CritX Workflow 0.2.0 example projects](https://critx.ai/workflow/examples/).

Install the full-featured published CLI from crates.io, then compare the recorded examinations with fresh output from the repository root (or pass `--cert /path/to/critx-cert` to test a locally built binary):

```sh
cargo install critx-cert --locked --features cli,mcp,archive,review-graph,db-snapshots,transformation-receipts
python3 examples/verify_examples.py --cert "$(command -v critx-cert)"
```

Expect the verifier script to exit `0`. The case analysis, policy assessment, packet analysis, and five altered transfer variants each exit `1` because a required obligation remains unmet, while the [ReGen 2.2.0 measurement and trace checks](../docs/content/en/pages/transformation-receipts.md) exit `0` in both directions and editions. The verifier compares the original input and output bindings and reported counts with the walkthrough; because `/2` products do not identify the producer build, check the original files and the reader features recorded in JSON if a digest differs. Teams regenerating upstream transformations or workflow records separately can install ReGen 2.2.0 (`cargo install regen-cli --locked` or `ghcr.io/critx-ai/regen:v2.2.0`) and CritX Workflow 0.2.0 (`cargo install critx-workflow critx-runners --locked`), while CERT verifies these bundles standalone.

## Verify an ADD handoff

The [alarm bundle](add-bundle/bundle.json) binds a Foundation 0.4.0 [repository graph](add-bundle/repo-graph.json) (`critx.repo-graph/2`) and an [architectural overlay](add-bundle/overlay.json) (`critx.repo-graph-overlay/1`). One requirement carries both an implementation link and a verification link, and the overlay attaches a threshold note to the source file citing the last line of the boundary check.

```sh
critx-cert verify bundle.json --reader critx.add-bundle/2 --input examples/add-bundle/inventory.json --format json
```

Expect seven passing rows and a passing citation at byte offset 40 with length 8. `examples/verify_examples.py` then modifies the threshold comparison and refreshes both the inventory and the direct gate pin; because the observed graph still cites the earlier source bytes, freshness fails while the trace counts stay unchanged.

## Check frame timing across a restart

Run the following examples from the CERT checkout root. The image files carry inert synthetic build markers, so the samples and traces demonstrate the observation contracts without making any claim about a physical scanner.

The [simulation campaign](target-measurement/target-measurement.json) binds a build, a restart stimulus, and [six frames](target-measurement/frames.csv). After frame 3, the frame clock steps back by 4 µs; clock skew spans −3.50 to 0.50 µs — recorded as integers −350 and 50 at scale 100 — and frame 4 reaches the inclusive age limit of 2,000 µs.

```sh
critx-cert verify target-measurement.json --reader critx.target-measurement/1 --input examples/target-measurement/inventory.json --format text
critx-cert verify target-required.json --reader critx.target-measurement/1 --input examples/target-measurement/inventory.json --format text
```

The first command exits `0`. The [second declaration](target-measurement/target-required.json) requires an embedded target over the same software-in-the-loop (SIL) recording; both channel budgets still pass, while the required `measurement-environment` obligation stays `Unknown` and produces exit `1`.

## Detect a changed fault latch under instrumentation

The [equivalence declaration](instrumentation-equivalence/instrumentation-equivalence.json) pairs release and coverage builds of the scanner gate across [six ordered stimuli](instrumentation-equivalence/stimuli.jsonl), with the coverage build logging events into a ring buffer. Observed maxima reach 15 µs for the release build, 19 µs for the coverage build, and 4 µs of probe overhead on a single stimulus.

```sh
critx-cert verify instrumentation-equivalence.json --reader critx.instrumentation-equivalence/1 --input examples/instrumentation-equivalence/inventory.json --format text
critx-cert verify probe-effect.json --reader critx.instrumentation-equivalence/1 --input examples/instrumentation-equivalence/inventory.json --format text
```

The first command exits `0`. Comparing line 5 of [coverage.jsonl](instrumentation-equivalence/coverage.jsonl) with [probe-effect.jsonl](instrumentation-equivalence/probe-effect.jsonl) shows that both builds reject the frame, yet only the original keeps the abort latched; consequently, the second command reports `behavioral_divergence:wrong-epoch` and exits `1` even though both builds meet the timing budget.

## Isolette: medical, Rust

This example examines the [Isolette case](isolette-assurance/case.json) for a corrected Rust incubator thermostat verifying upper-endpoint alarm hysteresis — where an active alarm must remain asserted when temperature returns to the upper limit rather than clearing prematurely — alongside its Kani proof, nextest suite, and Clippy records.

```sh
critx-cert assess case.json --reader critx.assurance-case/2 --input examples/isolette-assurance/inventory.json --policy policy.json
critx-cert analyze case.json --reader critx.assurance-case/2 --input examples/isolette-assurance/inventory.json
```

The receiver's [policy](isolette-assurance/policy.json) evaluates structural validity, evidence binding, and completeness as distinct obligations; compare the saved [assessment](isolette-assurance/assess.json) with the [unsupported goals](isolette-assurance/analyze.json) and [record digests](isolette-assurance/sha256.json). The [counterexample](isolette-assurance/evidence/counterexample.txt) documents the earlier defect only, while [evidence/](isolette-assurance/evidence) holds the corrected software records from the [Workflow example](https://critx.ai/workflow/examples/isolette/). Both subject lists agree on the Rust sources and requirements, and the proof subject additionally pins the toolchain file.

[INSPECTA provenance](isolette-assurance/provenance.json) identifies upstream references rather than bundled model files; see the [BSD-3-Clause notice](isolette-assurance/NOTICE) and the [FAA Requirements Engineering Management Handbook, Appendix A](https://www.faa.gov/sites/faa.gov/files/aircraft/air_cert/design_approvals/air_software/AR-08-32.pdf). The example paraphrases those requirements and makes no conformity or implementation-equivalence claim.

Goal `G5` assumes valid sensing, mode selection, and alarm delivery to the caregiver, and `G6` assumes clinically adequate thresholds and response times. Both remain undeveloped in the original case — keeping root goal `G1` unsupported — and the [walkthrough](../docs/content/en/pages/integrations.md) identifies who must validate each assumption.

## S-CORE: local exchange illustration

The receiver evaluates a change to missing-key lookup before deciding whether to integrate it; compare `SUP_DEFAULT` in the [delta](score-exchange/delivery/delta.json) with the saved [packet examination](score-exchange/examination.json). This local exercise provides no cryptographic signature authentication, organizational handoff, Eclipse endorsement, ISO 26262 conformity, or ASIL claim.

```sh
critx-cert analyze packet.json --input examples/score-exchange/inventory.json --reader critx-wire.packet/1 --carrier declaration.json=critx-wire.attestation/1 --pins pins.json --as-of 1797076800000 --packet-plan-sha256 d0c29ede0909294b7213c7e13c320548936f7e98453bf9c5335dd9cf0d0ab1df
```

The [inventory](score-exchange/inventory.json) seals the supplied files for `critx-cert audit` and defines the closed file set for `analyze`, which verifies every member against the occurrence digests in `packet.json`. The command passes the SHA-256 of the receiver's own [wire assurance plan](score-exchange/policy.json) rather than a digest read from the packet, together with receiver [pins](score-exchange/pins.json) naming a packaging tool; neither receiver file is a packet member. The [supplier inventory](score-exchange/supplier.json) matches the [Workflow supplier record](https://critx.ai/workflow/examples/records/score-delivery/supplier.json.txt), and the wire packet adds a plan copy and a synthetic, unsigned packaging declaration to its 43 files. That declaration addresses packaging integrity rather than a human integration decision, and CERT checks the bindings of the measurement and check records without re-running transformations or evaluating another tool's interpretation.

The [five altered transfer fixtures](score-exchange/attacks/index.json) substitute named bytes in temporary copies or omit a file for `null`. `examples/verify_examples.py` seals each altered transfer, keeps the receiver's selections fixed, and compares every resulting examination digest. The stale declaration cites the earlier delivery even while its own packet binding matches, and the script fragment replaces a test receipt as inert text so CERT reports a digest mismatch rather than intent; a receiver must separately protect its own expectations against wholesale substitution.

See the [Eclipse S-CORE provenance](score-exchange/provenance.json) and the Apache-2.0 licenses and notices for [score](score-exchange/excerpt/score/NOTICE) and [persistency](score-exchange/excerpt/persistency/NOTICE). The supplier adapts two feature requirements and adds `SUP_DEFAULT`; the upstream `ASIL_B` field applies to those two entries only.

## Minimal examples

[assurance-case](assurance-case/case.json) and [packet](packet/README.md) provide small synthetic fixtures for unit tests, integration tests, and command-reference checks when isolating a single reader or policy criterion.
