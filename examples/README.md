# Examine a recorded delivery

An incubator alarm can clear too early even when every unit test passes. Start with the [Isolette case](isolette-assurance/case.json) to see which claims the corrected Rust records support. CERT examines supplied bytes without running producers or deciding clinical fitness.

## Read the walkthrough and reproduce its findings

The [CERT manual](../docs/content/en/pages/integrations.md) includes the alarm argument and exchange in one chapter. [Build the manual offline](../docs/content/en/pages/testing.md#build-the-manual) and open `integrations/index.html`. The [system stories](../docs/content/en/pages/examples.md) use the [Workflow example projects](https://critx.ai/workflow/examples/).

To compare the recorded examinations with fresh CLI output, use CERT 0.3.0 built with `cli,mcp,review-graph,archive,db-snapshots,transformation-receipts`. From the checkout root:

```sh
python3 examples/verify_examples.py --cert /path/to/critx-cert
```

Expect the verifier to exit `0`. The case analysis, assessment, packet analysis and five altered transfers each exit `1` because a required obligation did not pass. The [ReGen 2.1 measurement and trace checks](../docs/content/en/pages/transformation-receipts.md) exit `0` for both directions in both editions. The script compares the original input and output bindings and the reported counts with the walkthrough. The `/2` products do not identify the producer build. If a digest differs, check the original files and the reader features recorded in the JSON before comparing results.

## Verify an ADD handoff

The [alarm bundle](add-bundle/bundle.json) binds a [repository graph](add-bundle/repo-graph.json) and an [architectural overlay](add-bundle/overlay.json). One requirement has an implementation and a verification link. The overlay binds the threshold note to the source file and cites the last line of the boundary check.

```sh
critx-cert verify bundle.json --reader critx.add-bundle/2 --input examples/add-bundle/inventory.json --format json
```

Expect seven passing rows and a passing citation at offset 40 with length 8. The verifier also changes the threshold comparison and updates the inventory and gate evidence. The graph still refers to the previous source, so freshness fails while the trace counts remain unchanged.

## Check frame timing across a restart

Run the following examples from the CERT checkout root. The image files contain inert synthetic build markers. The samples and traces illustrate the contracts without making a claim about a physical scanner.

The [simulation campaign](target-measurement/target-measurement.json) binds a build, a restart stimulus and [six frames](target-measurement/frames.csv). The frame clock steps back by 4 µs after frame 3. Clock skew ranges from −3.50 to 0.50 µs, which CERT records as integers −350 and 50 at scale 100. Frame 4 reaches the inclusive age limit of 2,000 µs.

```sh
critx-cert verify target-measurement.json --reader critx.target-measurement/1 --input examples/target-measurement/inventory.json --format text
critx-cert verify target-required.json --reader critx.target-measurement/1 --input examples/target-measurement/inventory.json --format text
```

The first command exits `0`. The [second declaration](target-measurement/target-required.json) requires an embedded target for the same software-in-the-loop (SIL) data. Both channels still pass. The required `measurement-environment` row stays `Unknown`, so the second command exits `1`.

## Detect a changed fault latch under instrumentation

The [equivalence declaration](instrumentation-equivalence/instrumentation-equivalence.json) pairs release and coverage builds of the scanner gate. Both traces cover [six stimuli](instrumentation-equivalence/stimuli.jsonl) in order. The coverage build records events in a ring buffer. The observed maxima are 15 µs for release, 19 µs for coverage and 4 µs of overhead on a single stimulus.

```sh
critx-cert verify instrumentation-equivalence.json --reader critx.instrumentation-equivalence/1 --input examples/instrumentation-equivalence/inventory.json --format text
critx-cert verify probe-effect.json --reader critx.instrumentation-equivalence/1 --input examples/instrumentation-equivalence/inventory.json --format text
```

The first command exits `0`. Compare line 5 of [coverage.jsonl](instrumentation-equivalence/coverage.jsonl) and [probe-effect.jsonl](instrumentation-equivalence/probe-effect.jsonl). Both reject the frame. Only the original keeps the abort latched. The second command reports `behavioral_divergence:wrong-epoch` and exits `1` even though both builds meet the deadline.

## Isolette: medical, Rust

```sh
critx-cert assess case.json --reader critx.assurance-case/2 --input examples/isolette-assurance/inventory.json --policy policy.json
critx-cert analyze case.json --reader critx.assurance-case/2 --input examples/isolette-assurance/inventory.json
```

The receiver's [policy](isolette-assurance/policy.json) separates structural validity, evidence binding and completeness. Compare the [assessment](isolette-assurance/assess.json) with the [unsupported goals](isolette-assurance/analyze.json) and [record digests](isolette-assurance/sha256.json). A [counterexample](isolette-assurance/evidence/counterexample.txt) concerns the earlier edition only. The [evidence](isolette-assurance/evidence) includes the corrected software records used in the [Workflow example](https://critx.ai/workflow/examples/isolette/). The two subject lists agree on the Rust sources and requirements; only the proof subject also lists the toolchain file.

[INSPECTA provenance](isolette-assurance/provenance.json) identifies references, not bundled model files. See the [BSD-3-Clause notice](isolette-assurance/NOTICE) and [FAA Requirements Engineering Management Handbook, Appendix A](https://www.faa.gov/sites/faa.gov/files/aircraft/air_cert/design_approvals/air_software/AR-08-32.pdf). The example paraphrases the requirements and makes no conformity or implementation-equivalence claim.

G5 assumes valid sensing, mode selection and delivery of the alarm; G6 assumes clinically adequate thresholds and response times. The [walkthrough](../docs/content/en/pages/integrations.md) explains who must validate each assumption. Both remain undeveloped goals in the original case, so G1 lacks support.

## S-CORE: local exchange illustration

The receiver checks a change to missing-key lookup before deciding whether to integrate it. Compare `SUP_DEFAULT` in the [delta](score-exchange/delivery/delta.json) with the [packet examination](score-exchange/examination.json). This local exercise provides no signature authentication, organizational handoff, Eclipse endorsement, ISO 26262 conformity or ASIL claim.

```sh
critx-cert analyze packet.json --input examples/score-exchange/inventory.json --reader critx-wire.packet/1 --carrier declaration.json=critx-wire.attestation/1 --pins pins.json --as-of 1797076800000 --packet-plan-sha256 d0c29ede0909294b7213c7e13c320548936f7e98453bf9c5335dd9cf0d0ab1df
```

The [inventory](score-exchange/inventory.json) seals the supplied files for `critx-cert audit` and gives `analyze` its closed file set; `analyze packet.json` checks every member against the occurrence digests in `packet.json`. The command selects the SHA-256 of the receiver's [wire assurance plan](score-exchange/policy.json), never a digest read from the packet. Its [pins](score-exchange/pins.json) name a packaging tool. Neither receiver file is a packet member. The [supplier inventory](score-exchange/supplier.json) matches the [supplier record in Workflow](https://critx.ai/workflow/examples/records/score-delivery/supplier.json.txt). The wire packet adds a plan copy and a synthetic, unsigned packaging declaration to its 43 files. That declaration addresses the delivery, not a human integration decision. CERT checks the bindings of the measurement and check records without repeating the transformations or evaluating another application's interpretation.

The [five fixtures](score-exchange/attacks/index.json) replace named bytes in temporary copies, or omit a file for `null`. The script seals what arrived, preserves the receiver's selections and compares every resulting examination digest. The stale declaration cites the previous delivery even though its own packet binding is current. The script fragment replaces a test receipt as inert text: CERT finds a digest mismatch, not malicious intent. A receiver must separately protect its original expectations against wholesale substitution.

See the [Eclipse S-CORE provenance](score-exchange/provenance.json) and the Apache-2.0 licenses and notices for [score](score-exchange/excerpt/score/NOTICE) and [persistency](score-exchange/excerpt/persistency/NOTICE). The supplier adapts two feature requirements and adds `SUP_DEFAULT`. The upstream `ASIL_B` field describes those two entries only.

## Minimal examples

[assurance-case](assurance-case/case.json) and [packet](packet/README.md) remain small synthetic inputs for unit tests, integration tests and command reference examples. Use them to isolate a reader or policy criterion.
