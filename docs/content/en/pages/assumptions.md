+++
title = "State boundaries and open gaps"
description = "Report only what bound evidence establishes, separate counterevidence from missing observations, and keep technical findings distinct from release authority."
template = "page.html"
slug = "assumptions"
nav = "assumptions"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Boundaries and open gaps"
assurance = ["critx-cert:A1", "critx-cert:C1", "critx-cert:G1"]
+++

State the narrowest technical conclusion the bound originals actually support (`CX-DOC-CLAIMS`). Cite the governing requirement, target configuration, revision digest, and canonical [`critx.examination/1`](/cert/integration/) record, then state the environmental or operational assumptions connecting that check to the intended system.

Keep observed contradictions distinct from absent evidence. A failed assertion is counterevidence on its tested inputs; a skipped or omitted suite leaves its outcome `Unknown`. When an engineering team supplies a subsequent run, retain the earlier examination alongside the new revision rather than overwriting historical findings.

## Worked example: bound a spacecraft handover finding

In [Time Out of Orbit](/cert/examples/satellite/), the host C suite verifies replay failover while the orbital incident occurred on flight hardware at eclipse entry.

1. Cite the verified software behavior and exact originals: identify the `monitor.c` and adapter digests, the synthetic sequence-3 failover vector in `test_monitor.c`, and the canonical `critx.examination/1` SHA-256 covering the delivery inventory.
2. Separate the plausible cause from flight proof: note that `test_replay_failover_recovery` constructs sequence 3 rather than replaying orbital acquisition 4102, and that `dma_model.py` demonstrates a possible descriptor race without inspecting the flight driver's ISR schedule.
3. Specify the discriminating target observations required before uplink: request time-correlated flight-driver descriptor and acquisition traces with reboot epochs and clock-skew bounds, together with a closed-loop 500 ms hold trial on the flight configuration.

## Keep human accountability separate from technical checks

CERT evaluates byte bindings, schemas, policies, and GSN graph rules. A SHA-256 match identifies exact bytes without authenticating who authored them, and an empty error array never proves that every required binary or target ran unless compared against an independent selection (`XPopulation`).

Accountable engineers and domain owners retain [Domain Acceptance](term:domain-acceptance) and [release authorization](term:release-authorization) (`AoU-5`). Passing examinations describe only the examined bytes; no CERT exit code certifies a product, deploys infrastructure, or authorizes publication.

## Assumptions of use (`AoU-1` through `AoU-6`)

CERT operates under the six [CritX guidelines](https://critx.ai/guidelines/) assumptions of use:

- **Trusted host and pinned offline builds (`AoU-1`, `AoU-3`).** Run CERT on a trusted OS, account, filesystem, and pinned Rust toolchain over a stable handoff directory.
- **Enrolled runners and single writer (`AoU-2`, `AoU-4`).** Distributed observations examined by CERT come from explicitly enrolled runners, and one writer modifies a working tree at a time so originals do not mutate mid-read.
- **Controlled publication and bounded untrusted data (`AoU-5`, `AoU-6`).** Outgoing releases require explicit owner acknowledgment beyond passing checks; all examined records are parsed as bounded, fail-closed data (`CX-RUST-REFUSE`, `CX-RUST-BOUNDS`) that can never select an executable, install a reader, or weaken caller-chosen policy.
