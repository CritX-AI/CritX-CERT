# CERT 0.3.0 release notes

CritX CERT 0.3.0 examines caller-selected evidence without re-executing external producers across seven read-only commands: `audit` compares byte lengths and SHA-256 digests, `report` checks native record structure, `assess` evaluates a bound policy or preset, `analyze` exposes gaps in a saved review, assurance case, packet, or recorded outcome, `validate` verifies cross-record lifecycle relationships, `verify` compares a target against stated evidence, and `test` accounts for expected test members in a recorded run. Every command emits a canonical `critx.examination/1` JSON record; `--format text` and `--format junit` render views of that record together with its digest.

## Repository graph evidence

CERT uses the Foundation 0.4.0 readers for ADD v2. It resolves the observed graph with a separately bound architectural overlay, checks each source against its inventory and gate pins and counts distinct requirement targets. A stale target annotation or a changed source outside a cited range defeats freshness. The examiner verifies chunked captures offline and preserves missing evidence as unknown.

## Report readers and presets

- **SARIF 2.1.0:** Extracts findings and source locations. The `no-error-findings` preset requires explicit completion evidence for every selected subject, because an empty findings list alone never proves that the scanner actually inspected a file.
- **JUnit XML and `cargo-nextest`:** Reads case outcomes and, under `required-tests-passed`, joins binary and test names against bound discovery. A missing test leaves its outcome `Unknown` and fails its coverage row; a failure followed by a passing retry on unchanged inputs remains `divergent`.
- **ReGen mappings:** Evaluates a caller-selected mapping over JSON, JSON Lines, TOML, or YAML. Under `lint-ratchet`, a single Clippy diagnostic can report multiple primary spans, and any baseline entry outside the completed target and feature selection remains unexamined.
- **`critx.run/1` comparisons:** Compares two distinct recorded attempts across their selected inputs, allowlisted environment constraints, and outputs. Select `exact-bytes` to catch formatting differences or `member-outcomes` to compare parsed test outcomes for `junit` and `nextest-junit` run outputs, while other selected outputs (including scan outputs) still compare by exact byte bindings; CERT never reruns either attempt.

## Evidence boundaries and test scope

The [command walkthroughs](content/en/pages/scenarios.md) rely on synthetic fixtures that exercise the documented dialects, presets, and review actions rather than every producer in the wild or every possible Cargo feature combination. The native test catalog covers the minimal library, `cli`, `mcp`, and `cli,mcp,archive,review-graph`; CI exercises `db-snapshots` and `transformation-receipts` individually, and the lint check covers all six configurations. See the [requirements record](requirements.md) for the criteria cited by each test and the exact scope each test checks. Optional readers inspect supplied exports rather than live databases or re-executed transformations, and archive comparisons require independently supplied expected bindings (an intact archive never proves that a restore succeeded).

An `independent-review` pass depends on both the caller's dispatch pins and the dispatch host's journal. Anyone able to write the host's state directory can alter checkout-local credit; in an attached session, local state can withhold credit but cannot manufacture it without the attached journal, and neither journal authenticates the actor. A saved review records an actor's judgment, and a bound proof receipt identifies only the model and inputs it cites; neither proves reviewer independence or full-program correctness.

The proof fixture illustrates this boundary concretely: sampled agreement with a passing formal model never proves agreement with compiled Rust code. Likewise, when `assess` sees two passing proof receipts beside a JUnit report that omits a required test, that test's outcome stays `Unknown`, its coverage fails, and the overall criterion fails until a report records the test's actual pass. No CERT result authenticates a producer, accepts delivery, certifies a system, or authorizes release.
