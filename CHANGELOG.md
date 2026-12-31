# Changelog

## 0.3.0

- Read CTest dashboard XML, Cppcheck XML, Clang-Tidy diagnostics and CBMC or Kani results through ReGen 2.2.0 without a mapping file.
- Examine `critx.verification-recipe/1` offline. The CLI can also repeat selected steps on isolated copies with `--allow-exec` and caller-bound tools.
- Reject MCP input frames above 8 MiB before decoding. Bound the assurance case and its cited files and examine the full case before publication.

- Replace exact package-version locking in `critx.run/1` reader checks with contract-based reader compatibility (`contract_version: "1"`, `compatible_reader_series: ["0.2", "0.3"]`), accepting both `0.2.x` and `0.3.x` run records (with optional `+features` build tags) while failing closed on incompatible series or mismatched builds.
- Publish explicit `version`, `contract_version`, `compatible_reader_series`, and `supported_formats` fields in `critx-cert-capabilities/1` across library, CLI, and MCP frontends.
- Check `critx.add-bundle/2` with Foundation 0.4.0. CERT recomputes trace coverage and note freshness from the observed graph and architectural overlay, checks graph-impact evidence and verifies cited byte ranges against direct originals or reconstructed captures.
- Examine `critx.assurance-set/1` linked GSN `/2` sets, `critx.test-discovery/1` discovery inventories, Open Test Reporting XML (`otr@1`), CycloneDX 1.6 SBOMs (`cyclonedx@1.6`), `critx.trace-plan/1` requirement traces, `critx.coverage-report/1` coverage inventories, and ReGen `/2` workload reviews offline against `critx.inventory/1`.

## 0.2.0

- Build CERT from the pinned Foundation and ReGen sources without Workflow. New examinations name `critx-protocol` as the review reader. This changes their canonical bytes and digests, not the saved review format.
- Check ReGen 2.1 measurements, measurement sets and element traces with their `/2` readers. Receipt examinations retain the database wrapper and list requested dimensions missing from the supplied report.
- Compare each original file against its `critx.inventory/1` binding across the library, CLI, and MCP server; `audit`, `report`, `assess`, `analyze`, `validate`, `verify`, and `test` all return canonical `critx.examination/1` records.
- Parse SARIF 2.1.0, JUnit XML, and `cargo-nextest` reports alongside bound discovery, or apply caller-selected ReGen mappings over JSON, JSON Lines, YAML, and TOML. Built-in presets check scan completion, lint baselines, and required tests against the declared population.
- Compare distinct run records either by exact bytes or by member outcomes; a passing retry on unchanged inputs leaves the earlier failure visible as divergent.
- Validate lifecycle relationships across caller-selected views, and inspect saved reviews for attributed judgments, verified edits against before-and-after originals, and unresolved findings.
- Check delegated independent reviews with `analyze --independent --requirements KEY` against each required judgment's retained run, answer, and caller-selected dispatch. With dispatch pins, supply the host decision's full `--examined-review` and `--requirements-binding` (and optionally `--snapshot-binding` to pin the inventory), passing every witnessed admission/receipt pair in a single invocation (or ordered arrays on MCP) with no repeated admission or receipt digest. Each pass records the verdict, judging origin, observed provider/model, and witnessing receipt; extra dispatches witnessing the same unit produce non-required `independent-witness` rows. CERT attributes human judgments in the examined input without treating them as dispatches, keeps separate turns as `another_run` even when their run body is missing, and never allows a pass to close an open finding.
- Cite the saved review and judged revision on packet review rows even when another packet item remains unreviewed, and emit advisory rows when a review supplies incomplete or unusable support; neither row kind establishes route independence.
- Expose saved-review finding unit and cited remark IDs as dedicated fields alongside the recorded disposition.
- Report foundation limit refusals with the exhausted budget in `pointer` and, when known, the input location in `node_pointer`; include both member and inventory identifiers on bound inventory row errors, and preserve the parser's line and byte column on packet syntax errors.
- Keep the MCP root and rejected arguments out of startup diagnostics. Both programs support `--help` and `--version` and report failed output delivery on stderr with exit `2`. Text examinations distinguish optional rows and escape embedded line breaks and terminal controls.

See the [release notes](docs/release.md) for optional readers and the exact scope boundaries of these checks.
