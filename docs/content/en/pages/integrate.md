+++
title = "Automate CI and MCP"
description = "Preserve CERT exit codes and canonical JSON bytes in CI pipelines, and run rooted or inline examinations over the MCP stdio server."
template = "page.html"
slug = "integrate"
nav = "integrate"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "CI and MCP"
assurance = ["critx-cert:G5", "critx-cert:G13", "critx-cert:G18", "assurance:AddCert", "assurance:RecipeExamine"]
+++

A CI job that captures only the final exit code loses the distinction between an omitted result and a refused request. Keep the canonical JSON alongside the exact delivery and reader selection.

```sh
critx-cert verify verification.json --reader critx.verification-recipe/1 --input delivery/inventory.json --format json > recorded.json
```

The same offline examination is available through [Rust](/cert/library/) and MCP. To compare a fresh result, run [`critx-cert repeat`](/cert/repeat-verification/) in a separate CLI job with caller-selected tools and retain its output separately. The MCP operation list excludes execution.

## Preserve canonical JSON and exit codes in CI scripts

1. Pin the expected case key, inventory path, discovery manifest, and reader flags inside your CI workflow definition rather than reading them from an untrusted script inside the delivery (`AoU-6`). Stage incoming files into a clean `delivery/` directory per job.
2. Run [`assurance-case-check`](/cert/assurance-cases/#case-check) while capturing stdout outside `delivery/` and preserving CERT's nonzero exit code past shell `errexit` settings:

### POSIX shell

```sh
status=0
critx-cert assurance-case-check case.json --input delivery/inventory.json --format json > case-result.json || status=$?
exit "$status"
```

### PowerShell 7.4 or newer

```powershell
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
critx-cert assurance-case-check case.json --input delivery/inventory.json --format json > case-result.json
exit $LASTEXITCODE
```

Use PowerShell 7.4+ for `>` stdout redirection on Windows; Windows PowerShell 5.1 and PowerShell 7.0–7.3 transcode redirected text and alter canonical SHA-256 digests.

3. Archive `case-result.json` as a build artifact on both exit `0` (all required obligations passed) and exit `1` (examination completed with unmet or unknown rows). On exit `2`, inspect stderr: if a write or flush error occurred, discard `case-result.json` (`CX-DOC-DIAG-EXIT`); otherwise retain the JSON refusal record and repair the invocation.
4. When a CI dashboard expects JUnit XML, run a second presentation pass with `--format junit` on the same staged originals after checking that exit status is `0` or `1` (refusals on exit `2` always emit JSON) and keep `case-result.json` as the canonical evidence record. Pair the case gate with [discovery-backed test reconciliation](/cert/workflows/#ci) (`critx.test-discovery/1`), generated `critx-cert-policy/1` checks, `critx.workload-review/2` verification, or a full `critx.add-bundle/1` handoff gate as your pipeline advances along the [stepwise adoption path](/cert/workflows/#stepwise-adoption).

## Gate generated policies, test discovery, and ADD bundles offline

A single CI stage can chain CERT's offline readers as a repository matures from standalone report checks to full Assurance-Driven Design handoffs. Compare each retained policy or discovery SHA-256 before running the examiner:

```sh
critx-cert audit delivery/inventory.json --format json > audit-result.json
critx-cert test suite.xml --input delivery/inventory.json --reader junit --discovery discovery.json --format json > test-result.json
critx-cert assess --input delivery/inventory.json --policy policy.json --format json > policy-result.json
critx-cert verify review.json --input delivery/inventory.json --reader critx.workload-review/2 --format json > workload-result.json
critx-cert verify add-bundle.json --input delivery/inventory.json --reader critx.add-bundle/1 --format json > bundle-result.json
```

Feed the resulting `critx.examination/1` and `critx.test-discovery/1` JSON files back into `critx-workflow repo-graph` or `critx-workflow add status` during authoring when engineers want obligation pass, unknown, and fail counts summarized beside requirement-to-test trace edges.

:::heading level=2 id=case-check-mcp
Run the same examination over MCP (`critx-cert-mcp`)
:::

1. Configure your MCP client to spawn the absolute path to `critx-cert-mcp` with `--root` set to the absolute path of `examples/assurance-case`. The stdio server emits zero startup banners on stdout and waits for JSON-RPC initialization (`CX-DOC-DIAG-LOG`).
2. Call `critx_cert_capabilities` and confirm that `assurance_case_check` is enabled and `critx.assurance-case/2` appears under `purposes.analyze`; if an optional reader is absent, check your [compiled crate features](/cert/features/).
3. Call `critx_cert_evaluate` with the whole-case gate parameters (`input` resolves relative to `--root`):

```json
{
  "operation": "analyze",
  "entry": "case.json",
  "options": {"input": "inventory.json", "assurance_case_check": true}
}
```

4. Read `structuredContent` (and canonical JSON `content[0].text`): expect `isError: false` with a non-passing `critx.examination/1` record because `G-restart` is undeveloped; an unmet obligation is a valid examination result rather than a tool error. Add `"gsn": "G-restart"` inside `options` to attach the focus trace without dropping any obligations.
5. Compare structural validation alone by calling `report`: expect `isError: false` and all required rows passing. When CERT refuses a malformed request, `critx_cert_evaluate` sets `isError: true` and places the structured refusal (including `code`, `pointer`, and `next`) in `structuredContent` (`CX-DOC-AGENTS`):

```json
{
  "operation": "report",
  "entry": "case.json",
  "options": {"input": "inventory.json", "reader": "critx.assurance-case/2"}
}
```

For rootless or in-memory agent sandboxes, pass a non-empty `artifacts` array on `critx_cert_evaluate` (each item containing `path` and either UTF-8 `content` or binary `content_base64`, including `inventory.json` itself). A non-empty `artifacts` list supplies the entire closed input set and never falls through to `--root`.

:::heading level=2 id=limits
Check transport and parser bounds
:::

| Interface | Input budget | Output ceiling |
| --- | --- | --- |
| CLI (`critx-cert`) | `limits.examination` per purpose and reader | Canonical JSON, text, or JUnit on stdout |
| Rooted MCP (`--root`) | `limits.examination` subject to [confined file rules](/cert/getting-started/#files) | 64 MiB per response |
| Inline MCP (`artifacts`) | Up to 65,536 entries, 4 MiB per file, 64 MiB aggregate | 64 MiB per response |

Inspect `limits.examination.json` in `capabilities` for the parser budgets. The MCP server closes the stream as soon as one JSON-RPC frame exceeds 8 MiB, even if the sender never writes a newline. Count encoded bytes, including Base64 overhead, before the newline. Use `--root` for larger deliveries so the request contains only the selection.
