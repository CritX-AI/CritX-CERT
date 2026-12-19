+++
title = "Run CERT in CI or over MCP"
description = "Preserve the case check’s status and canonical output in shell scripts. Select an MCP root or inline originals and handle transport limits."
template = "page.html"
slug = "integrate"
nav = "integrate"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "CLI and MCP"
+++

Use the CLI when CI already stages original files. Use MCP for a host that supplies files or bounded byte strings over stdio. A [Rust caller](/cert/library/) can pass its selection and bytes directly to the library.

## Keep the examination when CI stops

1. Configure the job with the expected case key, inventory path and required checks. Keep these choices in the job configuration, outside the delivery. Stage the originals under `delivery/` and use a fresh working directory for each job.
2. Run the [whole-case check](/cert/assurance-cases/#case-check) in a dedicated script. Capture stdout outside `delivery/`. The script must return CERT’s status even if the runner normally stops at the first nonzero exit.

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

PowerShell 7.4 and newer preserve native stdout bytes on redirection. In Windows PowerShell 5.1 and earlier PowerShell 7 releases, let the runner capture the native stream directly or use the library’s canonical encoder. Text redirection can change the bytes.

3. Configure the runner to retain `case-result.json` even on failure. Check that the command ran and the file contains the expected record. Exit `0` means all required rows passed; exit `1` retains a non-passing examination. On `2`, surface the JSON refusal if present. If stderr reports an output failure, discard the capture and check the destination. A missing executable or failed capture is a job error, not evidence about the case.
4. For a test viewer, run the same selection on the same originals with `--format junit`. Check the status before importing the output: a refusal is JSON, not a JUnit document. Keep [canonical JSON](/cert/integration/) for later comparison.

A job that requires test coverage should also [compare discovery with the saved report](/cert/workflows/#ci). A case can cite the exact report without checking every member in it.

## Check a file on disk

1. From the CERT checkout, run a structural check on the release index case. Expect a passing validation of `case.json`. If CERT cannot find the key, check the [inventory](term:inventory) beside the case, not the current directory.

```sh
critx-cert report case.json --input examples/assurance-case/inventory.json --reader critx.assurance-case/2 --format text
```

2. [Assess the same case](/cert/assurance-cases/). Look for `Unknown` completeness even though the file passed the structural check. If the outcomes differ, check that the policy and case came from the same example.

The CLI takes a filesystem path for `--input` but logical keys for the entry, policy and requirements. For records from several stages, supply [one inventory per view](/cert/inputs/).

:::heading level=2 id=case-check-mcp
Check the same case over MCP
:::

1. Set the MCP host’s command to the absolute path of `critx-cert-mcp`. Pass `--root` followed by the absolute path of `examples/assurance-case`. The server waits for the host’s initialize request; it does not print a prompt.
2. Call `critx_cert_capabilities`. Look for `assurance_case_check` and the `critx.assurance-case/2` reader. If the check is absent, check the [server build](/cert/features/).
3. Call `critx_cert_evaluate` with these arguments. The inventory path is relative to the server root. The check selects the `/2` reader.

```json
{
  "operation": "analyze",
  "entry": "case.json",
  "options": {"input": "inventory.json", "assurance_case_check": true}
}
```

4. Inspect the required rows in structured content. Expect a non-passing `critx.examination/1` record, also returned as canonical JSON in text content. The open restart claim is a finding, not a transport error. To trace it, add `"gsn": "G-restart"` to `options`. A local node or link ID adds detail without narrowing the check.
5. For comparison, call `critx_cert_evaluate` with the structural request below. Expect a pass: the case is valid even though the argument is incomplete. If either call returns a refusal instead of an examination, follow its location and `next` action.

```json
{
  "operation": "report",
  "entry": "case.json",
  "options": {"input": "inventory.json", "reader": "critx.assurance-case/2"}
}
```

For inline input, supply `artifacts` with each call. Each item has `path` and exactly one of `content` or `content_base64`. Include the inventory itself. Use Base64 when text handling could change the bytes. A nonempty `artifacts` list supplies the entire selection even on a rooted server. Omit it to use `--root`.

Keep stdout for JSON-RPC frames. A CERT refusal sets `isError` and returns the refusal in `structuredContent`; an unmet obligation leaves `isError` false. If the host receives an invalid-parameters error or `isError` with only text, compare the tool name and `arguments` with `tools/list`.

The server starts silently and exits `0` on orderly end of input. A startup or stream failure exits `2` with a diagnostic on stderr when available. Discard incomplete frames. A session exit code does not describe any examination; check each response against its request ID.

:::heading level=2 id=limits
Check the transport limits
:::

| Transport | Input | Output |
| --- | --- | --- |
| CLI | `limits.examination` | Choose JSON, text or JUnit. |
| MCP with `--root` | Examination limits, subject to [filesystem rules](/cert/getting-started/#files) | Up to 64 MiB |
| Inline MCP | Up to 65,536 files, 4 MiB per file and 64 MiB total | Up to 64 MiB |

Read `limits.examination.json` for the JSON byte, depth, node, string and container limits. A transport limit does not lift a reader’s own bound. The stdio transport also limits each incoming JSON-RPC line to 16 MiB, including the envelope and any Base64 expansion. It discards oversized lines before tool dispatch. Use a rooted request for larger inputs; splitting or reserializing an original changes its binding.

Set `options.format` to `text` or `junit` for a rendered view. Preserve the [canonical record](/cert/integration/) for later comparisons.
