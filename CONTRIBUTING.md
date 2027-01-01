# Contributing

CritX CERT follows the shared [workflow contribution policy](https://critx.ai/workflow/contributing/), which governs issues, patches, research questions, evidence standards, licensing, and responsible agent assistance.

Before opening an issue or pull request, isolate the concrete defect or bounded improvement, inspect existing documentation and prior work, reproduce the affected behavior, and explain your change's mechanism, evidence, and limits. Keep each submission focused on one coherent change. A responsible human must understand and review all agent-assisted work; see [AGENTS.md](AGENTS.md) for the agent-specific rules.

Keep all tracked and fixture paths within 100 UTF-16 code units (`python3 ci/lint-sites.py --paths-only`) so checkouts stay below Windows' classic 260-character path limit.

## Checking first-use documentation

After changing `README.md` or the first-run examples in `docs/content/en/pages/getting-started.md`, run `py ci/first-use.py` on Windows or `python3 ci/first-use.py` on Linux and macOS. The harness builds the CLI and MCP server from the locked crates.io dependencies in your native shell and compares the audit output with both pages.

The harness also runs "Find a test missing from a report" in a temporary directory and checks the printed output and expected exit code 1.

## Reporting vulnerabilities

Report suspected security issues privately through [GitHub Security Advisories](https://github.com/CritX-AI/CritX-CERT/security/advisories/new) instead of public issues or pull requests. The [security policy](SECURITY.md) lists the supported release line and required reproduction details; keep credentials, personal data, and confidential artifacts out of all public reports.
