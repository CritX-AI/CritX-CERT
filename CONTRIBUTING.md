# Contributing

CritX CERT follows the shared [workflow contribution policy](https://critx.ai/workflow/contributing/), which governs issues, patches, research questions, evidence standards, licensing, and responsible agent assistance.

Before opening an issue or pull request, isolate the concrete defect or bounded improvement, inspect existing documentation and prior work, reproduce the affected behavior, and explain your change's mechanism, evidence, and limits. Keep each submission focused on one coherent change. A responsible human must understand and review all agent-assisted work; see [AGENTS.md](AGENTS.md) for the agent-specific rules.

Keep all tracked and fixture paths within 100 UTF-16 code units (`python3 ci/lint-sites.py --paths-only`) so checkouts stay below Windows' classic 260-character path limit.

## Checking first-use documentation

Whenever you modify `README.md` or the first-run build examples, clone the Foundation and ReGen revisions pinned in `README.md` and run `py ci/first-use.py` on Windows or `python3 ci/first-use.py` on Linux and macOS. The harness executes the build and audit commands in your native shell and checks their exact output against the documented pages.

`ci/first-use.py` compares both revisions documented in `README.md` and `docs/content/en/pages/getting-started.md` against your local Git checkouts without running the clone commands; if a sibling is unpacked from a source archive without `.git` metadata, the script notes that the revision could not be compared. It also executes "Find a test missing from a report" in a temporary directory and checks both the printed output and the expected exit code 1.

CI authenticates with `github.token` by default; set `CRITX_SIBLING_READ_TOKEN` when a sibling repository requires private read access.

## Reporting vulnerabilities

Report suspected security issues privately through [GitHub Security Advisories](https://github.com/CritX-AI/critx-cert/security/advisories/new) instead of public issues or pull requests. The [security policy](SECURITY.md) lists the supported release line and required reproduction details; keep credentials, personal data, and confidential artifacts out of all public reports.
