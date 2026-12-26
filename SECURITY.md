# Security policy

CritX CERT examines caller-selected evidence read-only; its default library and CLI inspect explicitly named files and byte streams without launching external producers, model providers, or network requests. The currently supported release line is CERT 0.2.x.

In 0.3.0, the separate CLI command `repeat` starts a producer only with `--allow-exec` and a caller-selected absolute `--tool` path. It runs on copies of verified inputs. Tools can interpret arguments and execute project code with the caller’s host privileges. Use a trusted runner suited to the supplied code. See [Repeat verification steps](https://critx.ai/cert/repeat-verification/).

## Reporting a vulnerability

Submit suspected vulnerabilities privately through [GitHub Security Advisories](https://github.com/CritX-AI/critx-cert/security/advisories/new); keep security findings out of public issues and pull requests.

Include the CERT version and commit revision, the Foundation and ReGen revisions used in the build, your operating system and CPU architecture, the exact command and synthetic inputs that reproduce the issue, the observed versus expected output, and the security impact. Use synthetic fixtures and exclude credentials, personal data, and private filesystem paths.

## Scope of reportable defects

- Any satisfied result returned for modified, missing, or undeclared bytes, or any required `unknown` or `not_checked` obligation reported as satisfied.
- Any filesystem read escaping the selected confined paths, or any write that overwrites an existing file.
- Any process execution, network connection, or provider dispatch triggered by a command documented as read-only.
- Any archive or packet accepted when its members diverge from its bound inventory.

## Security boundaries

CERT reads local files cooperatively: size limits and symlink rejection protect ingestion, while the reader assumes no concurrent hostile writer on the filesystem and provides no operating-system sandbox. A satisfied evaluation reflects only the supplied bytes under the selected policy; certification, Domain Acceptance, and authorization to act remain separate human decisions.

[Foundation](https://critx.ai/foundation) owns shared byte bindings and the lifecycle and review readers. [ReGen](https://github.com/CritX-AI/ReGen) owns report mappings and document rendering. Report an issue here if you cannot determine which repository owns the affected boundary.
