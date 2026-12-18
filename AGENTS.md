# Agent instructions

Follow the shared [workflow contribution policy](https://critx.ai/workflow/contributing/) and [CONTRIBUTING.md](CONTRIBUTING.md).

## Working on this repository

- Preserve deterministic read-only ingestion, exact byte bindings, and the separation between integrity, structural validation, declarations, evidence, and authority. Use the Foundation readers in `critx-wire` and `critx-protocol` and the ReGen format readers. Do not introduce a second interpretation of the protocol.
- Maintain CERT's independent SemVer: document every supported named Workflow release, exercise compatibility before claiming it, and preserve historical artifacts with their matching interpretation rather than translating them to pass current validation.
- Build with the pinned Rust toolchain and lockfile, exercise the affected CLI path and focused behavior tests, and report actual outcomes together with unexercised conditions and counterevidence.
- Keep every change focused and use synthetic examples; never commit or log credentials, personal data, or confidential evidence.
- Place user documentation in `README.md`, `docs/`, and package examples, and keep legal notices beside their sources. CERT owns its pages and artwork in `docs/`. The standalone `critx-regen` publisher supplies the shared shell and glossary.
- Remember that no report, policy match, validator result, formal proof, or build grants certification, Domain Acceptance, or authority to take external action.
- You may build, run local checks, and commit locally without prior approval; obtain the responsible human's review and explicit consent before opening any public issue or pull request.

## Before any public submission

1. Establish a concrete problem after inspecting existing documentation and issues, demonstrating a consumer-visible defect, bounded improvement, or source-supported research question.
2. Confirm that the responsible human understands the affected invariant, use case, supporting evidence, and at least one limitation; accept substantive technical explanations without requesting credentials, identity documents, or sensitive details.
3. Bring in a knowledgeable reviewer when the human cannot evaluate a consequential claim, or narrow the submission to an explicitly bounded question; never present agent confidence as human expertise.
4. Have the responsible human review the exact issue or patch, rationale, and supporting evidence, and obtain explicit authorization for that specific public submission; local preparation never authorizes publication.
5. Disclose meaningful agent assistance, identify the responsible human, and keep uncertainty explicit; never fabricate reproduction output, proof execution, reviewer independence, or acceptance.

Maintainers may close ungrounded, duplicate, bulk-generated, unverifiable, or out-of-scope submissions; respond by improving the evidence rather than evading review with another agent or account.
