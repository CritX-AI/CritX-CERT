+++
title = "Verify the examiner"
description = "Run CERT's Cargo feature-matrix test suites, Windows filesystem fixtures, lint baseline checks, and local manual builds."
template = "page.html"
slug = "testing"
nav = "testing"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Assurance and testing"
+++

Select the reader, target and failure mode that matter for your intended use. Compare [CERT’s product case](/cert/product-case/) with the assertions in the relevant tests and the execution records for that build. For example, a proof receipt must not hide a missing JUnit result for the same revision.

## Trace a claim about CERT

| Question | Where to look in the checkout | Limit |
| --- | --- | --- |
| Can a passing proof hide an omitted test? | `docs/requirements.md`, AC-11-4, and the `parity` test comparing an empty and a passing report beside two proof receipts | The fixture exercises those records. It does not show general agreement between a model and compiled code. |
| Can a delivery replace a missing baseline? | AC-04-3 and `tests/acceptance.rs` | The test varies views, native readers and record versions. A trace link alone records no test outcome. |
| Which code did a proof cover? | `proofs/results.md` and `tests/proof_digests.rs` | Match the recorded source digest and read the named Kani harness’s assertions, input domain and unwind bound. A digest check does not rerun the proof. |

Compare the [CritX guidelines](https://critx.ai/guidelines/) with the evidence for your exact build. Match the target, [features](/cert/features/) and revision before reusing a result. In particular, a hosted Windows Server 2025 job is not a native Windows 11 observation. The [system examples](/cert/examples/) describe other software, not qualification of CERT.

## Exercise the selection

From the CERT checkout root with the pinned Foundation and ReGen checkouts in place, run the minimal library test suite first:

```sh
cargo --config ci/cargo-siblings.toml test --locked --no-default-features
```

Repeat the test command with `--features cli`, `--features mcp`, and `--features cli,mcp,archive,review-graph` to cover the native catalog's four selections; CI and the lint check also exercise `--features db-snapshots` and `--features transformation-receipts` individually. `tests/acceptance.rs` covers inventory audits, lifecycle views, review attribution, and recorded attempts using synthetic fixtures that verify CERT's logic without standing in for real-world tool execution.

On Windows, the filesystem tests create a directory junction with `mklink /J`, compress a file with `compact.exe`, launch Windows PowerShell with `-ExecutionPolicy Bypass`, and compile a small C# helper via `Add-Type`. The cloud-file fixture registers a temporary Cloud Files sync root, writes a fully local placeholder, and unregisters the root afterward. When machine policy or the underlying filesystem blocks fixture setup, the test fails loudly rather than silently skipping.

`ci/lint-sites.toml` tracks the shrinking baseline of existing lint sites outside CERT's kernels. Never add a new entry to make a check pass; remove an entry in the commit that fixes its site.

:::heading level=2 id=build-the-manual
Build the manual
:::

Use the standalone `critx-regen` publisher to render the manual from the CERT checkout. It supplies the shared shell and glossary. From the repository root, choose a fresh destination outside the checkout:

```sh
critx-regen --suite-shell --source docs --artifact-root . --offline --output ../cert-manual
critx-regen verify --root ../cert-manual --source docs
```

To include the interactive [product case](/cert/product-case/), supply the ReGen diagram book for the selected `assurance-case.json` with `--case-book FILE` on the render command. The Markdown download stays unchanged.

Open `../cert-manual/index.html`. Follow **Architecture and data flow** to the named readers, then compare **Exact page source** with the corresponding Markdown and SHA-256. For hosted links, repeat the build without `--offline` and choose a new output directory. Resolve `/cert/` against that build’s manual root. Links to Workflow projects and the guidelines remain external in the offline edition. Neither build deploys the site.

:::heading level=2 id=reproduce
Reproduce the example examinations
:::

The [integration chapter](/cert/integrations/) reads continuously in `../cert-manual/integrations/index.html`. Building the manual requires no example server or producer runs. To compare the original examination bytes, use CERT 0.2.0 built with `cli,mcp,review-graph,archive,db-snapshots,transformation-receipts`:

```sh
python3 examples/verify_examples.py --cert /path/to/critx-cert
```

Expect exit `0` from the verifier. It checks the Isolette diagram against the case, compares the assessment and both analyses, and examines five altered transfers in temporary directories. The individual examinations exit `1`. For a digest mismatch, compare the pinned inputs and reader feature list; never replace the recorded result to match a different build.
