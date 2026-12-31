+++
title = "Check GSN cases and sets"
description = "Run CERT's strict read-only GSN /2 case check, evaluate linked multi-case sets, and trace disputed inferences offline."
template = "page.html"
slug = "assurance-cases"
nav = "assurance-cases"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "GSN cases and sets"
assurance = ["critx-cert:G12", "critx-cert:G13", "assurance:AddCert"]
+++

An assurance case structures the argument connecting a top safety or dependability claim to bound supporting evidence. Before evaluating graph closure, compare the case's root goal, subject revision, operating context, and authority boundary against the decision you actually face; a closed graph for another configuration answers a different question.

:::heading level=2 id=case-check
Run the strict single-case gate in CI
:::

`critx-cert assurance-case-check` evaluates one `critx.assurance-case/2` original against a caller-selected [`critx.inventory/1`](term:inventory) completely offline. It takes no `--reader` flag and requires neither a Workflow checkout nor any evidence producer.

For legacy `/1` cases, use `report`, `assess`, or `analyze` with `--reader critx.assurance-case/1`. If `analyze` refuses the case at `/format`, check the selected reader against the original revision. Selecting the wrong revision also prevents credit for case criteria in `assess`.

1. Pass the inventory path to `--input` and the case key relative to the inventory directory (evidence citations inside `case.json` resolve relative to `case.json`'s own directory). From the parent of `delivery/`, run:

```sh
critx-cert assurance-case-check case.json --input delivery/inventory.json --format json
```

2. Inspect the process exit status before parsing stdout, and archive the `critx.examination/1` JSON output on both `0` and `1`:

| Exit | Meaning | Next safe action |
| --- | --- | --- |
| `0` | Graph structure, evidence bindings, claim-point confidence arguments, and completeness all pass. | Inspect the cited originals for domain relevance and sufficiency. |
| `1` | At least one required obligation failed or stayed `Unknown` (such as an undeveloped goal, open challenge, or mismatched file). | Trace the affected claim and request the missing evidence or argument update. |
| `2` | CERT refused the request or could not deliver output (for example, `case.json` itself is missing or malformed). | Follow the refusal's `code`, `pointer`, and `next` fields rather than logging a claim failure. |

3. Check that observed claims (`claim_kind: "observed"`) cite observed execution evidence rather than `design_record` files alone, and verify that `authority_boundary` claims neither domain acceptance nor external authority. Use `--format text` for terminal triage, `--format junit` for CI test viewers, or invoke the identical check [over MCP](/cert/integrate/#case-check-mcp) or [in Rust](/cert/library/#case-check-rust).

### Verify linked arguments across repositories (`critx.assurance-set/1`)

An Away Goal or Module inside a single case references support maintained in another case; `assurance-case-check` treats external dependencies as unresolved in single-case mode even if another JSON file sits nearby. Bind a `critx.assurance-set/1` descriptor together with every member `/2` case and cited evidence file in one inventory instead:

```sh
critx-cert verify set.json --input delivery/inventory.json --reader critx.assurance-set/1 --format json
```

CERT checks reachability from `root` without cycles, verifies every member case's SHA-256 digest and local evidence bindings, and requires each referenced case to be complete in full before crediting an imported goal. See the [set descriptor contract](/cert/reference/#assurance-set).

:::heading level=3 id=add-argument
Check the challenge count in an ADD handoff
:::

1. From the CERT checkout, examine the [ADD handoff](/cert/reference/#add-bundle). Expect exit `0`, a passing `add-assurance-argument` row and zero unresolved challenges. On exit `1`, compare the declared count with open GSN challenges, defeats of the main argument and non-approving critic verdicts. For a set, count each member once. On exit `2`, correct the indicated bundle or inventory error.

   ```sh
   critx-cert analyze bundle.json --input examples/add-bundle/inventory.json --reader critx.add-bundle/2 --format text
   ```

2. Trace the root goal against the same inventory. Expect exit `0`, context `C1`, assumption `A1` and a passing `completeness` row. On exit `1`, inspect unsupported goals and restore missing evidence. The Solution path `../checks/boundary.txt` starts in the case directory. On exit `2`, check the case key relative to the inventory and the focus ID.

   ```sh
   critx-cert assurance-case-check argument/case.json --input examples/add-bundle/inventory.json --gsn G1 --format text
   ```

3. Inspect the objection that a test at 79 alone cannot distinguish the two comparisons. Expect exit `0` with `L4` defeated and `L5` defeating it. The check at 80 supplies the distinction. On exit `1`, inspect the challenge rows and the bound evidence for `Sn1` before accepting a zero count. On exit `2`, verify the relationship ID and reader against the original case.

   ```sh
   critx-cert analyze argument/case.json --input examples/add-bundle/inventory.json --reader critx.assurance-case/2 --gsn L4 --format text
   ```

### Separate authoring drafts from receiving gates

During active development, authors run `critx-workflow assurance-case-inspect case.json` to validate syntax, local file digests, and diagram projection feasibility on an incomplete draft (which exits `0` while goals remain open). Receivers and release gates run `critx-cert assurance-case-check` on the sealed inventory so open goals, unresolved challenges, or missing external modules exit `1`.

## Evaluate custom policy criteria with `assess`

When you need separate obligation rows for validity, structure, bindings, and completeness — or when checking `/1` cases — evaluate a bound `critx-cert-policy/1` file with `assess`. Both `policies/assurance-case-assessment.json` and `examples/assurance-case/policy.json` declare four independent criteria:

| Policy criterion | What CERT verifies |
| --- | --- |
| `case-valid` (`artifact_valid`) | `case.json` matches its inventory SHA-256 digest and passes native schema validation for the selected version. |
| `structure` (`assurance_case_structure`) | Unique node and link IDs, legal GSN edge types, acyclic support, and `false` authority-boundary flags. |
| `evidence-binding` (`assurance_case_evidence_binding`) | Every Solution `evidence` original and every `/2` Context citation matches its recorded byte length and SHA-256 digest. |
| `completeness` (`assurance_case_completeness`) | Evidence bindings hold, every main-argument Goal reaches bound Solutions, counter-goals are developed, and no challenge remains open. |

Run `assess` from the CERT checkout root against the shipped release-index fixture:

```sh
critx-cert assess case.json --input examples/assurance-case/inventory.json --policy policy.json --format text
```

```text
case-valid [case.json] Pass: artifact_valid : artifact digest and native validation passed
completeness [case.json] Unknown: assurance_case_completeness : a Goal is undeveloped, defeated or not supported down to bound Solutions, or a challenge is open
evidence-binding [case.json] Pass: assurance_case_evidence_binding : every Solution's file is sealed with its stated SHA-256
structure [case.json] Pass: assurance_case_structure : no structural defect in the case
```

## Focus and trace a disputed inference (`--gsn`)

Passing `--gsn ID` attaches a bidirectional dependency trace to `options.gsn` without dropping any required obligation row from the examination.

1. Focus the whole-case gate on `G-restart` in the release-index fixture. Expect exit `1`: `G-restart` is undeveloped, and `AG-platform` / `M-platform` remain unresolved external references:

```sh
critx-cert assurance-case-check case.json --input examples/assurance-case/inventory.json --gsn G-restart --format text
```

2. Trace `G-behaviour` or individual support link `L-9` under `analyze` to compare `Sn-schema` (schema conformance) against `Sn-run` on `L-10` (index generation). Expect exit `1` on both calls because `G-restart` remains open elsewhere in the graph:

```sh
critx-cert analyze case.json --input examples/assurance-case/inventory.json --reader critx.assurance-case/2 --gsn G-behaviour --format text
critx-cert analyze case.json --input examples/assurance-case/inventory.json --reader critx.assurance-case/2 --gsn L-9 --format json
```

3. On a multi-case set, prefix the target with its owning `case.id` (`CASE:ID`):

```sh
critx-cert analyze set.json --input inventory.json --reader critx.assurance-set/1 --gsn sensor:G1 --format json
```

:::details summary="Reading options.gsn in canonical JSON, MCP, and Rust"
Over MCP, pass `"gsn": "sensor:G1"` inside `options` to `critx_cert_evaluate`; in Rust, set `Selection::gsn` to `Some("sensor:G1".parse()?)`. In the returned `critx.examination/1` JSON, start at `options.gsn.items[selector]`: follow `dependencies` down toward Solutions and counterarguments, and `affected` up toward `root` (nearest first, each ID visited once). Note that `challenges` edges point **from** the counter-goal or defeating solution **to** the disputed node or link; inspect `challenge_status` (`open`, `defeating`, or `defeated`) alongside `structural_support` and `claim_point.confidence`.
:::
