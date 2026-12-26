+++
title = "Trace claims to observations"
description = "Separate byte-integrity checks from claim support, and trace an undeveloped restart obligation through a GSN /2 case."
template = "page.html"
slug = "examine"
nav = "examine"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Trace claims"
assurance = ["critx-cert:G1", "critx-cert:G12", "assurance:DocCert"]
+++

State the exact behavior, operating conditions, and target revision a claim asserts, then identify the discriminating observation that would fail if that behavior broke. Use that observation to select both the originals you request and the CERT purpose you run.

## Separate byte integrity from claim support

| Question to settle | CERT command | What to inspect in the output |
| --- | --- | --- |
| Did the exact transfer files arrive unaltered? | `audit` | `bytes` rows matching length and SHA-256 for every listed key |
| Does a record conform to its typed schema? | `report` | `native` validation row for the caller-selected format version |
| Do caller-chosen policy rules hold on these files? | `assess` | Each criterion row in your bound [`critx-cert-policy/1`](/cert/assessment/) |
| Is the entire GSN `/2` argument closed to evidence? | [`assurance-case-check`](/cert/assurance-cases/#case-check) | Every required obligation, including external modules and unfocused branches |

Always read the underlying assertion or measurement cited by a passing Solution; when a test can pass while the parent claim fails — such as `WarningTlm` returning early in [F Prime Health](/cert/examples/fprime-health/) — record that gap explicitly.

## Worked walkthrough: test an interrupted-build restart claim

`examples/assurance-case/case.json` claims that a release-index builder resumes an interrupted run to produce an identical index. Verifying that claim requires comparing index outputs from interrupted and uninterrupted runs on identical inputs; run the four steps below from the CERT checkout root to see what the bundle actually supplies.

1. Audit the four files listed in `examples/assurance-case/inventory.json`. Expect exit `0` and four `Pass: matched` rows; if any file fails, restore the unmodified original before reading `case.json`:

```sh
critx-cert audit examples/assurance-case/inventory.json --format text
```

2. Validate `case.json` structurally as `critx.assurance-case/2`. Expect exit `0` and a passing `native` row; if CERT refuses with a version mismatch, select the reader matching the original rather than editing `case.json`:

```sh
critx-cert report case.json --input examples/assurance-case/inventory.json --reader critx.assurance-case/2 --format text
```

3. Evaluate `policy.json` against `case.json`. Expect exit `1` (`completeness` is `Unknown`); if CERT exits `2`, confirm `--policy policy.json` passes the logical inventory key rather than a filesystem path:

```sh
critx-cert assess case.json --input examples/assurance-case/inventory.json --policy policy.json --format text
```

4. Trace `G-restart` upward through `S-aspects` to `G-fit` with focused analysis. Expect exit `1` with `unsupported-goal` reason `undeveloped` on `G-restart` alongside unresolved platform references `AG-platform` and `M-platform`:

```sh
critx-cert analyze case.json --input examples/assurance-case/inventory.json --reader critx.assurance-case/2 --gsn G-restart --format text
```

The two bound evidence files (`evidence/index-run.txt` and `evidence/schema-check.txt`) record one clean build and one schema check; neither interrupts or resumes a run. Request outputs from interrupted and clean executions on identical inputs together with the separate platform case, and [record both open obligations against this revision](/cert/assumptions/).
