+++
title = "Choose the originals and the baseline"
description = "Request the right bytes for a timed sample, keep views separate and select an independent population before reading a result."
template = "page.html"
slug = "inputs"
nav = "inputs"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Originals and baseline"
+++

Select the baseline that governed the work, then obtain the bytes used at each stage. A report names what the producer observed. Only an independent selection can identify checks the producer left out.

## Ask for two sets of information

| Question | Choose independently | Obtain as original bytes |
| --- | --- | --- |
| What counts as a fresh sample? | Requirement revision, time base, reset rules, age limit and allowed uncertainty | Frames, decoder, adapter and monitor source, configuration and test vectors |
| What should CI cover? | Target, features, tools, expected binaries and tests | Frozen selection, discovery, run inputs, receipts, raw reports and environment observations |
| What was reviewed? | Required units and independent dispatch bindings | Saved review, annotations, judged source versions, findings and before and after files |
| What changed in transit? | Transfer inventory or its separately retained binding | Delivered files and any packet, original exchange, mapping and [transformation receipt](/cert/transformation-receipts/) |

An independently chosen baseline can travel with the delivery. Compare its digest with the copy or binding you retained separately. If the sender supplies both the test list and the report, matching those files cannot reveal a binary absent from both.

:::heading level=2 id=local-inventory
Work without a transfer inventory
:::

You can bind the originals you hold for repeatable examination. A local [inventory](term:inventory) cannot establish what the sender intended to deliver. Record that limitation and compare the files with any separately retained digests. Never replace a supplied inventory to make a mismatch disappear.

For a case, use [Workflow’s inventory command](https://critx.ai/workflow/assurance-driven-development/#case-commands) on a separate copy. For a report collection, have the packaging step write one entry per selected original, sorted by unique key. For example, the following inventory describes just the release index run log from the checkout:

```json
{
  "format": "critx.inventory/1",
  "entries": [
    {
      "key": "evidence/index-run.txt",
      "byte_len": 67,
      "sha256": "34f11a3ca1640c13622b1fd40ba6436188132e0bf26b3256b20be6f9f75ee31f"
    }
  ]
}
```

Count the raw bytes and use the lowercase SHA-256 without a prefix. Place `inventory.json` at the root of the collection, outside its own entry list. Include both discovery and report files for a [test comparison](/cert/getting-started/#existing-project). If the only record is a log, you can bind it, but you cannot recover missing discovery from it.

## Resolve keys in the right directory

1. Open `examples/assurance-case/inventory.json` in the CERT checkout. Each relative UTF-8 `key` names a file below the inventory directory. The list is flat. A citation in `case.json` does not add another entry.
2. Run the structural reader from the checkout root. Expect `case.json` to pass. If CERT cannot locate it, check the key relative to the inventory directory, not the shell.

```sh
critx-cert report case.json --input examples/assurance-case/inventory.json --reader critx.assurance-case/2 --format text
```

3. Keep the files byte for byte. Reformatting JSON, translating line endings or saving console text over a report changes the binding. For a refusal, check the [file rules](/cert/getting-started/#files) and [input limits](/cert/integrate/#limits).

## Keep each occurrence of a key

The [two-run example](/cert/scenarios/#compare-two-recorded-runs) uses `repo/src/lib.rs` in both the baseline and the attempt. The baseline body is `A`; the attempt body is `B`. Resolving both against the delivery would erase the change.

| View | CLI selection | Bytes it supplies |
| --- | --- | --- |
| Delivery | `--input INVENTORY` | Final files and the selected entry |
| Baseline | `--view baseline:PLAN=INVENTORY` | The version the plan cites |
| Attempt | `--view attempt:RUN=INVENTORY` | The files for that particular run |
| Overwritten input | `--view inputs:RUN=INVENTORY` | Input as it stood before that run overwrote it |

`PLAN` and `RUN` are record keys such as `plan.json` and `run-1.json`. `INVENTORY` is a filesystem path. Repeat only views the examination uses. Missing baseline bytes cannot come from the delivery. Preserve historical formats and use the reader for that version.

For lifecycle validation, a bound external file can still lack a content check. Select a supported reader explicitly with `--native KEY=FORMAT`. See the [command contracts](/cert/reference/) and [unexamined packet contents](/cert/integration/) before counting coverage.
