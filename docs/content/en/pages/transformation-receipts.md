+++
title = "Check transformation records"
description = "Verify a saved ReGen transformation receipt against its original manifest, invocation, and artifact bytes without rerunning the build."
template = "page.html"
slug = "transformation-receipts"
nav = "transformation-receipts"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Transformation receipts"
+++

Choose the check according to the records you hold. `report` checks the structure and consistency of supplied measurements and traces. With a native assurance receipt, the original manifest, invocation and mapped files, `verify` also checks the receipt’s bindings. Neither operation repeats the conversion.

## Read measurements and traces

Select the reader for the original version. Compare the measured population and denominator with your required scope, then follow individual values through the trace. For example, from the CERT checkout root, check the return leg of the [S-CORE exchange](/cert/integrations/#score) with the standard CLI:

```sh
critx-cert report examples/score-exchange/delivery/after/receive-metrics.json --reader regen.transformation-metrics/2
critx-cert report examples/score-exchange/delivery/after/receive-trace.json --reader regen.element-trace/2
```

Expect exit `0` and a passing `native` row for each file. The return measurement reports 104 of 308 typed values carried. Its `coverage.typed_values` metric says `checked_by: producer`; the adapter supplied the count without an independent oracle. Check the metric ID, `basis`, `scope`, `checked_by` and denominator before using an array position in an `assess` policy. A share over zero is `not_applicable`.

For one element, follow `steps[].links` from its source index to the target. A link records carriage; `same` lists the comparisons that held. A carried value can change. Inspect `ends` for the 204 excluded typed values. The reported `ended` total of 214 also includes ten spelling units. Check `listing.mode` before treating the listing as complete; a sampled trace can group links into bundles.

Use `regen.transformation-metrics-set/2` for a set. CERT checks the selected `/2` schema, internal references and counts, including the digests of inline member records. A set lists at most 256 members and 32 inline records. A trace fits in 4 MiB. Lower caller limits still apply. CERT does not recompute the measurements, check external artifacts or authenticate the issuer.

Run identity, backing format records and retained record size belong to the run. Timing is a separate `regen.timing/1` product. Keep earlier originals with their matching reader.

## Read an existing receipt

[Build CERT with the receipt reader](/cert/features/), then run `verify` against your transformation input record:

```sh
critx-cert verify KEY --input INVENTORY --reader critx-cert-transformation-input/1
```

Here `INVENTORY` is the path to a `critx.inventory/1` file and `KEY` is the inventory key of the transformation input record, which identifies the receipt, original build manifest, and original invocation by native artifact ID. Include both the transformation input record and every original file it maps inside the same inventory.

Supply at most 255 mapped originals of up to 8 MiB each. The input record may occupy up to 1 MiB; the entire selection, including that record, must fit in 64 MiB. Keep each original byte sequence, including whitespace. ReGen checks the declared common contract by ID, version and digest. The database snapshot codec still requires `common:1`.

Inspect `options.verified_report`. Its `binding` identifies the original receipt. For `regen.assurance/1`, read the assurance record at `report`. For `regen.db.verification/1`, read it at `report.assurance`; `report` retains the wrapper, including its cases and losses.

A passing `receipt` row means the supplied bindings matched and the run reported `completed`. Exit `0` can still accompany a failed comparison. Check `missing_dimensions` for omitted requests, then read each verdict under `provider.dimensions` and `host.byte_comparisons` in the assurance record. Only `pass` is a pass. An empty omission list says nothing about those verdicts. CERT neither reruns the producer nor opens a database.
