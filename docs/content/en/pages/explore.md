+++
title = "Inspect catalog artifacts"
description = "Browse and download the exact SHA-256-bound schemas, assurance cases, wire packets, compliance fixtures, and saved CERT examinations referenced across this manual."
template = "page.html"
slug = "explore"
nav = "explore"
parent_url = "/cert/"
parent_title = "CERT"
crumb = "Catalog artifacts"
assurance = ["critx-cert:G12", "assurance:DocCert"]
+++

Select any cataloged artifact below to inspect its repository path, SHA-256 digest, and stated assurance boundary. Choose **Explore every field** to navigate JSON pointers cited by obligation rows, or **Download exact source** when comparing raw bytes; copying formatted text from a browser alters whitespace and invalidates digest checks.

Trace the [Isolette alarm case](/cert/examples/isolette/) from root goal `G1` to its `nextest` and Kani solutions, compare baseline and revised ReqIF occurrences inside the [Eclipse S-CORE wire packet](/cert/examples/score-delivery/), or inspect the CycloneDX 1.6 SBOM, Open Test Reporting XML, and ReGen `critx.workload-review/2` fixtures exercised in [Examine reports, SBOMs, and runs](/cert/scenarios/).

:::artifacts family=cert
:::

## Verify a downloaded catalog original locally

1. From the CERT repository root, audit `examples/assurance-case/inventory.json` to confirm byte integrity across the release-index fixture, then run `assess` or [`assurance-case-check`](/cert/assurance-cases/#case-check) to inspect how `G-restart` and external module references keep completeness `Unknown` (exit `1`):

```sh
critx-cert audit examples/assurance-case/inventory.json --format text
critx-cert assurance-case-check case.json --input examples/assurance-case/inventory.json --gsn G-restart --format text
```
