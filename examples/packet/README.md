# Packet example

This directory contains a synthetic packet, a verdict attestation occurrence (`verdict.json`), the assurance plan (`plan.json`), operator pins (`pins.json`), and a flat `inventory.json` manifest (it does not include saved review occurrences or `--packet-review` targets). Run `analyze` from the CERT checkout root to inspect what the supplied verdict attestation supports against the plan digest and carrier:

```sh
critx-cert analyze packet.json --input examples/packet/inventory.json --reader critx-wire.packet/1 --carrier verdict.json=critx-wire.attestation/1 --pins pins.json --as-of 1794909600000 --packet-plan-sha256 d29b715b5e2606e10561004f4d5bc19c1a1711297e06231eaac46fbbe918d19a
```

Expect exit `1`. A packet rule can remain unsupported even when every byte binding in `inventory.json` matches. Here the `critic-verdict` rule passes, but the command selects a reader only for `verdict.json`. The other five required `carrier-content` checks remain `not_checked`.
