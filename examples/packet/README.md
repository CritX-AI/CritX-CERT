# Packet example

This synthetic fixture exercises CritX CERT 0.3.0 (Ares⁻¹) against CritX Foundation 0.4.0 wire contracts (`critx-wire.packet/1`, `critx-wire.attestation/1`, and `critx.inventory/1`). The directory bundles a packet (`packet.json`), a verdict attestation occurrence (`verdict.json`), an assurance plan (`plan.json`), operator pins (`pins.json`), and a flat `inventory.json` manifest without saved review occurrences or `--packet-review` targets.

With `critx-cert` installed from crates.io (`cargo install critx-cert --locked --features cli`), run `analyze` from the CERT checkout root to examine what the verdict attestation supports against the caller-selected plan digest and carrier reader:

```sh
critx-cert analyze packet.json --input examples/packet/inventory.json --reader critx-wire.packet/1 --carrier verdict.json=critx-wire.attestation/1 --pins pins.json --as-of 1794909600000 --packet-plan-sha256 d29b715b5e2606e10561004f4d5bc19c1a1711297e06231eaac46fbbe918d19a
```

Expect exit `1`. Matching every byte binding in `inventory.json` does not close every packet obligation: here all six `occurrence` checks, `critic-verdict`, and `carrier-content` for `verdict.json` pass, while the other five required `carrier-content` checks stay `not_checked` because no independent reader was selected for them.
