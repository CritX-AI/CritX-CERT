# CritX CERT 0.3.0

Copyright © 2026 Jan Toennemann <jt@critx.ai>

The licensor and sole copyright owner of the first-party work is Jan Toennemann <jt@critx.ai>.

The first-party code is licensed under the [Sustainable Use License 1.0](LICENSE) (SUL-1.0). This repository includes CERT's manual, Ares⁻¹ artwork, synthetic examples and test fixtures. No trademark rights are granted.

The [worked examples](examples/README.md) include ReGen example records and adapted diagrams in the [integration chapter](docs/content/en/pages/integrations.md), copyright 2026 Jan Toennemann, under [Apache-2.0](examples/LICENSE-ReGen.txt). The [Isolette notice](examples/isolette-assurance/NOTICE) identifies the referenced INSPECTA models. The S-CORE delivery retains the [score](examples/score-exchange/excerpt/score/NOTICE) and [persistency](examples/score-exchange/excerpt/persistency/NOTICE) notices and licenses with the excerpts.

CERT depends on `critx-wire` and `critx-protocol` 0.4.0 from the `critx-foundation` repository, licensed by the same owner under SUL-1.0. It uses ReGen 2.2.0 (`regen-core` and `regen-formats`, with `regen-build` and `regen-db` for optional readers) under Apache-2.0.
The YAML reader in every CERT build uses two forks carried by ReGen: `regen-vendor-granit-parser` 2.0.0-regen.3 (from granit-parser) and `regen-vendor-serde-saphyr` 2.0.0-regen.2 (from serde-saphyr). Both are licensed MIT OR Apache-2.0 and retain their upstream authors' copyrights.

[Cargo.lock](Cargo.lock) identifies the exact third-party crate versions. This repository does not vendor their implementations. Each dependency retains its license and notices; a distributor of a binary must include the notices required by the dependencies compiled into it. Workflow’s standalone `critx-regen` publisher renders the manual. This source tree excludes the publisher.

The [light](docs/assets/examination-flow-light.svg) and [dark](docs/assets/examination-flow-dark.svg) examination diagrams embed Space Grotesk and Terminess Nerd Font Mono. Each SVG includes the font licenses and notices in its metadata.
