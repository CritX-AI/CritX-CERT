# CritX CERT 0.3.0

Copyright © 2026 Jan Toennemann <jt@critx.ai>

Jan Toennemann is the sole copyright owner of the first-party code, schemas, policies, and test fixtures in this package. The [Sustainable Use License 1.0](LICENSE) (`SUL-1.0`) covers these materials and grants no trademark rights.

## Dependencies

CERT uses `critx-wire` and `critx-protocol` 0.3.0 under `SUL-1.0`. It uses ReGen 2.1.1 under `Apache-2.0`, including `regen-core` and `regen-formats` in every build and `regen-build` and `regen-db` for optional readers.

ReGen’s YAML reader uses two forks, `regen-vendor-granit-parser` 2.0.0-regen.3 and `regen-vendor-serde-saphyr` 2.0.0-regen.2. Both retain their upstream authors’ copyrights and carry the license expression `MIT OR Apache-2.0`.

[Cargo.lock](Cargo.lock) lists the exact third-party crate versions. If you distribute a binary, include the notices required by the licenses of the dependencies compiled into it.
