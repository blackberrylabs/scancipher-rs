# Third-party notices

This file holds the mentions that the licenses of our dependencies and borrowings require or deserve. It fills up as phases land; the entries below are commitments already taken in the specification.

## Planned borrowings, credited at actual use

- gitleaks (MIT). Secret detection patterns will be ported to TOML in `crates/core/rules/` in phase 3. The full credit (repository, authors, license) will be added here on porting day, and the ported patterns will keep a trace of their origin in the rules file.
- WebKitGTK (LGPL-2.1 and later). The Linux AppImage of the graphical interface, shipped in phase 6, will bundle WebKitGTK with assumed relinking. The LGPL mention and the way to obtain sources will be included in the package.
- CBOMkit and its sonar-cryptography plugin (Apache-2.0, donated to PQCA by IBM Research). CBOM mapping reference only, no code copied. If code is ever copied, the entry becomes mandatory here.
- testssl.sh (GPLv2). TLS enumeration method only, no line of code or suite table copied. This is why the project license (MIT) and ours stay compatible.

## Test corpus

`corpus/healthy/` vendors extracts of django (BSD-3-Clause), kubernetes (Apache-2.0) and rust (MIT OR Apache-2.0) at pinned tags, as false-positive test data. Origins, extraction rule and licenses: corpus/healthy/ORIGINS.md.

Redistribution of the Django extracts carries the following notice, as required by BSD-3-Clause:

> Copyright (c) Django Software Foundation and individual contributors.
> All rights reserved.
>
> Redistribution and use in source and binary forms, with or without
> modification, are permitted provided that the conditions of the
> BSD 3-Clause License distributed with Django are met, including the
> reproduction of the copyright notice, this list of conditions and
> the disclaimer in the documentation and/or other materials provided
> with the distribution.

## Current dependencies

Phase 1: `clap`, `serde`, `serde_json`, `thiserror` (MIT or Apache-2.0). Phase 5 adds `rmcp` (MIT or Apache-2.0, the official Rust SDK of the Model Context Protocol, undergoing a licensing transition from MIT to Apache-2.0, both accepted by our policy), with `tokio` and `schemars` (MIT or Apache-2.0). The full license record of the dependency tree will be generated in phase 7 and archived with every release.

## Method credits

The hardcoded-secret rules follow the method of [gitleaks](https://github.com/gitleaks/gitleaks) (MIT): a named-assignment pattern combined with a randomness (entropy) check on the captured literal. No gitleaks pattern or code is redistributed; only the method is borrowed, and the credit is repeated in the specification.

## Policy

`deny.toml` refuses GPL and AGPL in the dependency tree. MPL-2.0 is accepted (case of `webpki-roots`, the TLS root store); the gap with the initial policy is documented in the specification, section 11.
