# scancipher-rs construction roadmap

Breakdown adopted on December 6, 2026, based on specification version 0.5 (incorporating the independent counter-reviews and the owner's arbitrations). Each phase produces a usable, testable state of the tool; a phase only starts once the previous one meets its exit criteria. The breakdown targets a solo development, with measurable milestones. Phases 4 and 7 are the heaviest: the homegrown TLS client and signed packaging represent the majority of the work, and the plan treats them as such.

## Overview

| Phase | Object | Main deliverable | Status |
|---|---|---|---|
| 1 | Workspace foundation | Four compilable crates, CI and supply chain in place | Complete (reviewed) |
| 2 | Static engine v1 | `scan-repo` measured on a labeled corpus | Complete (reviewed) |
| 3 | Secrets, suppressions, CBOM, dependencies | Masked secrets, validated CBOM export, dependency inventory | Complete (reviewed, debt pass settled) |
| 4 | TLS audit | `scan-endpoint` with homegrown enumeration | Complete (three review rounds, closure confirmed) |
| 5 | MCP server | Two MCP tools over stdio | Complete (two review rounds, closure confirmed) |
| 6 | Graphical interface | Tauri v2 application | Complete (two review rounds, closure confirmed) |
| 7 | Hardening and release | Tagged v0.1.0, signed and notarized packaging | Not started |
| 8 | Interface finishing | Dark professional theme, restyled application | Planned (decided with the owner at the end of phase 7) |

Phase 4 review trail: the first external review found three blockers and eight important findings, all settled on commit 403badb; the re-check verified the fixes adversarially, kept two of them open (per-read-syscall bounding, the Heartbleed conformant echo) and both were settled on commit c2914c5 together with the end-to-end budget enforcement; the final closure check reproduced every measurement itself and confirmed: phase 4 closes. Its two remaining nits (a path hint firing on address literals, the missing dribble regression test) and a title symmetry were settled on the closure commit.

Phase 5 review trail: the first external review refused the closure on one blocker (an empty entry in `SCANCIPHER_MCP_ALLOW` matched every path, silently disabling all confinement), three important findings (the single-file scan ignored the project's `.scancipher.toml`, the CI network-off step compiled nothing of the sort, the salted finding id carried 48 observable bits instead of the promised 96) and two cheap minors; all were settled on commit 03f1620, with every regression pinned by a test. The adversarial re-check reproduced each fix by measurement (22 allow-list values, config governance across roots, two mutations that fail the CI step, an independent HMAC reconstruction of the id) and confirmed: phase 5 closes. Its four actionable nits (whitespace allow entries, a genuinely network-free CI graph, two comments that told less than the truth) were settled on the closure commit 727296d; its two remaining minors are documented limits, not defects: a directory target is a scan root of its own and reads its own `.scancipher.toml` while a file target reads the project root's (mirrors the CLI), and an explicitly named file inside a hidden directory scans even though the walk never descends into hidden directories. Baseline note: with a project salt configured, salted finding ids change with this phase - a baseline produced before commit 03f1620 sees every salted finding as new once.

Phase 6 review trail: the first external review refused the closure on one blocker it measured on the real application under Xvfb - the interface executed no JavaScript at all, a dangling script reference no build step emitted plus bare module specifiers the webview cannot resolve, which every headless test passed green - and three important findings (six measured bypasses of the architecture guards, no bundle-coherence test, repository-controlled strings reaching innerHTML). All were settled on commit a261233: the frontend is bundled by esbuild into a self-contained committed script, the guards walk recursively with a string-aware lexer, read the dependency set from cargo metadata and scan the shipped bundle, and a bundle-coherence test fails the build on a dangling reference, a bare specifier or a network call. The adversarial re-check verified the exit criteria behaviorally (a real Xdnd folder drop renders the full report, the filters filter, the actions list the five urgent migrations, an export through the real save dialog is byte-identical to the CLI's), replayed every bypass against the new guards, confirmed the rebuilt bundle is sha256-identical to the committed one, and confirmed: phase 6 closes. Its two guard gaps (the bundle test read only double-quoted references, the network matcher lost to a comment and to a constructor without parentheses) and four minors (directory-name exclusions, include_bytes, absolute references, single-quoted specifiers) were settled on the closure commit.

Phases 4 and 5 can overlap: the MCP server ships its code scanning tool without waiting for the TLS audit, and its exit criteria do not require the host target. Phase 6 depends only on phases 2 and 3. Deepening the static engine (syntax-tree confirmation, actual PEM and DER reading) is not a phase: it starts after phase 3, only if the phase 2 thresholds are not met without it, and its arbitration is written down (grammars to write, maintenance cost, measured recall gain).

## Phase 1: workspace foundation

Content: root `Cargo.toml` and manifests of the four crates, `core` with the base types, `mcp` and `cli` compilable, `gui` as a shell without the Tauri dependency (the frontend arrives in phase 6), fuzz crate manifest (`fuzz/`, detached from the workspace, nightly toolchain), GitHub Actions CI (build, test, clippy, rustfmt, `cargo-deny`, `cargo-audit`, build without the `network` feature), `rust-version = 1.94` and `deny.toml` from the start, third-party notices, starter README, `.gitignore`. Availability of the names `scancipher-rs` and `scancipher-core` on crates.io is verified and their reservation planned with Alexandre.

Exit criteria: `cargo build` and `cargo test` pass from a fresh clone, with no system dependency (no webkit2gtk, no cmake at this stage), including with `--no-default-features`; clippy with no warning; the CI actually fails when a clippy warning and a `cargo-deny` license violation are deliberately introduced (the CI is tested itself, being green is not enough).

## Phase 2: static engine v1

Content: complete models (`ScanReport`, `CryptoItem`, severities, quantum exposure, locations), regex engine with line and column capture and `RegexSet` multi-pattern prefilter (the literal `aho-corasick` prefilter was dropped: `RegexSet` already guarantees linear time), v1 rules in TOML (25 rule families declined per language, targeting around a hundred active rules, covering section 6.1 except secrets), replacement on every rule (classical or NIST target per the mapping table 6.5) with up to two conditional alternatives and their cost, `ignore` walking with UTF-16 handling, quantum block version 1 (exposure, priorities), subcommands and target auto-detection, text and JSON outputs, options `--quiet`, `--output`, `--fail-severity` (default `high`), `--baseline`, `--explain`, `--jobs`, exit codes 0/1/2/3, labeled corpus (file, line, expected rule) frozen with its SHA-256 sum.

Exit criteria: on the labeled corpus, recall of at least 90 percent and precision of at least 85 percent per category, excluding to-confirm hints and PEM/DER key size reading (deferred to the conditional iteration); at most one false positive per 1,000 files on three real repositories frozen and vendored into the repo (subsets of `rust-lang/rust`, `django`, `kubernetes`, SHA-256 sum, no network clone in CI); two successive runs produce an identical report up to the timestamp; a walking prototype processes 100,000 files of about 1 GB and the measured speed in files/s and MB/s is noted in the README, with no optimization requirement at this stage; the `--help` output is frozen as a snapshot test; the `--fail-severity` default and the `--baseline` semantics are covered by tests.

## Phase 3: secrets, suppressions, CBOM, dependencies

Content: entropy heuristic and gitleaks-style patterns (credited in the third-party notices) for secrets, private key detection distinct from versioned material (certificates, public keys, Info), strict `evidence` redaction (type, length, position), stable identifiers whose hash excludes secret bytes, `.scancipher.toml` file (profiles `default`, `rgs`, `strict`, `quantum`, exclusions, dated suppressions, data lifetime annotations), reading of dependency files (`Cargo.lock`, `package-lock.json`, `go.sum`, `requirements.txt`, `pom.xml`) with `dependency` marking, complete CBOM types from the start (`algorithm`, `certificate`, `protocol`, `related-crypto-material`, the latter without secret values), CBOM and SARIF 2.1.0 export (schemas pinned under `crates/core/data/`), golden reports in `corpus/expected/`.

Exit criteria: a fixture containing a throwaway private key generated for tests is detected, and the secret's bytes, like its substrings of 6 characters or more, are found in none of the produced surfaces (outputs, files, logs, panics); the secret item identifier hash excludes the secret bytes, verified; all golden reports of the corpus, in all formats, pass schema validation in CI; a fixture annotated `long` yields a high migration priority and `long-lived` exposure; a known cryptographic dependency in a fixture `Cargo.lock` is inventoried with the `dependency` marking; profile documentation and a full example are in the README.

## Phase 4: TLS audit

Content: homegrown TLS enumeration client using the testssl method (one ClientHello offers all suites of a version, the retained suite is removed, repeat), custom verifier that accepts handshakes with invalid certificates and lets the engine classify, certificate reading with `x509-parser` (leaf and intermediates), checks of section 7.1, Heartbleed probe and compression extension reading, reference negotiation with `rustls` on the `aws-lc-rs` provider (cmake and NASM added to CI), `scan-endpoint` subcommand, bounded timeouts, test server production method written and pinned (frozen image or minimal Rust server), fuzzing targets in `fuzz/` on the parsers (handshakes, PEM, DER, TOML rules) with size and depth limits.

Exit criteria: the local test servers, from the weakest to the most modern (TLS 1.3 only, ECDHE suites), are classified exactly against versioned golden reports compared field by field; five repeated scans of the same server produce the same report; the fuzz targets run crash-free on their initial corpus; no test accesses the Internet; one exchange with a real endpoint is verified once by hand and documented.

## Phase 5: MCP server

Content: MCP server over stdio via `rmcp` (version negotiation, capabilities, pagination, cancellation), started by the `scancipher-rs mcp` subcommand of the single binary (the `cli` crate depends on the `mcp` crate), two tools (`crypto_scan`, `crypto_export_cbom`) with disjoint descriptions and "local, no network" mentions, response caps with a `truncated` field, path canonicalization (including symlinks) and rooting to the project, default `evidence` redaction, integration tests with a simulated MCP client driving the binary over stdin, manual acceptance checklist with real clients (Claude Code, Cursor, local Qwen) for out-of-CI targets.

Exit criteria: a complete exchange (initialization, list, both tools called on a file and a directory) replayed in tests passes; a scan requested outside the project is refused, including through a symlink; no secret value leaves, including in `full` mode; a `crypto_export_cbom` call returns a path and a summary, not an inline CBOM; assistant configuration is documented with one example per editor.

## Phase 6: graphical interface

Content: Tauri v2 application (system dependencies enter here: webkit2gtk on Linux CI, WebView2 on Windows), four views (target, report, actions, export), Tauri commands calling `core`, progress events, filters by severity and category, view of the five most urgent migrations sorted by priority then by scope (the effort proxy, arbitration in the specification section 10), JSON, CBOM and SARIF exports, assumed distribution (Windows installer, Linux AppImage with bundled WebKitGTK and credited LGPL relinking, macOS bundle).

Exit criteria: the application scans a folder chosen by drag and drop and displays the full report with active filters; an export produced from the interface is identical to the CLI's on the same target, up to timestamp and serial number; an architecture test verifies that the `gui` crate does not depend on rule data and that commands only serialize a `ScanReport`.

## Phase 7: hardening and release

Content: optimization on the load corpus, speed non-regression guard on a pinned CI runner, archive signing (SHA-256, minisign), locked builds and vendored dependencies, Apple notarization (Developer ID, `notarytool`), CI matrix ubuntu, macos, windows (version, fixture scan, GUI test), crates.io publication (`scancipher-core` first, then the `scancipher-rs` binary, MCP server included), complete README, tag `v0.1.0`.

Exit criteria: the specification's performance target is met on the load corpus, the number is published, and the non-regression guard protects it; every published archive passes its signature verification and the macOS bundle passes notarization on a fresh machine; `cargo install scancipher-rs` installs the CLI from crates.io; `cargo-audit` reports no known vulnerability at tag time.

## Phase 8: interface finishing (decided at the end of phase 7)

Content: a dedicated visual polish pass of the desktop application, asked for by the owner after phase 6 delivered a functional but visually minimal interface. Direction decided with the owner: a dark, professional theme (the classic aesthetic of security tooling), the quantum block as the visual anchor of the report view. Scope: styling only in `crates/gui/ui` (Tailwind classes, no framework, no logic change), hover/active/disabled states, empty and loading states, keyboard focus, refined spacing and hierarchy; the frontend bundle rebuilt and recommitted, the Xvfb behavioral harness re-run (drop, filters, export) as the regression net, fresh screenshots for the README.

Exit criteria: the four views restyled under the dark theme; the phase 6 behavioral verification (drag and drop, filters, actions, export through the save dialog) re-run green on the restyled bundle; the README screenshots replaced; the existing guards (bundle coherence, architecture boundary, export identity) untouched and green.

## Known risks and fallbacks

- **Homegrown TLS client**: highest technical risk (hand-written handshake parsing, exposed to hostile servers, hence continuous fuzzing). Possible fallback: OpenSSL bindings for legacy enumeration, at the cost of a native dependency and cross-compilation. Decision at the start of phase 4, on written criteria, not before.
- **Labeled corpus**: the recall and precision thresholds depend entirely on labeling quality. The corpus is built in phase 2, labeling errors corrected as they are found, and the SHA-256 sum published with every revision.
- **Secret false positives**: the entropy heuristic generates noise. Tuning via an adjustable threshold in `.scancipher.toml`, documented suppression remains the escape hatch.
- **tree-sitter scope**: six grammars to integrate and maintain. It only starts if the phase 2 thresholds are not met without it, with a written arbitration (grammar count, cost, recall gain).
- **Phase pacing**: no dates pinned. A blockage longer than a week on a phase triggers an explicit arbitration, not a silent scope drift.
- **Overall load**: phases 4 and 7 weigh more than the others. If the project must ship in two steps, v0.1 can be published after phase 5 (CLI plus MCP server, no GUI), phase 6 remaining independent.
