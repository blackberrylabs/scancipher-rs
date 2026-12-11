# scancipher-rs

[![crates.io](https://img.shields.io/crates/v/scancipher-rs.svg)](https://crates.io/crates/scancipher-rs)
[![docs.rs](https://docs.rs/scancipher-core/badge.svg)](https://docs.rs/scancipher-core)
[![CI](https://github.com/blackberrylabs/scancipher-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/blackberrylabs/scancipher-rs/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

You point scancipher-rs at a code base, or at a TLS endpoint, and it tells you which cryptography is in use, which of it a quantum computer would break, and what to replace each piece with. The scan runs on the machine it is installed on: no telemetry, no remote API, no report uploaded anywhere.

The same engine has four front doors: a command line for scripts and CI, an MCP server for coding assistants, a desktop application, and a TLS audit that talks to a live endpoint. It is written in Rust, starts in about a millisecond, and scans a gigabyte of source code in about 0.65 seconds while holding about 31 MiB of memory ([measured numbers and method](#size-speed-memory)).

Status: `0.1.0`, released on 2026-12-08. On a blind corpus written for one measurement and run once, it finds 70.4% of the labeled cases; four public benchmarks are measured beside it ([Detection, measured](#detection-measured)).

## Quick start

```bash
cargo install scancipher-rs     # needs cmake and a C compiler; signed archives below
scancipher-rs .
```

The run on the repository's own test corpus, `corpus/labeled`, with four of its 32 findings kept:

```text
scancipher-rs report for corpus/labeled
Scanned 22 files (1 skipped). 32 findings (5 critical, 11 high, 7 medium, 1 low, 8 info, 0 suppressed).

[...]
[critical] WEAK-IV-LITERAL - Hardcoded IV or nonce
  app/static_iv.py:3:1  algorithm: IV
  A fixed IV or nonce breaks the security contract of the cipher; with GCM, nonce reuse is catastrophic. Generate a fresh IV per message.
[high] MD5-JAVA - MD5 selected through Java MessageDigest
  app/CryptoService.java:6:16  algorithm: MD5
  Replace MD5 with SHA-256 at minimum; MD5 is broken for integrity and signatures.
[...]
[high] SHORTKEY-ASYM - Undersized asymmetric key
  app/small_rsa.py:3:7  algorithm: RSA
  NIST target: ML-KEM hybrid X25519MLKEM768 (key exchange) or ML-DSA-65 (signatures)
  Raise the key size to at least 2048 bits (3072 under the RGS profile) and plan the move to ML-KEM or ML-DSA.
[...]
[info] PQC-HYBRID-TLS - Hybrid post-quantum key exchange
  app/server.rs:2:6  algorithm: X25519MLKEM768
  Good: a hybrid classical and ML-KEM key exchange. Keep it in place.

Quantum exposure: at-risk [at risk: breakable today]
  classical asymmetric usages: 5 (0 long-lived, 5 to clarify)
  post-quantum-ready usages: 1
  migration priorities: 0 high, 5 medium, 0 low
```

Other useful commands:

```bash
scancipher-rs scan-repo /path/to/repo      # explicit code base scan
scancipher-rs scan-endpoint example.com    # TLS audit, port 443 unless --port says otherwise
scancipher-rs --format json --output report.json .
scancipher-rs --format cbom --output cbom.json .
scancipher-rs --explain MD5-JAVA           # one rule: pattern, remedy, alternatives
scancipher-rs --baseline report.json .     # fail only on findings absent from the reference
```

## Use it from a coding assistant (MCP)

`scancipher-rs mcp` is a Model Context Protocol server over stdio. With `scancipher-rs` on the `PATH`, put this in `.mcp.json` at the project root for Claude Code, or in `.cursor/mcp.json` for Cursor:

```json
{
  "mcpServers": {
    "scancipher": {
      "command": "scancipher-rs",
      "args": ["mcp"]
    }
  }
}
```

Or, for Claude Code at user scope:

```bash
claude mcp add scancipher -- scancipher-rs mcp
```

Then ask the assistant in plain words, for example:

- "Which cryptography does this project use, and what has to move to ML-KEM or ML-DSA?"
- "Check the file you just edited for weak cryptography before we commit."
- "Export the CBOM of this repository."
- "Audit the TLS configuration of example.com."

The server exposes two tools. `crypto_scan` returns the counters, the quantum block and the findings (capped, format `summary` or `full`). `crypto_export_cbom` writes a CycloneDX 1.6 CBOM under the scanned root and returns its path, never the document inline.

Paths are canonicalized and refused outside the project root unless `SCANCIPHER_MCP_ALLOW` names another one. Evidence is redacted before it crosses the protocol: no code excerpt travels, and a secret value never leaves the machine. The full contract and the Qwen Code setup are in [docs/mcp.md](docs/mcp.md).

## Use it in CI

Exit codes are built for CI: 0 when nothing reaches `--fail-severity` (default `high`), 1 when something does, 2 for a usage error, 3 for a runtime error. A GitHub Actions job that fails on high findings and sends the SARIF report to code scanning:

```yaml
name: crypto-scan
on: [push, pull_request]

jobs:
  scancipher:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v7
      - run: cargo install scancipher-rs --locked --version 0.1.0
      - run: scancipher-rs --format sarif --output scancipher.sarif .
      - uses: github/codeql-action/upload-sarif@v4
        if: always()                # publish the report even when the scan fails the job
        continue-on-error: true     # a pull request from a fork gets no security-events permission
        with:
          sarif_file: scancipher.sarif
```

To adopt the tool without fixing the backlog first, commit a JSON report and add `--baseline report.json`: the comparison is by finding identifier, so only new findings fail the run. A suppression in `.scancipher.toml` carries an expiry date, and when it lapses the finding comes back ([Project configuration](#project-configuration)).

## What it answers

Two different questions, kept apart on purpose.

**Severity** is classical risk: MD5, a 1024-bit RSA key, a static IV. **Quantum exposure** is the other scale. A quantum computer breaks RSA, ECC and Diffie-Hellman whatever their key size, so size alone does not rank the risk; what ranks it is the lifetime of the data the key protects. The report therefore scores the exposure of the whole target as `none`, `legacy-only`, `long-lived` or `at-risk`, and gives every classical detection a migration priority derived from that lifetime.

Nothing in the report leaves without a replacement target: ML-KEM for key exchange, ML-DSA or SLH-DSA for signatures, with the hybrid forms where the standard practice requires one.

## What it finds

142 rules in ten families (140 active under the default profile, two more under the French RGS profile):

- broken algorithms (MD5, SHA-1, DES) and deprecated ones (RC4, ECB);
- undersized keys and weak elliptic curves;
- weak modes and weak IVs;
- insecure randomness, such as `Math.random` or `java.util.Random` standing in for a CSPRNG;
- every use of classical asymmetric cryptography, with its post-quantum target;
- post-quantum code already in place, reported as such;
- hardcoded secrets (reported by type and length, never by value): private keys, key literals, secret-named values, tokens with a fixed vendor format (AWS, GitHub, Slack, Stripe, Google, OpenAI, Anthropic, Hugging Face, npm, PyPI, Heroku, Mailchimp, DigitalOcean, signed JWTs, Discord webhooks), passwords inside URLs and Docker `auth` entries. Base64 values of a Kubernetes `Secret` manifest are not decoded;
- versioned material and other lifetime signals.

On top of the rules, a dependency inventory reads `Cargo.lock`, `package-lock.json`, `go.sum`, `requirements.txt` and `pom.xml` and marks the cryptographic libraries found there as `dependency`, so the inventory of a project covers the code nobody wrote in the project.

The TLS audit (`scancipher-rs scan-endpoint <host>`) enumerates protocols and ciphers, analyzes the certificate chain, runs the Heartbleed and compression probes and detects post-quantum hybrid key exchange, all bounded to 20 seconds.

## Install

From crates.io: `cargo install scancipher-rs`. That path compiles the TLS stack, so it needs `cmake` and a C compiler on the machine, which the prebuilt archives do not. The engine is a library of its own, [`scancipher-core`](https://crates.io/crates/scancipher-core), documented on [docs.rs](https://docs.rs/scancipher-core).

From a release archive: download the whole [GitHub release](https://github.com/blackberrylabs/scancipher-rs/releases/tag/v0.1.0) into an empty directory (`gh release download v0.1.0 --dir <download-dir>`), then verify it against the committed public key before running anything. The verifier checks the release as a set, so a directory holding one archive alone is refused.

```bash
scripts/verify-release.sh <download-dir>
```

That checks the signed manifest first, then every archive it lists, then the per-archive signatures, and refuses the directory if anything is unlisted or unsigned. Prerequisites: `minisign`, and `sha256sum` or `shasum` (macOS ships `shasum`; `brew install minisign` provides the rest). The public key is `keys/scancipher.pub`; the private key stays with the owner and never enters the repository or the CI.

Two things to know before downloading. The archives contain the command line tool only, the desktop application builds from source. The macOS archive is un-notarized, since there is no Apple Developer ID at this stage: Gatekeeper refuses it on first run until you clear the quarantine attribute (`xattr -d com.apple.quarantine <binary>`) or allow it in System Settings.

Two crates are published: the engine (`scancipher-core`) and the command line tool (`scancipher-rs`), whose MCP server is a module of the binary. The desktop application and the umbrella `scancipher` crate are pinned `publish = false`: a Tauri application installs from source rather than from the registry, and the umbrella crate has no content of its own.

From source:

```bash
cargo build --release -p scancipher-rs     # the command line tool
cargo build --release -p scancipher-gui    # the desktop application
scripts/vendor.sh                          # optional: offline, reproducible build
```

## Project configuration

One optional file at the scan root, `.scancipher.toml`, drives the four knobs of an audit. Without it the `default` profile applies and nothing is suppressed.

```toml
# Compliance profile: default (NIST), rgs (French RGS annex B1: 3072-bit
# RSA and DH required, flagged through a dedicated rule), strict
# (to-confirm hints raised to medium), quantum (classical asymmetric
# cryptography raised to medium).
profile = "default"

# Paths excluded from the walk, relative to the root, prefix match.
[exclude]
paths = ["vendor/", "testdata/generated/"]

# Dated suppressions: a silenced finding stays in the counters and
# disappears from the detail. When the date passes, the finding returns.
# An optional `path` scopes the suppression to findings under that
# path (same prefix match as [exclude] paths); without it the
# suppression is project-wide.
[[suppress]]
rule = "CBC-NO-MAC"
until = "2027-06-30"
reason = "migrating to GCM in Q2"

[[suppress]]
rule = "MD5-CALL"
until = "2026-12-31"
path = "src/legacy"
reason = "legacy module, gone with the Q4 rewrite"

# Secret rotation detection. Without a salt, two different secrets of the
# same length share one identifier, so a rotation passes --baseline
# unnoticed. With a project salt the identifier carries a truncated
# HMAC-SHA256 of the bytes, and a rotated secret gets a new identifier.
# The salt is public by nature: it confirms a guess, it does not reveal
# the secret.
[secrets]
salt = "a project-wide random string"

# Data lifetime by path prefix, which decides the migration priority of
# the classical asymmetric cryptography found there: long is high,
# unknown is medium, short is low.
[lifetime]
"src/keys/" = "long"
"src/session/" = "short"
```

## Reports and exports

Text, JSON, CycloneDX 1.6 CBOM and SARIF 2.1.0. The CBOM lists one component per distinct algorithm, deduplicated by primitive, parameter set and OID, with certificates and related material as their own asset types; the schemas are pinned under `crates/core/data/` and validated in CI against the golden reports. SARIF artifact URIs are relative paths, so an export stays machine-independent and leaks nothing of the local layout.

Secret values enter no output in any format: a hardcoded private key is reported by type and length, and the identifier hash excludes the secret bytes.

One documented exception to determinism: an expired suppression makes the report depend on the current date. Everything else in a report is a function of the target.

## The desktop application

`cargo run -p scancipher-gui` opens a Tauri v2 window. Drop a folder on the target view, or type a host and a port. The report view puts the quantum block on top and the findings below it, filters work by severity and by category, the actions view lists the five most urgent migrations, and the export view writes JSON, CycloneDX 1.6 CBOM or SARIF through the system save dialog.

![Report view of the desktop application](docs/screenshots/report.png)

*The report view after dropping the blind5 evaluation corpus (30 source files in ten languages and their label file). The quantum block states the exposure of the target, the filter bar counts the findings per severity, and the table lists one row per finding with its rule, its algorithm and its file and line.*

The report itself stays on the Rust side: the window chooses the destination and the format, and the export serializes what the engine produced, so a compliance artifact cannot be forged from the webview.

![Actions view of the desktop application](docs/screenshots/actions.png)

*The actions view: the five most urgent migrations, each with its priority, the number of detections to migrate, the target algorithm and the reason.*

![Export view of the desktop application](docs/screenshots/export.png)

*The export view. Every format writes the same bytes the command line tool would write on the same target, up to the timestamp.*

Building it on Linux needs the webview Tauri uses: `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libsoup-3.0-dev`, `libjavascriptcoregtk-4.1-dev` on Ubuntu or Debian. Windows uses WebView2, bootstrapped by the installer; macOS uses the system WKWebView.

The compiled frontend bundle (`crates/gui/ui/dist`) is committed, so the CI builds the application with no npm and no extra network access, and a coherence test fails the build when a reference does not resolve inside the bundle. To change the interface: edit `crates/gui/ui/src`, run `npm install && npm run build` in `crates/gui/ui`, and commit the rebuilt `dist` with the sources.

## Size, speed, memory

Measured, not claimed (2026-12-08, rules 2026-12.15). Release build with the default features, 100,000 Python files holding 1.04 GB of source (1.2 GB on disk in 4 KiB blocks), generated by `python3 scripts/make_perf_corpus.py <dir> 100000 10240 100`; 32-thread desktop with NVMe storage, Rust 1.94.0, warm file cache, `scancipher-rs --quiet scan-repo <dir>` under `/usr/bin/time -v`. Times and memory are medians of 5 runs.

| Measure | Value |
|---|---|
| Wall time, default threads | 0.65 s (0.63 to 0.66) |
| Wall time, `--jobs 1` | 5.62 s (5.60 to 5.64) |
| Throughput, default threads | about 150,000 files/s, about 1.6 GB/s |
| Peak memory, default threads | 31 MiB |
| Peak memory, `--jobs 1` | 19 MiB |
| Cold start (`--version`) | 1.3 ms median over 20 runs |
| Release binary, default features | 35.3 MB |
| `unsafe` blocks in the source | none |

The corpus is padded with repeated code lines rather than comments, so the matching engine reads every byte and these numbers measure scanning, not disk throughput. The same build without the sink layer measures 0.62 s at default threads and 5.29 s with `--jobs 1`: the layer costs about 6 percent of wall time.

The same measure runs on every push on a pinned CI runner (`ubuntu-24.04`, 4 vCPU, GitHub-hosted), on the same default-feature build, so the guard measures the tree pass: across six runs before the pass it scanned 100,000 files in 5.1 to 6.4 s, and the pass adds parse work confined to about one percent of the corpus. The guard fails above 60 s, twice the 30 s target set for an 8-core laptop, since the runner has 4 vCPU; the tree pass leaves that margin as it was. The guard job asserts that the report says 100,000 files scanned before it looks at the clock, because a regression that skips files would otherwise read as speed.

## Detection, measured

Measured on 2026-12-08, rules `2026-12.16` frozen before either run. Method and analysis: [docs/phase9-verification.md](docs/phase9-verification.md).

| Corpus | Recall | Precision |
|---|---|---|
| blind5: 30 source files, ten languages, written without access to the rules, run once | 394/560 (70.4%) | 196 of 223 clean lines untouched (87.9%) |
| CamBench_Cap (Java), file level | 193/250 (77.2%) | 52.0%, almost all in its flow-sensitivity cases |
| CryptoAPI-Bench (Java) | 87/156 (55.8%) | 97.6% |
| Juliet Java 1.3, crypto CWEs | 136/194 (70.1%) | 100% |
| Juliet C/C++ 1.3, crypto CWEs | 126/238 (52.9%) | 100% |

On blind5, cases where the algorithm, size or value is written at the call are found 81.6% of the time (333/408), and the common weak primitives written that way (MD5, SHA-1, DES, RC4, ECB, short RSA, non-cryptographic PRNGs, fixed IVs) 86.5% of the time; this split was made after the run, from the wording of the labels. The misses concentrate where a single-file analysis stops: an algorithm or a key size read from a configuration map or an enum, a value passed through another function or another file, and human-readable passwords, which the entropy gate rejects on purpose. The corpora the rules were tuned against score higher and are not published as recall: each earlier blind corpus became a development set once measured (blind3 75.9%, blind4 87.4%), and blind5 joins them now. The suites are fetched and measured by `scripts/fetch-public-benchmarks.sh` and `scripts/public_benchmarks.py` ([docs/public-benchmarks.md](docs/public-benchmarks.md)).

## How it works

The engine has three detection bases on one walk: line rules with a syntax-tree pass, a token-semantic layer, and a sink layer. Each later basis keeps the finding of an earlier one when both report the same line in the same category.

### The syntax-tree pass

The engine is two stages: a regex prefilter over every line, then a syntax-tree pass over the files the prefilter kept, and only those (a test pins this property). The tree pass is built on tree-sitter with twelve grammars (Python, JavaScript, TypeScript, Java, Kotlin, Go, Rust, C#, C, C++, PHP, Ruby) behind one core, behind the `tree` Cargo feature of `scancipher-core`, on by default. It costs binary size: the release CLI is about 35 MB, mostly grammars. What it does:

- **Suppression.** A finding of an opted-in rule whose match sits in a comment or a prose string (a log message, a standalone docstring) is not reported; a receiver use whose declaration already carries the same rule's detection collapses there.
- **Confirmation.** Some rules are candidates only: a positional size argument (`mbedtls_rsa_gen_key(..., 1024, ...)`), a size set on a generator receiver, a Kotlin range draw, a call on a receiver whose factory the line alone cannot name. Each is a finding only once the tree establishes the fact.
- **Addition.** Findings the regex cannot see: an import alias resolved to its package (`mrand "math/rand"` then `mrand.Intn`), a multi-line literal initializer reported on its declaration line, a wrapper's generator call reified with the caller's literal, an IV-named getter reported at its return line.

One fact, one item: when the tree and the regex report the same line in the same category, the regex finding stands and the tree-produced one drops. The choice is deterministic, so a line the regex flags carries the same finding with or without the pass. The fallback is total: a file with no grammar for its language, a parse that runs past its timeout, or a tree too contaminated with parse errors yields "no opinion" and the regex result stands, so the engine is never worse than the line engine on any file.

The pass is a cost/benefit decision written down before a single grammar was added: it measured what a line engine cannot cross on an independent blind corpus, the grammar maintenance and binary cost, and the speed budget. The library builds without it, with `cargo build -p scancipher-core --no-default-features` (or the same feature flag off in a dependent crate): the engine is then the regex-only line engine, with no tree-sitter dependency and no C compiler needed for grammars. The command line tool needs the feature.

### The token-semantic layer

The same parse feeds a second detection basis, the algorithm-token semantic layer, riding the same `tree` feature. A regex rule encodes, in every pattern, the product of an API shape and an algorithm spelling (`MessageDigest.getInstance("SHA-1")` is one rule, `createHmac('sha1')` another), so its coverage is APIs x spellings and never closes. The token layer reads the spelling as a token (an identifier, a type name, a member name, a string literal in code position) and matches it whole against the sourced algorithm reference `crates/core/data/algorithms.toml` ([docs/algorithm-reference.md](docs/algorithm-reference.md)): the reference row alone decides the finding, whatever API carried the token. Findings carry a stable id (`TOK-<CANONICAL>-<CATEGORY>`), the full report field set, and the reference row's lifecycle state, quantum assessment and end-of-life notes; a line the regex engine already reports in the same category keeps the engine's finding. Beside the algorithm tokens, three semantic facts: a PRNG seeded with a fixed value, a key size below the reference row's threshold, an IV or nonce bound to a fixed value. The precision controls are data (context lists, guard tokens, stop lists in `crates/core/data/token_semantics.toml`), not patterns: URL and column-name strings stay silent, a guard function that checks an algorithm stays silent, the noise words (`bf` bound fields, `rc2` reference counts, the `crypt` hump of bcrypt) stay silent, and a PQC hybrid masks its classical half, since a hybrid is the recommended transition shape and raises no quantum-risk finding. Building without the `tree` feature removes this layer with the pass it rides on.

### The sink layer

The third basis asks what a value is used for and where it comes from. A table of the main cryptographic APIs says which parameter is a key, an IV, a nonce, a salt or a seed. For each of them the scanner follows the value inside the file: a literal, a named constant, decoded literal bytes, a buffer left at zero, a slice of a key, the clock, a non-cryptographic generator. A key written in the code is then a hardcoded secret, and a fixed IV is a weak IV, whatever the variable is called. A value from a secure generator, a parameter or anything the file does not show stays silent: nothing is followed into another file. These findings carry rule ids starting with `SINK-`, and a line another layer already reports in the same category keeps that finding.

The layer is on by default. A library build leaves it out with `cargo build -p scancipher-core --no-default-features --features network,tree`.

## Development

```bash
cargo build --workspace --exclude scancipher-gui   # headless crates, no webview needed
cargo test --workspace --exclude scancipher-gui
cargo build -p scancipher-gui                      # desktop application
cargo test -p scancipher-gui
cargo build -p scancipher-core --no-default-features   # the engine without the network stack and the tree-sitter grammars
cargo test -p scancipher-core --no-default-features    # the regex-only line engine, its own test run
cargo clippy --workspace --all-targets --exclude scancipher-gui -- -D warnings
cargo clippy -p scancipher-gui --all-targets -- -D warnings
cargo fmt --all -- --check
```

The CI follows the same split: one job builds, tests and lints the workspace without the desktop crate, another installs the WebKitGTK packages and does the same for it, a third runs the speed guard, a fourth runs the test matrix on Linux, macOS and Windows, and a fifth checks the supply chain (`cargo audit`, `cargo deny`). The fuzz crate (`fuzz/`) sits outside the workspace and needs nightly.

## Documents

- [docs/mcp.md](docs/mcp.md): MCP server contract and client configuration.
- [docs/algorithm-reference.md](docs/algorithm-reference.md): the sourced algorithm reference the layers read.
- [docs/phase9-verification.md](docs/phase9-verification.md): the blind5 and public benchmark measurements, with their method and limits.
- [docs/public-benchmarks.md](docs/public-benchmarks.md): the public benchmarks surveyed, their licenses, and the label mapping.
- [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md): third-party notices and license policy.
- [docs/dependency-licenses.md](docs/dependency-licenses.md): the license of every crate in the dependency graph, generated from `Cargo.lock`.

License: Apache-2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).
