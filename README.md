# scancipher-rs

Cryptographic inventory and post-quantum compliance scanner, written in Rust. It audits a code base and a TLS endpoint, outputs results as JSON, CycloneDX 1.6 CBOM or SARIF, and runs entirely locally: no telemetry, no remote API, no report upload.

Every detected use of classical asymmetric cryptography (RSA, ECC, DH) carries its NIST replacement target (ML-KEM, ML-DSA, SLH-DSA) and its migration priority, derived from the lifetime of the data it protects.

Status: phases 1 to 6 delivered, static engine, TLS audit, MCP server and desktop application working end to end. `scancipher-rs .` scans a code base today: 52 embedded rules over 9 families (broken and deprecated algorithms, undersized keys, weak curves, weak modes and IVs, insecure randomness, classical asymmetric cryptography, PQC detection, hardcoded secrets, versioned material), dependency inventory from `Cargo.lock`, `package-lock.json`, `go.sum`, `requirements.txt` and `pom.xml`, project configuration through `.scancipher.toml`, text, JSON, CycloneDX 1.6 CBOM and SARIF output, `--explain`, `--baseline`, exit codes for CI. `scancipher-rs scan-endpoint example.com` audits a TLS endpoint the testssl way: protocol and cipher-suite enumeration, certificate chain analysis (expiry, SHA-1 signatures, key sizes, basic constraints, trust, hostname), Heartbleed and compression probes, and a positive mention when the server negotiates the X25519MLKEM768 post-quantum hybrid; every step bounded by a 20-second budget that hostile servers cannot stretch. `scancipher-rs mcp` serves the same engine to coding assistants over the Model Context Protocol: `crypto_scan` (capped, redacted findings - no code excerpt travels, secret values never leave the machine) and `crypto_export_cbom` (CBOM written under the scanned root, path returned, never inline), with paths confined to the project (`SCANCIPHER_MCP_ALLOW` extends them; a variable that names no real root refuses to start). The desktop application gives the same engine a window: drag and drop a folder or enter a host, read the report with its quantum block and active filters, review the five most urgent migrations, export JSON, CBOM or SARIF through the save dialog - byte-identical to the CLI's exports. Steering documents:

- [docs/SPEC.md](docs/SPEC.md): the specification (v0.8), grounded in the cryptographic news of December 2026.
- [docs/ROADMAP.md](docs/ROADMAP.md): the seven-phase construction plan, with measurable exit criteria.
- [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md): third-party notices and license policy.

## Usage

```bash
scancipher-rs .                          # scan the current directory
scancipher-rs scan-repo /path/to/repo   # explicit code base scan
scancipher-rs scan-endpoint example.com # TLS audit (443 by default, --port)
scancipher-rs --format json --output report.json .
scancipher-rs --explain MD5-CALL        # one rule: pattern, remedy, alternatives
scancipher-rs --baseline report.json .  # fail only on new findings (CI)
```

The TLS audit probes protocols and cipher suites the testssl way, reads the certificate chain (expiry, SHA-1 signatures, key sizes, trust, hostname), runs the Heartbleed and compression probes, and reports a positive mention when the server negotiates the X25519MLKEM768 post-quantum hybrid. All network findings use `host:port` locations. The audit of a code base never touches the network; the audit of an endpoint only talks to that endpoint.

Exit codes: 0 clean, 1 the `--fail-severity` threshold is reached (default `high`), 2 usage error, 3 runtime error. Every classical asymmetric detection carries its NIST replacement target (ML-KEM, ML-DSA, SLH-DSA) and the report scores quantum exposure (`none`, `legacy-only`, `long-lived`, `at-risk`).

## MCP server for coding assistants

`scancipher-rs mcp` starts an MCP server over stdio (official Rust SDK, `rmcp`), so a coding assistant can audit cryptography while it writes code. Two tools: `crypto_scan` (counters, quantum block, capped findings, format `summary` or `full`) and `crypto_export_cbom` (writes a CycloneDX 1.6 CBOM under the scanned root and returns its path, never inline). Paths are canonicalized and refused outside the project (extendable through `SCANCIPHER_MCP_ALLOW`); evidence is redacted: no code excerpt travels over MCP and secret values never leave the machine. Configuration examples for Claude Code, Cursor and local Qwen: [docs/mcp.md](docs/mcp.md).

```bash
scancipher-rs mcp                          # the server an assistant spawns
claude mcp add scancipher -- scancipher-rs mcp
```

The five crate names (`scancipher`, `scancipher-rs`, `scancipher-core`, `scancipher-mcp`, `scancipher-gui`) are published on crates.io and owned by the `blackberrylabs:crates` team.

## Project configuration (.scancipher.toml)

One optional file at the scan root drives the four knobs of an audit. A missing file means the `default` profile and no suppression.

```toml
# Compliance profile: default (NIST), rgs (French RGS annex B1:
# 3072-bit RSA/DH required, flagged through a dedicated rule),
# strict (to-confirm hints raised to medium), quantum (classical
# asymmetric cryptography raised to medium).
profile = "default"

# Paths excluded from the walk, relative to the root, prefix match.
[exclude]
paths = ["vendor/", "testdata/generated/"]

# Dated suppressions: silenced findings stay counted in the summary,
# never detailed. An expired suppression lets the finding reappear,
# which makes the report depend on the current date: the one
# documented exception to determinism.
[[suppress]]
rule = "CBC-NO-MAC"
until = "2027-06-30"
reason = "migrating to GCM in Q2"

# Secret rotation detection: without a salt, two different secrets
# of the same length share one item id (redaction by design), so a
# rotation passes --baseline unnoticed. Set a project salt and the id
# embeds a truncated HMAC-SHA256 of the bytes (96 bits): a rotated
# secret gets a new id, and --baseline flags it. The salt is a
# project field, therefore public: a salted id confirms a guess, it
# does not reveal the secret.
[secrets]
salt = "a project-wide random string"

# Data lifetime annotations, by path prefix (specification 6.4):
# what the classical asymmetric cryptography of a path protects
# decides its migration priority - long is high, unknown is medium,
# short is low.
[lifetime]
"src/keys/" = "long"
"src/session/" = "short"
```

## Dependency inventory and CBOM

Known cryptographic libraries (`rustls`, `ring`, `openssl`, `aws-lc-rs`, Bouncy Castle, `cryptography`, `crypto-js`, `golang.org/x/crypto`, liboqs bindings, and others) are inventoried from the dependency files of the usual package managers and marked `dependency`, distinct from first-party code. The inventory describes what is present; it is not CVE matching.

`--format cbom` produces a CycloneDX 1.6 CBOM (algorithms, certificates, related cryptographic material with `cryptoProperties`), `--format sarif` a SARIF 2.1.0 log for CI platforms. The schemas are pinned under `crates/core/data/` and validated in CI against the golden reports of the corpus. Secret values never enter any output: a hardcoded private key is reported as (type, length) in every format, and the item identifier hash excludes the secret bytes.

## Desktop application

`cargo run -p scancipher-gui` opens the desktop application (Tauri v2). Drag and drop a folder on the target view, or enter a host and a port; the report view shows the quantum block on top with severity and category filters, the actions view lists the five most urgent migrations (priority, then scope), and the export view writes JSON, CycloneDX 1.6 CBOM or SARIF through the save dialog - the same bytes the CLI would write on the same target, up to the timestamp. The last report lives in the application state: the webview picks the destination and the format, never the report itself.

Linux build requirements (WebKitGTK, the webview Tauri uses): `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libsoup-3.0-dev`, `libjavascriptcoregtk-4.1-dev` (on Ubuntu/Debian). Windows needs WebView2, bootstrapped by the installer at packaging time; macOS uses the system WKWebView.

The compiled frontend bundle (`crates/gui/ui/dist`) is committed: the CI builds the application against it with no npm and no extra network egress, and a bundle-coherence test fails the build if a reference does not resolve or a bare module specifier survives. To change the frontend: edit `crates/gui/ui/src`, then `npm install && npm run build` inside `crates/gui/ui` and commit the rebuilt `dist` with the sources.

## Performance

Phase 2 measure, code-filled corpus (100,000 Python files of real code, 1.0 GB, release build, 32-core NVMe desktop, `scripts/make_perf_corpus.py`):

| Threads | Time | Throughput |
|---|---|---|
| default (walker decides) | 1.7 s | ~60,000 files/s, ~600 MB/s |
| `--jobs 1` | 9.0 s | ~11,000 files/s |
| `--jobs 8` | 1.4 s | ~74,000 files/s |

The corpus is padded with repeated code lines, not comments: the matching engine reads every byte, so these numbers measure scanning, not I/O. The specification's target (100,000 files in under 30 s on an 8-core laptop) is met with a wide margin; the non-regression guard lands with the CI corpus (phase 7).

## Development

```bash
cargo build --workspace --exclude scancipher-gui   # headless crates (no webkit2gtk needed)
cargo test --workspace --exclude scancipher-gui
cargo build -p scancipher-gui                      # desktop app (system dependencies above)
cargo test -p scancipher-gui
cargo clippy --workspace --all-targets --exclude scancipher-gui -- -D warnings
cargo clippy -p scancipher-gui --all-targets -- -D warnings
cargo fmt --all -- --check
```

The CI mirrors this split: the headless job builds, tests and lints the workspace without the gui crate, and a dedicated gui job installs the WebKitGTK system dependencies and does the same for the application.

The fuzz crate (`fuzz/`) is detached from the workspace and requires nightly: `cargo +nightly fuzz run` from phases 3 and 4 onward.

License: MIT, see [LICENSE](LICENSE).
