# scancipher-rs

Cryptographic inventory and post-quantum compliance scanner, written in Rust. It audits a code base and a TLS endpoint, outputs results as JSON, CycloneDX 1.6 CBOM or SARIF, and runs entirely locally: no telemetry, no remote API, no report upload.

Every detected use of classical asymmetric cryptography (RSA, ECC, DH) carries its NIST replacement target (ML-KEM, ML-DSA, SLH-DSA) and its migration priority, derived from the lifetime of the data it protects.

Status: phase 2 in progress, static engine v1 working. `scancipher-rs .` scans a code base today: 43 embedded rules over 7 families (broken and deprecated algorithms, undersized keys, weak modes, insecure randomness, classical asymmetric cryptography, PQC detection), text and JSON output, `--explain`, `--baseline`, exit codes for CI. Steering documents:

- [docs/SPEC.md](docs/SPEC.md): the specification (v0.5), grounded in the cryptographic news of December 2026.
- [docs/ROADMAP.md](docs/ROADMAP.md): the seven-phase construction plan, with measurable exit criteria.
- [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md): third-party notices and license policy.

## Usage

```bash
scancipher-rs .                          # scan the current directory
scancipher-rs scan-repo /path/to/repo   # explicit code base scan
scancipher-rs --format json --output report.json .
scancipher-rs --explain MD5-CALL        # one rule: pattern, remedy, alternatives
scancipher-rs --baseline report.json .  # fail only on new findings (CI)
```

Exit codes: 0 clean, 1 the `--fail-severity` threshold is reached (default `high`), 2 usage error, 3 runtime error. Every classical asymmetric detection carries its NIST replacement target (ML-KEM, ML-DSA, SLH-DSA) and the report scores quantum exposure (`none`, `legacy-only`, `long-lived`, `at-risk`).

The four crate names (`scancipher`, `scancipher-rs`, `scancipher-core`, `scancipher-mcp`, `scancipher-gui`) are published on crates.io and held by the `blackberrylabs:crates` team (transfer in progress).

## Performance

Prototype measure, phase 2 (NVMe, release build): 100,000 files (~1.2 GB) scanned in 1.1 s, about 92,000 files/s and 1.1 GB/s. The specification's target (100,000 files in under 30 s on an 8-core laptop) is met with a wide margin; the non-regression guard lands with the CI corpus (phase 7).

## Development

```bash
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

The fuzz crate (`fuzz/`) is detached from the workspace and requires nightly: `cargo +nightly fuzz run` from phases 3 and 4 onward.

License: MIT, see [LICENSE](LICENSE).
