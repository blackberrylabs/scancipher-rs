# scancipher-rs

Cryptographic inventory and post-quantum compliance scanner, written in Rust. It audits a code base and a TLS endpoint, outputs results as JSON, CycloneDX 1.6 CBOM or SARIF, and runs entirely locally: no telemetry, no remote API, no report upload.

Every detected use of classical asymmetric cryptography (RSA, ECC, DH) carries its NIST replacement target (ML-KEM, ML-DSA, SLH-DSA) and its migration priority, derived from the lifetime of the data it protects.

Status: phase 1 delivered (compilable four-crate Cargo workspace, GitHub Actions CI, third-party notices). The scan engine arrives in phase 2. Steering documents:

- [docs/SPEC.md](docs/SPEC.md): the specification (v0.5), grounded in the cryptographic news of December 2026.
- [docs/ROADMAP.md](docs/ROADMAP.md): the seven-phase construction plan, with measurable exit criteria.
- [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md): third-party notices and license policy.

The four crate names (`scancipher-rs`, `scancipher-core`, `scancipher-mcp`, `scancipher-gui`) are verified available on crates.io; they will be reserved with the owner before any publication.

## Development

```bash
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

The fuzz crate (`fuzz/`) is detached from the workspace and requires nightly: `cargo +nightly fuzz run` from phases 3 and 4 onward.

License: MIT, see [LICENSE](LICENSE).
