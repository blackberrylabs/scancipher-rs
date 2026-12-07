# Release runbook

How a scancipher-rs release is built, signed and published. The
owner drives the parts that need the minisign secret key; the CI
builds and drafts everything else.

## Overview

- The `Release` workflow (`.github/workflows/release.yml`) builds
  the CLI release binary on ubuntu-24.04, macos-15 and windows-2025,
  packages one tar.gz archive per platform (Linux x86-64, macOS
  aarch64, Windows x86-64; Windows ships a built-in tar), and drafts
  a GitHub release with the archives and `SHA256SUMS`.
- The minisign signatures are added by the owner afterwards:
  the secret key never enters the repository and never enters the
  CI. The public key is committed as `keys/scancipher.pub`.
- Users verify a release with `scripts/verify-release.sh`.

## 1. Before tagging

- Green CI on `main`, `cargo audit` clean (the supply-chain job
  checks it on every push).
- Regenerate the dependency license record and commit it with the
  release: `python3 scripts/license-record.py` writes
  `docs/dependency-licenses.md` from `cargo metadata --locked`, so
  the archive carries the license of every crate in the graph.
  `cargo deny check licenses` has already enforced the policy on
  that same lock file.
- Bump the workspace version (`[workspace.package]` in
  `Cargo.toml`) to the release version, update `Cargo.lock`
  (`cargo update --workspace` rewrites the local versions), and
  regenerate the golden reports, which embed the scanner version:
  `SCANCIPHER_REGENERATE=1 cargo test -p scancipher-core --test
  phase3 golden_reports`. The hook writes exactly what the CLI
  produces from the repository root - it scans `corpus/labeled`
  through the repository root, so `target.root` is the relative
  corpus path and the report id hashes the same bytes the CLI
  hashes, and it serializes the report the way the CLI renders it -
  and only the goldens that drifted, so unchanged timestamps stay
  put. The parity is pinned from the CLI side:
  `cargo test -p scancipher-rs --test export_parity` runs the
  binary from the repository root and fails if a committed golden
  is not the CLI's own output (the TLS goldens regenerate through
  their own hook, `SCANCIPHER_REGENERATE=1 cargo test -p
  scancipher-core --test tls`). A tag `vX.Y.Z` must sit on a commit
  whose binary reports `X.Y.Z`: the archive names derive from the
  binary version, so a drifted tag would produce misnamed archives.
- The publication metadata is in the manifests: description,
  keywords, categories, documentation, readme, license and NOTICE.
  The version requirement of `scancipher-core` and
  `scancipher-mcp` is written in two places besides
  `[workspace.package]`: `[workspace.dependencies]` in the root
  `Cargo.toml`, and the direct `scancipher-core` dependency of
  `crates/mcp/Cargo.toml` (it pins `default-features = false`). A
  bump touches all three.

## 2. Tag and build

```bash
git tag -s v0.1.0 -m "scancipher-rs 0.1.0"
git push origin v0.1.0
```

The tag triggers the `Release` workflow: per-platform archives land
in a draft release. A manual `workflow_dispatch` run builds the same
artifacts without drafting (useful to test the pipeline before a
real tag).

## 3. Sign

On the owner machine (the secret key defaults to
`~/.minisign/scancipher-rs.key`, override with
`SCANCIPHER_MINISIGN_KEY`):

```bash
gh release download v0.1.0 --draft   # the archives and SHA256SUMS
scripts/sign-release.sh <download-dir>
gh release upload v0.1.0 \
  <download-dir>/SHA256SUMS \
  <download-dir>/*.minisig --clobber
```

`sign-release.sh` refreshes `SHA256SUMS`, signs every archive and
`SHA256SUMS` itself. To protect the secret key with a passphrase
before signing: `minisign -C -s ~/.minisign/scancipher-rs.key`.

## 4. Publish and verify

```bash
gh release edit v0.1.0 --draft=false
```

On a fresh machine (the release verification a user performs). Prerequisites: `minisign` and `sha256sum` or `shasum` (macOS ships `shasum`; `brew install minisign` provides the rest), and the public key - the verifier resolves `keys/scancipher.pub` relative to itself, so clone the repository (or copy the key next to a copy of the script) before verifying:

```bash
git clone https://github.com/blackberrylabs/scancipher-rs
cd scancipher-rs
gh release download v0.1.0 --dir release-download
scripts/verify-release.sh release-download
```

The verification is complete or it fails: the manifest signature, the coverage (every entry in the directory, dotted names included, is a listed, signed archive or the manifest itself), the checksums, then every archive signature. A stray dot file in the download directory - a .DS_Store, for instance - is refused: the release directory must hold the release and nothing else, and that is the cost of the guarantee. The CLI crate pins the shipped verifier itself in CI: the `release_signing` test runs the script against the committed signed fixture and against fabricated holes.

## 5. crates.io (deferred)

The crates.io publication is deferred until the owner's audit of
the software is done. No version of the three crates exists on the
registry before `0.1.0`. Three crates are published, in the order
the dependency graph forces: the CLI binary depends on
`scancipher-core` and on `scancipher-mcp` (with its `network`
feature), and `scancipher-mcp` depends on `scancipher-core`.

First, one dry-run of the three together. Cargo packages them,
then verifies each tarball against a temporary local registry that
holds the others, so the whole chain is checked before anything is
uploaded (measured in December 2026 with cargo 1.94):

```bash
cargo publish --dry-run -p scancipher-core -p scancipher-mcp -p scancipher-rs
```

Then the uploads, one at a time, each after the owner's go:

```bash
cargo publish -p scancipher-core
cargo publish -p scancipher-mcp
cargo publish -p scancipher-rs
```

Check `cargo package --list -p scancipher-core` for the embedded
rule files and schemas before uploading. After all three:
`cargo install scancipher-rs` must work from the registry, and it
needs `cmake` and a C compiler, since the TLS stack builds
`aws-lc-rs`.

Three crates and no more. `scancipher-gui` and the umbrella
`scancipher` carry `publish = false` in their manifests, so a stray
`cargo publish --workspace` cannot upload them, and `cargo metadata`
shows the other three as publishable: a Tauri application installs
from source, needing the system webview and the committed frontend
bundle, and the umbrella crate only re-exports the engine.

## Reproducible builds

`scripts/vendor.sh` vendors every dependency of the locked
workspace and writes `.cargo/config.toml`; the build then runs
offline:

```bash
scripts/vendor.sh
cargo build --locked --offline -p scancipher-rs
```

The vendor tree is not committed (the gui crate pulls the whole
Tauri stack): reproducibility rests on the committed `Cargo.lock`
plus this script.
