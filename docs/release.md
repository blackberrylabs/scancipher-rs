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
- Yank the five phase 1 placeholders so no consumer resolves a
  shell instead of the tool:
  `cargo yank --vers 0.1.0-alpha.1 <crate>` for `scancipher`,
  `scancipher-rs`, `scancipher-core`, `scancipher-mcp` and
  `scancipher-gui`. Yanking is reversible (`--undo`), keeps the
  name, and leaves existing lock files working; publishing `0.1.0`
  afterwards resolves to the real crates. crates.io refuses
  deletion by design, and its usage policy treats crates kept
  without real content as name squatting, so the placeholders do
  not stay installable.
- Bump the workspace version (`[workspace.package]` in
  `Cargo.toml`) to the release version, update `Cargo.lock`
  (`cargo update --workspace` rewrites the local versions), and
  regenerate the golden reports, which embed the scanner version:
  `SCANCIPHER_REGENERATE=1 cargo test -p scancipher-core` and the
  existing regeneration mechanisms of `corpus/expected/`. A tag
  `vX.Y.Z` must sit on a commit whose binary reports `X.Y.Z`: the
  archive names derive from the binary version, so a drifted tag
  would produce misnamed archives.
- The crates.io names are held, and the five `0.1.0-alpha.1`
  phase 1 shells are yanked (verified on the registry API, December
  2026): `cargo install scancipher-rs` fails cleanly instead of
  installing a shell, and nothing resolves to them. A release
  publishes `0.1.0`, a new version none of them can shadow, and
  every dependent then resolves the fresh crate from the registry.
  The metadata of that publish is already in the manifests:
  description, keywords, categories, documentation, readme, license
  and NOTICE.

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
the software is done. When it happens, the order is forced by the
dependency graph, not just core-then-cli as the roadmap sketched
it: the CLI binary depends on `scancipher-core` AND
`scancipher-mcp`, and the registry alpha of the latter lacks the
`network` feature the CLI requests, so `scancipher-mcp` must be
published too:

```bash
cargo publish --dry-run -p scancipher-core   # then without --dry-run
cargo publish --dry-run -p scancipher-mcp   # then without --dry-run
cargo publish --dry-run -p scancipher-rs     # then without --dry-run
```

Each publish verifies its tarball against the registry, so the
sequence is self-checking: `scancipher-mcp` compiles only against
the freshly published core, and the CLI only against both. With the
`0.1.0-alpha.1` shells yanked, a dry-run of `mcp` or `cli` at the
CURRENT version fails by design, and so does `cargo package` for
them: both resolve `scancipher-core = 0.1.0-alpha.1` from the
registry, and that version is yanked. Measured in December 2026.
After the version bump and the core publish the dry-runs become
meaningful, which is why the order is mandatory rather than
advisory. Check `cargo package --list` for the embedded rule files
and schemas before uploading. After all three:
`cargo install scancipher-rs` must work from the registry, and it
needs `cmake` and a C compiler, since the TLS stack builds
`aws-lc-rs`.

Three crates and no more. `scancipher-gui` and the umbrella
`scancipher` carry `publish = false` in their manifests, so a stray
`cargo publish --workspace` cannot upload them, and `cargo metadata`
shows the other three as publishable. Their names stay held on the
registry - the yanked phase 1 shells already occupy them - and that
is a reservation against squatting, not a publication plan: a Tauri
application installs from source, needing the system webview and the
committed frontend bundle, and the umbrella crate only re-exports the
engine.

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
