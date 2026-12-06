# Phase 7 verification

Hardening and release: what was delivered, what the external
reviews measured, what the owner should check by hand. The phase
went through six adversarial rounds - five refusals, then
closure - and the trail is in the roadmap; this file is the
record of what the surface guarantees at closure.

## What the phase delivered

- Speed non-regression guard: a dedicated CI job on the pinned
  `ubuntu-24.04` runner (4 vCPU) generates the deterministic
  100,000-file / 1 GB load corpus with the committed generator,
  scans it with the release binary, asserts the report says
  100,000 files scanned (a regression that skips files reads as
  speed, not as failure) and fails if the scan exceeds 60 s -
  twice the specification target. Measured across six runs:
  5.1 to 6.4 s, ~15,700 to ~19,600 files/s, published in the
  README with the runner and its vCPU count.
- Cross-platform CI matrix: release build, `--version`, pinned
  fixture-scan summaries (byte-identical on the three operating
  systems) and the headless GUI suite on ubuntu-24.04, macos-15
  and windows-2025. The leg found two real defects before it
  went green: the missing `icon.ico` (tauri-build needs it for
  the Windows resource) and an engine bug - walk-relative paths
  carried OS-native backslashes on Windows, reaching the JSON
  reports, the SARIF URIs (percent-encoded as %5C), the item ids
  and breaking every `.scancipher.toml` exclusion prefix. All
  relative paths now go through one forward-slash normalizer,
  pinned by a unit test and by the Windows leg of the golden
  comparison.
- Signed distribution: a minisign keypair whose public half is
  committed (`keys/scancipher.pub`) and whose secret half lives
  on the owner machine, never in the repository or the CI;
  `scripts/sign-release.sh` (signed manifest, per-archive
  signatures), `scripts/verify-release.sh` (the complete
  verifier: signed manifest first, coverage of every directory
  entry including dotted names, checksums, per-archive
  signatures, nothing else in the directory), and a CI test that
  drives the shipped script itself - the committed two-archive
  fixture verifies green, and fabricated holes (a dozen, one per
  arm) fail it. Six review rounds sharpened this surface arm by
  arm; the details are in the roadmap trail.
- Release workflow: `release.yml` builds one tar.gz per platform
  on tag push, asserts the tag matches the built version, drafts
  the GitHub release with SHA256SUMS, and leaves the signing to
  the owner (`docs/release.md` is the runbook, from tag to
  verified download).
- Reproducible builds: `scripts/vendor.sh` vendors the locked
  workspace (824 MB, dominated by the Tauri stack - deliberately
  not committed) and writes the cargo config for a `--locked
  --offline` build, verified by building and scanning from the
  vendored sources with no network.
- crates.io publication prepared, not executed: the dry-runs
  measured that the registry's `0.1.0-alpha.1` entries are early
  phase-1 shells, so the publish order is core, then mcp (the
  binary depends on both, and the registry mcp lacks the network
  feature the CLI requests), then the binary - each publish
  verifying its tarball against the freshly published
  dependencies. The publication and the `v0.1.0` tag are the
  owner's, at phase 9, after his audit.

## What the owner should check by hand

- The release runbook end to end on the day of the tag: bump,
  goldens, tag, workflow, download, `scripts/sign-release.sh`,
  re-upload, publish, then `scripts/verify-release.sh` on a
  fresh machine (`docs/release.md`, sections 1 to 4).
- The `shasum -a 256` branch of both scripts on a real macOS
  host: the CI matrix builds and smokes macOS but does not run
  the script-invoking tests there, and the reviews could not
  measure BSD userland behavior.
- The release workflow itself: it has never run (no tag exists);
  the packaging step was reviewed statically and its Linux half
  measured locally, but the first real tag is its first real
  run.
- The Gatekeeper first-run experience of the un-notarized macOS
  archive on a real machine (the README documents the `xattr`
  command; no review could measure it headlessly).
- An encrypted signing key: the generated key is passphrase-less
  (`minisign -C -s ~/.minisign/scancipher-rs.key` adds one); the
  runbook says when to do it, the reviews could not exercise the
  interactive prompt.

The two documented limits carried from earlier phases apply
unchanged: a directory target of the MCP server is a scan root of
its own, and the perf-guard floor is a guard on the specification
commitment, not a benchmark - its measured rate prints on every
run and the README publishes the range.
