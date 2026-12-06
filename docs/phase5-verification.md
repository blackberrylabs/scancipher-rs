# Phase 5 verification: review record

The phase 5 exit criteria were verified twice by an external
adversarial reviewer (deepseek-v4-1-flash-1017, on the forfait
Mistral Vibe), each round measuring by itself rather than reading
the code. This note is the record; commit `4a821d5` is the
implementation, `03f1620` settles the first review, `727296d` the
closure nits of the re-check.

## First review (over commit 4a821d5): PHASE 5 DOES NOT CLOSE

Every exit criterion was independently reproduced: a complete
exchange with the real binary over stdin, caps measured at the
boundaries (19/20/21/99/100/101 findings), the secret searched in
the full transcript (12,561 bytes, all 6-character windows), the
CBOM revalidated against the pinned CycloneDX 1.6 schema, network
bounds probed on loopback (closed port: instant; a mute peer
accepting without answering: 20.4 s, honest CERT-ANALYSIS-SKIPPED).

One blocker: an empty entry in `SCANCIPHER_MCP_ALLOW` (``, `:`,
trailing separator) became an allowed root, and
`starts_with("")` is true for every path - the entire confinement
silently gone, with a reproduction reading `/root` and `/etc/passwd`.

Three important findings: the single-file scan loaded the
configuration of the file's own directory instead of the project
root's (profile, suppressions, salt and exclusions all diverged
from the CLI's scan of the same project); the CI step "build
without the network feature" built nothing of the sort (the cli
requests the feature explicitly); the salted finding id embedded
the 24-hex HMAC only inside a 12-hex digest - 48 observable bits
where section 8.1 promises 96.

## Re-check (over commit 03f1620): PHASE 5 CLOSES

Each fix verified by measurement, not by reading:

- 22 allow-list values: `""`, `:`, `"::::"` refuse startup with
  exit 3 and zero bytes on stdout; a tolerated trailing separator
  announces the ignored entry on stderr, and the session still
  parses (stdout carries JSON only);
- the governing root: a subdirectory file inherits the project's
  suppressions, lifetimes and salt exactly as the CLI's scan; ids
  and report ids coincide between the file scan and the directory
  scan of the same project; prefix comparison is by components
  (`app` does not match `application`);
- two mutations fail the CI step (a shortened refusal message, an
  inverted cfg), so the step is not decorative;
- the id queue is 36 hex; the last 24 were independently
  recomputed as HMAC-SHA256(salt, secret)[:24] and the first 12 as
  the context digest - no secret byte enters the id; unsalted ids
  are unchanged, so unsalted baselines survive;
- nine failure probes all surface as `isError` results with
  readable text; only an unknown tool name stays a JSON-RPC error.

Six residual minors, none touching a security property. Four
settled on the closure commit: whitespace-only allow entries are no
roots either; the network-off CI graph is genuinely network-free
(`cargo tree` shows no rustls, x509-parser or webpki-roots, the mcp
crate pins core with default features off, and the core TLS suites
are feature-gated); two comments that told less than the truth were
corrected. Two are documented limits: a directory target is a scan
root of its own and reads its own `.scancipher.toml` while a file
target reads the project root's (mirrors the CLI), and an
explicitly named file inside a hidden directory scans even though
the walk never descends into hidden directories.

Baseline note: with a project salt configured, salted finding ids
change with this phase. A `--baseline` report produced before
commit `03f1620` with a salt configured will see every salted
finding as new once; unsalted projects are unaffected.

## Final state

`cargo test --workspace` (20 suites), `cargo fmt --check`, `cargo
clippy -D warnings` (both feature configurations), `cargo deny
check` and `cargo audit` all pass at `727296d`. The manual
acceptance checklist with real clients (Claude Code, Cursor, local
Qwen) is deliberately out of CI: docs/mcp.md, last section.
