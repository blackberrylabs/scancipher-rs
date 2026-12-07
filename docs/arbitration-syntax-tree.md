# Arbitration: syntax-tree confirmation with tree-sitter

Date: December 7, 2026. This is the written arbitration the specification
(section 5, section 6.2) and the roadmap ("Deepening the static engine")
require before any tree-sitter work starts. The trigger condition is met:
on the blind2 corpus the line engine measures **196/228 recall (86.0%)
with 4 of 98 clean lines flagged**, below the phase 2 thresholds, and the
arbitration must decide on written criteria: which grammars, at what
maintenance and binary cost, at what speed cost, for what measured recall
gain. Every number below was measured on this machine (AMD Ryzen 9
7950X3D, 32 logical CPUs, 61 GB RAM, rustc 1.94.0 per
`rust-toolchain.toml`, cc 13.3.0) with the commands listed in the
appendix; throwaway measurement code lived in `/tmp` and is deleted.

## 1. What the line engine cannot reach (measured on blind2)

Command: `env -u LD_LIBRARY_PATH cargo test -p scancipher-core --test
recall_blind2 -- --ignored --nocapture`. Overall recall 196/228 (86.0%),
precision on clean lines 94/98 (95.9%). Per category: quantum-risk
38/49 (77.6%), short-key 16/21 (76.2%), weak-iv 21/28 (75.0%),
insecure-randomness 18/22 (81.8%), broken-algorithm 32/35 (91.4%).
Reading all 32 misses and 4 false positives one by one, they sort into
five families, none of which a line engine can cross:

1. **Cross-line receiver and argument flow** (11 misses). The algorithm
   is named on one line, the key size on another, through a shared
   variable: `java/KeyRotationService.java` has
   `KeyPairGenerator.getInstance("RSA")` on lines 23 and 32 and the
   expected findings at the `initialize` calls, lines 24
   (`rsaGen.initialize(2048, ...)`, quantum-risk) and 33
   (`vpnGen.initialize(1024)`, short-key); `java/MqttDeviceAuth.java:51`
   (`dsaGen.initialize(1024)` two lines after `getInstance("DSA")`);
   `kt/MessageCrypto.kt:28` (`rsaGen.initialize(512)`);
   `cs/ApiAuth.cs:30` (`RsaSha256` inside a token descriptor built over
   several lines); `py/auth_service.py:51` (a key loaded from a PEM on
   earlier lines, then `key.sign(..., padding.PKCS1v15(), ...)`);
   `py/crypto_utils.py:28` (`vpn_gateway_key()` returns
   `make_rsa_key(1024)`, the parameter reaches
   `rsa.generate_private_key(key_size=bits)`), and the IV-getter
   family: a function named like an IV or nonce source that returns a
   literal (`cs/ApiAuth.cs:40` `LegacyIv() =>
   Convert.FromHexString("0011...")`, `php/EncryptionService.php:62`,
   `php/WebhookService.php:31`, `rb/api_client.rb:29`).
2. **Import aliases** (2 misses). Go `mrand "math/rand"` then
   `mrand.Intn(99999999)` at `go/legacy_import.go:38` and
   `go/middleware.go:45`: the alias hides the `math/rand` marker the
   rules match on.
3. **Multi-line literal initializers** (3 misses). `rs/legacy.rs:7`
   (`const LEGACY_IV: [u8; 16] = [` over two lines),
   `c/jwt_verify.cpp:13` (`kFixedNonce[12] = {0x00, ...}`),
   `c/secure_channel.cpp:14` (`kBoxNonce = {"ABCDEFGHijkl..."}`).
4. **Positional arguments the line cannot type** (4 misses). The key
   size is a bare argument or a range: `mbedtls_rsa_gen_key(&rsa,
   rng_feed, NULL, 2048, 65537)` (`c/firmware_crypto.c:67`),
   `createDiffieHellman(1024)` (`js/legacy_compat.ts:42`), and the
   Kotlin range draws `(0..9999).random()` (`kt/PushNotifier.kt:48`,
   `kt/ApiKeyService.kt:27` — a form the spec already lists as a known
   line-engine limit).
5. **Rule coverage gaps that a tree makes safe to close** (12
   misses). Class or constant names in code that a widened name rule
   would also fire on in prose: `new X25519Agreement()`
   (`cs/ApiAuth.cs:22`), `new Ed25519Signer()` (`cs/KeyVault.cs:33`),
   `Cipher.getInstance("ARCFOUR")` (`kt/LegacyUserStore.kt:21`),
   `KeyPairGenerator.getInstance("Ed25519")` (`kt/MessageCrypto.kt:22`),
   `EVP_PKEY_ED25519`/`EVP_PKEY_X25519` as call arguments
   (`c/jwt_verify.cpp:42`, `c/secure_channel.cpp:38`),
   `crypto_sign_ed25519_detached` (`c/secure_channel.cpp:32`),
   `createDecipheriv("rc4", key)` (`js/legacy_compat.ts:27`),
   `jwt.SigningMethodRS256` (`go/middleware.go:29`), name-matched
   secrets (`DEV_KEM_SEED`, `KEM_DEV_SEED` literals at
   `py/crypto_utils.py:12`, `rs/keys.rs:13`), and the hand-rolled RC4
   state machine (`cs/LegacyCrypto.cs:36`).

The 4 false positives are the mirror image: algorithm names inside
**string or format literals** — `log.debug("access token issued via
RS256 for {}", accountId)` (`java/TokenService.java:41`),
`log.info("push token signed with ES256 provider signature")`
(`kt/PushNotifier.kt:53`), `log.Printf("registered %s, mlkem handshake
pending", ...)` (`go/device_registry.go:37`) — plus one variable-reuse
artifact (`java/KeyRotationService.java:51`, `mlDsa.initialize(...)`
flagged through the variable name although the algorithm is detected at
its `getInstance` line already). A tree resolves all four: the first
three sit inside `string` nodes, the fourth is a receiver whose
declaration the tree can attribute.

## 2. Grammar availability (crates.io, queried 2026-12-07)

The ten language buckets need twelve grammar crates (js and ts are two
crates, c and cpp are two). One core version serves all of them: every
grammar crate below depends at runtime only on `tree-sitter-language
^0.1` (latest 0.1.9, 2026-10-08); their `tree-sitter` dependency is
dev-only, so one core version (0.27.2, MIT, released 2026-11-07) can
load all twelve.

| Bucket | Crate (exact name) | Version | License | Last release | ABI |
|---|---|---|---|---|---|
| core | `tree-sitter` | 0.27.2 | MIT | 2026-11-07 | 13..=15 |
| py | `tree-sitter-python` | 0.25.0 | MIT | 2025-09-11 | 15 |
| js | `tree-sitter-javascript` | 0.25.0 | MIT | 2025-09-01 | 15 |
| ts | `tree-sitter-typescript` | 0.23.2 | MIT | 2024-11-11 | 14 |
| java | `tree-sitter-java` | 0.23.5 | MIT | 2024-12-21 | 14 |
| kt | `tree-sitter-kotlin-ng` | 1.1.0 | MIT | 2025-01-09 | 14 |
| go | `tree-sitter-go` | 0.25.0 | MIT | 2025-08-29 | 15 |
| rs | `tree-sitter-rust` | 0.24.2 | MIT | 2026-03-27 | 15 |
| cs | `tree-sitter-c-sharp` | 0.24.0 | MIT | 2026-11-18 | 15 |
| c | `tree-sitter-c` | 0.24.2 | MIT | 2026-04-22 | 15 |
| cpp | `tree-sitter-cpp` | 0.23.4 | MIT | 2024-11-11 | 14 |
| php | `tree-sitter-php` | 0.25.2 | MIT | 2026-11-19 | 15 |
| rb | `tree-sitter-ruby` | 0.23.1 | MIT | 2024-11-11 | 14 |

All licenses are MIT, accepted by the `deny.toml` policy; nothing
needs a policy exception. The grammars report ABI 14-15, inside the
core's supported range 13..=15 (verified by loading all twelve in one
binary and printing `Language::abi_version()`).

Kotlin needs a note: the canonical `tree-sitter-kotlin` (0.3.8,
2024-08-03) still depends on tree-sitter `>=0.21, <0.23` at runtime and
cannot ride one core with the others. The community fork
`tree-sitter-kotlin-ng` 1.1.0 (MIT, 4.2M downloads) has the same
runtime shape as the rest (`tree-sitter-language ^0.1`); it parses the
whole Kotlin corpus with one error node (0.7% of a 1 MB buffer, at the
tail of a concatenated file). The roadmap's "six grammars" estimate was
pessimistic: the real count is twelve crates for ten buckets, all
buildable against one core.

Maintenance signal: typescript, cpp and ruby have had no release
since 2024-11-11 and java none since 2024-12-21, but tree-sitter
grammars change slowly and the ABI contract has not moved (13..=15 for
three years); the others released in 2025-2026. The risk is rule-file
(node kind names) drift on major grammar bumps, mitigated by pinning
exact versions in `Cargo.toml` and testing queries in table.

**Toolchain verification**: a scratch crate in `/tmp` depending on
`tree-sitter 0.27.2` plus all twelve grammars builds clean with
`cargo +1.94.0 build --release` (the workspace's pinned toolchain,
MSRV 1.94) — no warnings, no CMake, only `cc`.

## 3. Cost

Measured on scratch crates in `/tmp`, release profile matching the
workspace (`opt-level = 3`, `lto = "thin"`, `strip = true`):

| Measurement | Empty crate | Core only (+`tree-sitter`) | Core + 12 grammars |
|---|---|---|---|
| Binary size | 436,192 B | 339,000 B | 22,421,040 B |
| Clean build time | 0.06 s | 5.7 s | 6.2 s |

- **Binary size: +22.0 MB** on the release binary. The current CLI
  release binary is 11.3 MB (11,309,928 B, `target/release/scancipher-rs`
  at ad37663), so the CLI would grow to about 33 MB, three times its
  size today. (The "core only" column is smaller than the empty crate
  because the two scratch crates differ in their `main`; only the
  difference with the twelve grammars is meaningful.) This
  is the dominant cost: the parser tables are generated C. Solo-build
  attribution per grammar (solo binary minus the 331 KiB core baseline):
  go 299 KiB, javascript 492 KiB, java 494 KiB, python 543 KiB, c 682
  KiB, php 1,130 KiB, rust 1,180 KiB, typescript 1,471 KiB, ruby 2,132
  KiB, kotlin-ng 3,418 KiB, cpp 3,421 KiB, c-sharp 7,144 KiB. C#
  (7.0 MB) and cpp (3.3 MB) are the heavy tables; the ten buckets
  cannot be trimmed without dropping a bucket.
- **Build time**: +6.1 s on a clean release build (14 dependency
  crates, warm registry, 32-core machine), and the split matters: the
  tree-sitter core alone costs 5.7 s (its C runtime dominates), the
  twelve grammars add only ~0.5 s. Incremental builds are unaffected
  (the grammars do not rebuild). On the 4-vCPU CI runner expect
  roughly +60 s cold, amortized by the rust-cache.
- **C compiler**: the grammars compile C through `cc`. The default
  build already requires a C compiler and CMake (aws-lc-rs, network
  feature), so nothing changes there; the code-only profile
  (`default-features = false`) today needs no C compiler (its only
  `cc` edge is the dev-dependency rcgen -> ring), and tree-sitter would
  add that requirement to it. Accepted: the code-only profile is a
  build-time configuration, not a distribution format, and any machine
  that builds Rust release binaries has a C toolchain in practice.

## 4. Speed

Parse throughput, measured on the repository's own corpus files
concatenated to ~1 MB per language, best of 5 runs, release build:

| Language | Distinct files | Throughput | Error nodes in 1 MB |
|---|---|---|---|
| python | 945 | 17.8 MB/s | 0 |
| javascript | 15 | 15.3 MB/s | 0 |
| typescript | 12 | 16.3 MB/s | 0 |
| java | 26 | 18.1 MB/s | 0 |
| kotlin-ng | 20 | 98.4 MB/s | 1 |
| go | 1,031 | 15.8 MB/s | 0 |
| rust | 1,027 | 11.4 MB/s | 0 |
| c-sharp | 24 | 8.2 MB/s | 0 |
| c | 22 | 14.3 MB/s | 0 |
| cpp | 5 | 12.2 MB/s | 0 |
| php | 23 | 11.3 MB/s | 0 |
| ruby | 22 | 11.1 MB/s | 0 |

The honest planning number is the slow end, ~8-18 MB/s per core (the
kotlin figure is real — the parse covers the full buffer with 0.7% in
error nodes — but rests on 29 KB of distinct Kotlin repeated to 1 MB;
c-sharp at 8.2 MB/s is the safer floor).

Projected cost on the 100,000-file / 1 GB performance corpus
(`scripts/make_perf_corpus.py`, regenerated at `/tmp/load-corpus`:
100,000 files, 987.9 MB of text):

- Current scan, this machine: **0.37 s** (`files_scanned` 100,000,
  1,031 findings).
- **Parse only prefiltered candidates** (files where the line engine
  found a candidate: 1,031 files, 10.2 MB, 1.03% of the corpus — the
  generator plants a trigger in 1 of 97 files): **0.79 s of parse time
  single-threaded**, i.e. roughly 0.10-0.15 s spread over 8 cores
  inside the already-parallel walk. Projected total: ~0.5 s, a 35%
  regression on this machine, far inside the 30 s specification target
  and the CI guard's 60 s floor.
- **Parse every file**: 74.9 s of parse time single-threaded (13.2
  MB/s including per-file overhead), ~9.4 s at 8 cores, ~2.4 s at 32
  cores, and ~19 s on the CI's 4 vCPU — a 50x cost over
  candidates-only that puts the 4-vCPU guard within a factor of 3 of
  its own 60 s timeout. **Parsing only prefiltered files is the only
  defensible integration**: the tree confirms, enriches or suppresses
  what the regex already found; it never goes looking on its own.

## 5. Design proposal

**Where it lives.** A new module `crates/core/src/tree/` (parser
registry, per-language query sets, the analyses below), behind a Cargo
feature `tree` in `scancipher-core`, on by default. Rules stay TOML
data in `crates/core/rules/`; queries are data too — per-language
`.scm` files under `crates/core/queries/<lang>/`, embedded with
`include_str!` and loaded at startup, exactly like the rules. A rule
gains one optional table:

```toml
[[rule]]
id = "JAVA-KEY-001"
# ... existing fields unchanged ...
[rule.tree]
analysis = "jca_keypair"     # which tree analysis can confirm/enrich
suppress_in = ["string", "comment"]  # (a); default for every rule
```

No existing rule changes behavior unless it opts in; the regex engine
stays the prefilter and the default detector. The tree pass runs only
on files where the prefilter produced at least one candidate line.
The projection in section 4 counted files with a finding (1,031); the
literal prefilter passes a broader set, and analyses (c) and (d) need
files where no regex finding exists yet (an aliased `mrand.Intn`, an
IV array whose bytes sit on the next line). Phase 1 must measure the
real count of prefilter-passing files on the perf corpus and confirm
that each miss of families 2 and 3 passes the prefilter; the phase 4
budget (<= 1.0 s) holds even if that set is ten times larger
(10 x 0.79 s spread over the walk's cores).

**The analyses, each mapped to the measured misses:**

- **(a) String / code / comment discrimination.** For every regex
  finding, the tree says whether the matched bytes sit in a `string`,
  `comment`, or code node. This kills the three string-literal false
  positives (`java/TokenService.java:41`, `kt/PushNotifier.kt:53`,
  `go/device_registry.go:37` — a probe parse confirms each sits in a
  `string_literal` / `line_string_literal` node that is an argument of
  a log call) and the fourth through (b): `mlDsa.initialize` is a
  receiver whose algorithm was already detected at its
  `getInstance("ML-DSA-65")` line, so the finding collapses there.
  Suppression is never automatic on `string`: a `Cipher.getInstance("RC4")`
  argument is a string too, so the analysis classifies by (node kind of
  the match, node kind of the parent call), not by kind alone.
- **(b) Intra-file constant and variable propagation.** The tree
  yields, per file: variable declarations with their initializer
  (`rsaGen = KeyPairGenerator.getInstance("RSA")`), call expressions
  with receiver, name and arguments (`rsaGen.initialize(2048, ...)` at
  line 24 — probe-verified), constant assignments, and function bodies
  with their return expressions. A local, single-pass, one-level
  propagation links algorithm facts to size facts through receivers
  and named parameters. Reach: the cross-line receiver misses
  (`KeyRotationService.java:24`, `MqttDeviceAuth.java:51`,
  `MessageCrypto.kt:28`, `ApiAuth.cs:30`), the wrapper parameter
  (`py/crypto_utils.py:28`), the IV-getter returns (`cs/ApiAuth.cs:40`,
  `php/EncryptionService.php:62`, `php/WebhookService.php:31`,
  `rb/api_client.rb:29`), and the name-matched seed constants
  (`py/crypto_utils.py:12`, `rs/keys.rs:13` as declarations, not bare
  words). Inter-procedural analysis beyond one in-file call level stays
  out of scope, as the spec already arbitrates.
- **(c) Import-alias resolution.** Per file: the import table with
  aliases (`mrand "math/rand"` — probe-verified as an `import_spec`
  with alias at `go/legacy_import.go:15`) maps every qualified call to
  its package. Reach: `mrand.Intn` at `go/legacy_import.go:38` and
  `go/middleware.go:45`; the same table in Python, JS/TS and Kotlin
  (`import x as y`) both widens randomness rules safely and lets
  name-based rules fire only on genuinely imported crypto symbols.
- **(d) Multi-line literal initializers.** The tree gives the full
  span of an array / byte-string initializer bound to a key-, IV- or
  nonce-named declarator, so entropy is measured over the whole
  initializer and the finding anchors on the declaration line. Reach:
  `rs/legacy.rs:7`, `c/jwt_verify.cpp:13`, `c/secure_channel.cpp:14`,
  and it replaces the current declaration-line heuristic the spec
  documents for `byte[] ArchiveIV =`.

Two further tree facts close family 4 without any data-flow: positional
argument rules (`mbedtls_rsa_gen_key(..., 2048, 65537)`: the size is
argument index 4 of a named call — a `requires` fact in the TOML, e.g.
`analysis = "positional_size"`, function allowlist in the query file)
and the Kotlin range draw (`(0..9999).random()` is a
`range_call_expression` + `random` call the queries can name).

**Composition.** Regex first, always. The tree pass receives the
candidate lines plus the file text; per finding it returns one of:
confirm (unchanged), enrich (new fact: size, algorithm, span — e.g.
re-anchor the RSA finding to the `initialize` line where the size
becomes known), suppress (a string/comment context, an already-detected
duplicate), or add (a propagated or multi-line finding the regex could
not see, emitted with its own rule id and location). The regex result
is never silently dropped.

**Determinism.** tree-sitter parsing is deterministic for fixed
grammar and input; queries are static data; the 10 MB per-file cap
applies before parsing (files over the cap keep their regex-only
result); findings keep today's sort (path, line, rule) and the report
id derivation is untouched.

**Fallback.** If a file fails to parse (no grammar for the extension,
`ERROR` contamination above a fixed ratio, timeout), the tree pass
returns "no opinion" and the regex findings stand: the engine is never
worse than today on any file. The fallback is pinned by tests on
unparsable inputs.

## 6. Phased plan

1. **Plumbing** (feature `tree`, parser registry, twelve grammars
   pinned, `.scm` loading, candidates-only gate, fallback path).
   Exit: blind2 and holdout corpora byte-identical reports (196/228,
   94/98), perf corpus under 0.6 s on this machine, CI guard green.
2. **Discrimination** (analysis a). Exit: blind2 clean-line flags
   4 -> 0 with recall not below 196; holdout corpora show no new
   suppression errors (a hand-checked sample of 20 confirmed findings
   per language must survive). *Note (rules 2026-12.12):* the
   suppression shipped as the engine default - every rule whose
   evidence is an algorithm or API name drops its comment and
   prose-string matches, a rule's `suppress_in` stays the explicit
   per-context control and `prose_evidence` is the per-rule
   opt-out - because the reference-alias corpus measured 167
   log-string flags from the rules that had not opted in
   (docs/arbitration-token-semantics.md, section 9).
3. **Propagation, aliases, initializers** (analyses b, c, d,
   positional facts). Exit: blind2 recall >= 215/228 (94%) with
   clean-line flags still 0; per-category short-key and weak-iv recall
   >= 90%.
4. **Performance freeze.** Exit: perf corpus scan <= 1.0 s on this
   machine (vs 0.37 s today) with the tree pass on; 4-vCPU CI guard
   under its 60 s floor with margin; parse confined to candidate files
   asserted by a test.
5. **Fresh blind corpus** (blind3), written independently of the rules
   and of this document, same labeling discipline. Exit: recall >= 95%
   with clean-line precision >= 98% on blind3; the number is published
   as the engine's recall claim, replacing blind2's 86.0%. If blind3
   lands below 95%, the measured figure is published as it is, the
   misses are classified as in section 1, and 0.1.0 ships with that
   number stated; blind3 is not tuned against and rerun.

Blind2 stops being a blind corpus at phase 2: phases 2 and 3 tune
against it, so from then on it is a development set like blind and
the holdouts, and only blind3 measures.

**Risks.** Grammar maintenance: four crates unreleased for two years;
mitigated by exact version pins and query tests in table (a grammar
bump that renames a node kind fails a test, not a scan). Kotlin rides
a fork (`tree-sitter-kotlin-ng`) whose upstream may diverge; the
fallback grammar (`tree-sitter-kotlin` 0.3.8) exists but needs an
older core — a fork abandonment would force a core downgrade or a
bucket exit. Binary size +22 MB is paid by every user including the
GUI bundle; acceptable for a security scanner, but it should be stated
in the README. Query brittleness: analyses depending on node kinds are
version-coupled to the pinned crates; the feature flag allows a fast
revert. Speed risk on pathological files (minified JS) is bounded by
the candidates-only gate and the 10 MB cap.

## 7. Recommendation

Integrate tree-sitter, twelve grammars, one core, behind the `tree`
feature, parsing only prefiltered candidate files. The measured case
is one-sided: every crate needed is on crates.io, MIT, builds on the
pinned 1.94.0 toolchain against one core version; the cost is one 22 MB
binary increase and a projected scan total near 0.5 s on the reference
corpus (0.37 s today); and the blind2 misses and false positives are, on inspection
of all 36 lines, precisely the facts a tree holds (receiver flow,
import aliases, initializer spans, string vs code) — a line engine
cannot cross them by construction, which is why further regex tuning
has stopped paying. The five-phase plan retires the risk gradually:
the engine is identical at step 1, strictly better on precision at
step 2, measured against a fresh blind corpus at step 5 before any
recall claim is published.

## Appendix: commands run

- Baseline: `env -u LD_LIBRARY_PATH cargo test -p scancipher-core
  --test recall_blind2 -- --ignored --nocapture` (196/228, 4/98).
- Grammar survey: `curl -A "scancipher-arbitration-research"
  https://crates.io/api/v1/crates/<crate>` and
  `.../crates/<crate>/<version>/dependencies` for the thirteen crates.
- Toolchain and size: scratch crates in `/tmp` (`/tmp/tsbench` with
  `tree-sitter 0.27.2` + 12 grammars, `/tmp/corebench` with the core
  only, `/tmp/emptybench` empty), `cargo +1.94.0 build --release`,
  binary sizes by `stat -c %s`.
- Throughput: `/tmp/tsbench` parsing each language's corpus files
  concatenated to 1 MB, best of 5; error nodes by full-tree walk.
- Perf corpus: `python3 scripts/make_perf_corpus.py /tmp/load-corpus
  100000 10240 100`, then `./target/release/scancipher-rs --format
  json --output /tmp/load.json /tmp/load-corpus` (0.37 s, 100,000
  files, 1,031 findings), then `/tmp/tsbench corpus|full
  /tmp/load-corpus` (candidates-only 0.79 s parse for 1,031 files /
  10.2 MB; full-parse 74.9 s for 987.9 MB).
- Feasibility probe: `/tmp/tsbench` printing string, call and import
  nodes with positions for `java/KeyRotationService.java`,
  `java/TokenService.java`, `go/legacy_import.go`, `go/middleware.go`.

All scratch code and the generated corpus were in `/tmp` and are
deleted; nothing outside `docs/` was touched.
