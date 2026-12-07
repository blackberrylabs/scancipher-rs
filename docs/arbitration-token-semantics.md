# Arbitration: algorithm-token semantics over the syntax tree

Date: December 2026.

> **Adopted.** The owner validated the union C: the token layer is
> production, part of the `tree` feature, on by default. The prototype
> table was replaced by the sourced algorithm reference
> (`crates/core/data/algorithms.toml`, [algorithm-reference.md](algorithm-reference.md));
> the engine-only data (context signals, guard tokens, stop lists,
> fact call shapes) lives in `crates/core/data/token_semantics.toml`.
> Section 7 phases 1 and 2 are built, measured on the labeled, recall,
> holdout, holdout2, blind, blind2 and blind3 corpora with the
> criteria and outputs of the implementation report. This document
> keeps its prototype-era numbers as the arbitration record.

This is the written arbitration the specification
(section 6.2) requires before any token-semantic engine work starts. The
trigger is the owner's question after the blind3 run measured **271/357
recall (75.9%) at 356/357 precision (99.3%)**: *is the base design the
weakness?* The hypothesis under test: each regex rule encodes BOTH an API
shape AND an algorithm-name spelling (`MessageDigest.getInstance("SHA-1")`
vs `getInstance("SHA1")`, `Mac.getInstance("HmacSHA1")`,
`createHmac('sha1')`, `Hmac::<Sha1>`, `SHA1CryptoServiceProvider`,
`HMACMD5`), so rule coverage is the product APIs x spellings and can
never close; the same holds for fixed-seed PRNGs (`srand(42)`,
`random.seed(1337)`, `StdRng::seed_from_u64(7)`, `Random.new(1234)`). A
token layer that maps spellings to canonical algorithms would replace the
product with a sum. The prototype lives on branch
`token-semantic-arbitration` behind the non-default `token-proto` Cargo
feature; default behavior is unchanged and
`env -u LD_LIBRARY_PATH cargo test --workspace` is green with default
features. Every number below was measured on this machine (AMD Ryzen 9
7950X3D, 32 logical CPUs, 61 GB RAM, rustc 1.94.0 per
`rust-toolchain.toml`, cc 13.3.0) with the commands listed in the
appendix.

Three configurations were measured on every corpus (blind3 is a dev set
for this arbitration; corpus/blind4 was never read):

- **A** — the current engine, unchanged.
- **B** — the token-semantic layer alone: algorithm tokens from the
  syntax tree, generic semantic facts (seeding, key size, IV), plus the
  secret regex rules only (provider tokens, PEM blocks), which are
  unstructured formats outside the token idea.
- **C** — A union B.

## 1. The question, answered by the miss inventory

Of A's 86 misses on blind3, **48 are hardcoded secrets** (17/65 recall)
— an entropic weakness orthogonal to spellings, untouched by this
arbitration — and **38 are non-secret**. Configuration C closes **30 of
the 38 non-secret misses (79%)** and none of the secret misses (C keeps
A's secret rules). So the enumeration product IS the dominant weakness
for algorithm findings, but it is not the whole of the gap, and the 8
remaining non-secret misses (section 5) are structural facts neither
engine expresses today.

## 2. What the prototype is

`crates/core/src/token_proto.rs` (2,546 lines) behind
`[features] token-proto = ["tree"]`, with the data table
`crates/core/token_proto/algorithms.toml` (415 lines) and the
measurement harness `crates/core/tests/token_measure.rs` (469 lines).
Unit tests: 10 passing, 2 ignored debug probes.

**Tokenizer.** From the tree, take identifiers, type names, member
names and string literals in code position, reusing the phase-2
discrimination (not comments, not prose/log strings). Split on
camelCase humps with acronym handling (`HmacSHA1` -> `hmac`, `sha`,
`1`), attach digit runs to the preceding word (`sha1`, `rs256`,
`x25519`), split on `_`, `::`, `-`, `/`.

**Table.** One `[[algorithm]]` entry per canonical algorithm carrying
the spellings the tokenizer produces, two-token `sequences` for
separator-split forms (`sha 1`, `ed dsa`, `triple des`, `secp256 r1`),
and the full rule-field set: `category`, `severity`, `recommendation`,
`replacement`, `cwe`, `referential`, `pqc`, and a stable
`rule_id = "TOK-<CANONICAL>"`. 29 canonical algorithms are covered
(MD5, MD4, SHA-1, DES, 3DES, RC4, Blowfish, ECB, DSA, RSA, ECC, X25519,
Ed25519, Ed448, SHA-2 family, Kyber/ML-KEM, Dilithium/ML-DSA, Falcon,
SPHINCS+, ...). `[[seed_call]]` entries name seeding operations per
API; `[[key_op]]` markers name key-generation calls.

**Precision controls, as designed and measured.** Whole-token match
only (`DESCRIPTION` is not DES — the tokenizer emits `description`, no
`des` token). Spellings on the `ambiguous` list (`des`, `rsa`, `ecb`,
`ec`, `dh`, `dsa`, `p256`, ...) fire only with a crypto-context signal:
a token from `context_tokens` in the same identifier, call or receiver
(`cipher`, `key`, `encrypt`, `evp`, `openssl`, `forge`, ...), or a
crypto import in the file. One finding per line per canonical
algorithm; receiver-use duplicates collapse to the declaration.

**Semantic facts.** (a) Seeding: a `[[seed_call]]` call or constructor
with a literal or clock argument -> insecure-randomness (the
constructor distinction mattered: `mbedtls_ctr_drbg_random` with an
int argument is not a seeding). (b) Key size: an integer literal or
resolved constant passed to a `[[key_op]]` call -> short-key /
quantum-risk by threshold table, with receiver-declaration binding
(`let mut rng = StdRng::seed_from_u64(0)`), named integer arguments
(`modulusLength:`, `private_key_bits =>`) and DSA `L1024N160`
token pairs. (c) IV: an IV/nonce-position argument or IV-named
assignment target bound to a literal, a constant, a
`Buffer.alloc(n, c)` fill, or a slice of the key -> weak-iv.

**Prefilter.** The token table compiles to its own Aho-Corasick literal
gate; B's gate is the union of A's prefilter and the token literals.
On the 100,000-file perf corpus the union gate passes 1,133 files.

## 3. Measured comparison

### 3.1 Recall and clean lines per corpus

| corpus | expects / clean | A recall | B recall | C recall | A / B / C items |
|---|---|---|---|---|---|
| labeled | 32 / 0 | 32 (100%) | 26 (81.2%) | 32 (100%) | 32 / 30 / 35 |
| recall | 566 / 150 | 550 (97.2%), 0 clean | 442 (78.1%), 3 clean | 550 (97.2%), 3 clean | 718 / 672 / 877 |
| holdout | 132 / 43 | 129 (97.7%), 0 clean | 111 (84.1%), 2 clean | 129 (97.7%), 2 clean | 215 / 208 / 266 |
| holdout2 | 171 / 54 | 171 (100%), 0 clean | 147 (86.0%), 1 clean | 171 (100%), 1 clean | 255 / 255 / 317 |
| blind | 201 / 81 | 197 (98.0%), 1 clean | 171 (85.1%), 0 clean | 199 (99.0%), 1 clean | 324 / 292 / 396 |
| blind2 | 228 / 98 | 228 (100%), 0 clean | 194 (85.1%), 1 clean | 228 (100%), 1 clean | 359 / 421 / 505 |
| blind3 (dev) | 357 / 139 | 271 (75.9%), 1 clean | 270 (75.6%), 2 clean | 301 (84.3%), 2 clean | 479 / 565 / 691 |

Reading: C never loses to A on any corpus and gains where the corpora
were not tuned against A's rules (blind3 +8.4 points, blind +1 line).
B alone matches A only on blind3 — on the corpora the rules were tuned
against, B is 9 to 22 points behind. B is a complement, not a
replacement. The clean-line cost of C over A across the six labeled
corpora is 10 vs 2 flagged clean lines out of 546 (all nine B
clean-line flags, plus A's existing one).

The baseline harness reproduces A exactly: the repo's own
`recall_blind3` test measures 271/357 (75.9%), identical to the
arbitration harness's A.

### 3.2 blind3 detail (dev set)

Per category, A / B / C:

| category | A | B | C |
|---|---|---|---|
| broken-algorithm | 67/80 | 80/80 | 80/80 |
| deprecated-algorithm | 28/28 | 28/28 | 28/28 |
| hardcoded-secret | 17/65 | 17/65 | 17/65 |
| insecure-randomness | 21/31 | 21/31 | 30/31 |
| pqc-detected | 18/19 | 18/19 | 19/19 |
| quantum-risk | 41/44 | 38/44 | 44/44 |
| short-key | 18/21 | 15/21 | 19/21 |
| weak-iv | 30/36 | 33/36 | 33/36 |
| weak-mode | 31/33 | 20/33 | 31/33 |

Per language, A / B / C: c 27/30/30 of 33, cs 23/24/28 of 35, go 31/28/32
of 36, java 28/26/30 of 35, js 28/31/33 of 40, kt 22/22/24 of 31, php
28/24/30 of 35, py 33/33/35 of 41, rb 25/29/29 of 34, rs 26/23/30 of 37.
The largest C gains are exactly the spelling-product categories:
broken-algorithm +13 (now perfect), quantum-risk +3, weak-iv +3,
insecure-randomness +9 (generic seeding facts catch PRNGs the RND-*
rules never enumerated).

### 3.3 The healthy corpus, every added item verdict

A produces 84 items on the healthy corpus (2 known false positives per
ORIGINS.md); B produces 71; C produces 126. B adds 42 items over A, each
verdicted by hand:

True (31):

- django password-hasher and checksum machinery, MD5/SHA-1 (25 items:
  the `MD5PasswordHasher`/`SHA1PasswordHasher` declarations and their
  use sites across `global_settings`, `hashers`, `storage`,
  `filebased`, `cache`, `sqlite3`, `db.backends`, `models.functions`,
  `utils.cache`) — an insecure-hash exposure a product of API shape x
  spelling cannot enumerate, and exactly the class blind3 misses;
- `webhook.go:236` — a committed RSA private key in a test fixture
  (quantum-risk);
- five `Xoshiro128StarStar::seed_from_u64(0)` fixed-seed PRNGs in a
  Rust builtin test.

False (11):

- four EdDSA algorithm names inside OpenAPI/swagger doc strings in k8s
  annotations (documentation position; the discriminator's string
  classification does not know Go tag strings);
- six `ec` variables in `establishing_controller.go` — the ambiguous
  `ec` token with a crypto-context signal from an `elliptic`-family
  import, but the variables are error-chain carriers;
- one django CSP `NONCE` sentinel string.

So the healthy-corpus false-positive rate of C is 13 per ~2,900 files
(~4.5/1000) against A's 2 (~1/1000, the roadmap target) — the
measured precision price of the union.

### 3.4 Perf (100,000 files, 1.03 GB, best of 3)

| configuration | default | `--jobs 1` |
|---|---|---|
| A (current CLI) | 0.52 s | 4.50 s |
| B (token harness) | 0.60 s | 5.99 s |
| token gate walk alone | 0.30 s | 3.17 s |

A matches the SPEC reference (0.49 s / 4.3 s). C is A plus the token
pass on union-gated files, bounded by B's pipeline: about **+18%
default, +33% single-threaded** over A.

## 4. Precision failure modes found, and their mitigations

Nine B clean-line flags across the labeled corpora, classed:

- **F1 — algorithm token in a non-crypto string** (4 of 9):
  `content_md5` columns, `md5` inside URL strings (`lookalikes.py:5,6`,
  `session_store.js:8`, `vault.cpp:12`). Mitigation: the context signal
  must also consider string position — today prose strings are
  excluded by the discriminator but column/URL strings in code
  position are not. A stricter `context_tokens` list for the
  string-literal case is a data change.
- **F2 — defensive function** (1 of 9): `checkRsaStrength` — a guard
  naming the algorithm it checks. Mitigation: a guard-token list
  (`check`, `verify`, `validate`, `test` + algorithm) as data.
- **F3 — receiver-use duplicate** (1 of 9): `mlDsa.initialize` flagged
  where A collapses the receiver to its declaration. Mitigation
  exists in the prototype for some grammars; extending
  receiver-binding to Java call chains is implementation, not design.
- **F4 — Kotlin `Log.i`/`Log.d` prose gap** (2 of 9): the
  discriminator's query-string allowlist does not know Kotlin's
  `Log.i/d` calls. This is a data fix to the phase-2 allowlist and
  benefits both engines.
- One arguable true: `openssl_legacy.rs:19` — a `Dsa` 2048-bit
  generate call A also covers; the label disagrees with both.

Bugs found and fixed during iteration, recorded as the design's actual
failure modes: constructor flag not enforced
(`mbedtls_ctr_drbg_random` with an int argument), `generateSeed` read
as a seeding, a bare key argument read as an IV slice,
`AesGcm(key, 16)` tag-length int read as an IV, an algorithm-name
string argument read as an IV, the bigram `rc 4` matching inside
`_rc_4` forms, and prefilter leaks (`de` -> `def`, bare digit tokens
160/448/768/512, `none_of` and key-op markers passing the gate).

## 5. What the token layer cannot express

Per-rule coverage of B over A's catches, aggregated over the six
labeled corpora: **45 non-secret rules fully covered** (every catch
reproduced — MD5-CALL 101/101, RSA-GEN 49/49, RSA-JWT 22/22, ECB-JAVA
18/18, QUANTUM-RB-PKEY 30/30, ...), **33 partially covered** (SHA1-CALL
90/92, ECB-MODE 83/106, WEAK-IV-CONST 125/131, RC4-CALL 77/79,
BLOWFISH-GENERIC 84/87, DES-CALL 58/64, SHORTKEY-ASYM 61/74, ...), and
**16 not covered at all**:

| rule | catches |
|---|---|
| CBC-NO-MAC | 0/98 |
| RND-PHP | 0/17 |
| RS-BLOCK-ECB | 0/16 |
| GO-ECB-MANUAL | 0/13 |
| RND-RB | 0/10 |
| QUANTUM-PHP-SODIUM-SIGN | 0/7 |
| WEAK-IV-GETTER | 0/5 |
| RSA-LIB | 0/5 |
| RND-KT-RANGE | 0/4 |
| QUANTUM-JCA-EC-INIT | 0/4 |
| GO-ECB-PLAIN-ARGS | 0/4 |
| QUANTUM-PHP-SODIUM-KX | 0/3 |
| JCA-AES-DEFAULT | 0/3 |
| SHORTKEY-JCA | 0/2 |
| QUANTUM-RING-CONST | 0/2 |
| QUANTUM-PY-RSA-SIGN | 0/1 |

The gap families are structural: hand-rolled ECB loop bodies and
plaintext-argument ECB calls (the mode is the code's shape, not a
token), CBC-without-MAC, generator use without a seeding site
(`mt_rand`, `Math.random`, `rand.sample`, range draws), API families
where the algorithm is not named at the site (`sodium_crypto_sign`,
`Cipher.getInstance("AES")` defaulting to ECB, `ring` constants,
`crypto/rsa` imports), IV getters, and algorithm-carrying types used
without a spelling (`SigningKey`). Regex stays for these families, for
provider tokens and PEM blocks, and as the prefilter.

## 6. Design proposal, if adopted

- **One data table**, the prototype's `algorithms.toml` promoted to
  `rules/algorithms.toml`: canonical algorithms with spellings,
  sequences, ambiguous flags, context tokens, seed calls, key ops, and
  the full CBOM field set (category, severity, recommendation,
  replacement, CWE, referential, PQC state) — so a token finding
  produces the same report shape as a rule finding.
- **Module layout**: the prototype's `token_proto.rs` folded into
  `crates/core/src/` as `token/` (tokenizer, table, facts, scanner)
  behind the existing `tree` feature; parsing only files that pass the
  union prefilter, whose literal set is compiled from the same table —
  one source of truth for gate and detection.
- **Report ids**: `TOK-<CANONICAL>` per canonical algorithm, one
  finding per line per canonical. Ids are stable across spelling and
  API variants by construction — a `TOK-SHA1` finding fires for
  `SHA-1`, `sha1` and `HmacSHA1` alike, where today three rules can
  disagree. Existing rule ids are unchanged where regex stays.
- **Profiles**: the ambiguous gating is table-driven; a strict
  profile drops ambiguous spellings entirely (measured effect: the
  `ec`-family false positives disappear, with the `ec`-family true
  positives — small in the corpora — lost with them).
- **Refinements not in the prototype**: first-use anchoring and noise
  collapse (the 25 true django items are one root cause reported 25
  times), and the F1 string-position and F2 guard-token mitigations
  as data.

## 7. Migration plan with exit criteria

1. **Land the layer dark** (the state of this branch): token module
   behind `token-proto`, default behavior identical. Exit: workspace
   tests green, harness measures A unchanged on all corpora.
2. **Union default**: C becomes the default engine, all rules kept.
   Exit: a fresh blind corpus (blind4, being written separately)
   measures C at least +5 recall points over A with clean-flag growth
   within +2/1000 files and perf within +20% of A. If blind4 does not
   confirm, stop here — the arbitration numbers on the dev set do not
   publish.
3. **Prune**: retire the 45 fully-covered rules (keep their ids in the
   table as aliases where the id is referenced). Exit: no recall or
   precision loss on any corpus after pruning.
4. **Fold spellings**: move remaining per-spelling rules' patterns
   into the table where tokens cover them; regex remains for section
   5's families. Exit: rule count measurably down, corpora unchanged.

## 8. Recommendation

**Adopt partially: ship the union (C), keep the regex engine for what
it alone expresses.**

The numbers: C is equal or better than A on all seven corpora — +8.4
recall points on blind3 (75.9% -> 84.3%), +1 line on blind, +9
insecure-randomness and +13 broken-algorithm lines on blind3 — at a
measured cost of 10 vs 2 clean lines flagged across 546 labeled clean
lines, 13 vs 2 healthy items (~4.5 vs ~1 per 1000 files), and +18% /
+33% scan time. B alone is 9-22 points behind A on the tuned corpora
and cannot replace it: 16 rule families express facts tokens cannot
(section 5). The question "is the base design the weakness?" resolves
to: the base design's weakness is the API x spelling enumeration, and
the token layer closes 79% of the non-secret misses it causes; the
secret category (48 of 86 blind3 misses) and the 16 structural families
need different instruments. The precision failures found are data
fixes (string-position gating, guard tokens, the Kotlin log allowlist)
except F3, which is implementation; none are open design risks.

## 9. Adoption measurement (December 7, 2026, at rules 2026-12.11)

Two measurements, both against the line engine A of the same build,
after the catalog round and the secrets round of the rule table (both
merged into this branch) saturated the development corpora.

### The development corpora

A now measures 357/357 on blind3 (0/139 clean), 228/228 on blind2,
197/201 on blind, 129/132 on holdout and 171/171 on holdout2 - the
development set no longer separates the engines, by design of the
rounds that closed it. The union C matches A everywhere and still
adds where the rules do not reach: 564/567 vs 563/567 on the recall
corpus and 199/201 vs 197/201 on blind, with 0 clean lines flagged
on every corpus. The healthy corpus carries 35 added true detections
(django's MD5/SHA-1/SHA-224 hasher, checksum and database-function
machinery, five fixed-seed PRNGs) and no added false positive, each
verdicted in corpus/healthy/ORIGINS.md; the perf corpus measures
the union at 0.56 s default and 4.87 s single-threaded against the
line engine's 0.49 to 0.50 s and 4.21 to 4.24 s, about 14 percent,
inside the 20 percent budget.

### The reference-alias corpus

With the development set saturated, the union's remaining cost needs
a different instrument: corpus/reference-aliases
(scripts/make_reference_alias_corpus.py) generates one realistic
code line per alias per ecosystem from the reference - every
non-`ok` row's aliases as expect lines with the row's category,
every `ok` row's aliases as clean code lines, and every non-`ok`
alias once in a log string and once in a comment as clean. 584
expect lines, 1546 clean lines, nine language files. The asserting
test is crates/core/tests/reference_aliases.rs.

| | A (line engine) | C (union) |
|---|---|---|
| Overall recall | 305/584 (52.2%) | 516/584 (88.4%) |
| broken-algorithm | 42/96 | 90/96 |
| deprecated-algorithm | 38/102 | 89/102 |
| insecure-randomness | 10/34 | 24/34 |
| pqc-detected | 56/87 | 83/87 |
| quantum-risk | 97/185 | 158/185 |
| short-key | 36/46 | 44/46 |
| weak-mode | 26/34 | 28/34 |

Per ecosystem (A -> C): c 15/33 -> 30/33, dotnet 24/40 -> 37/40,
generic 73/169 -> 138/169, go 14/24 -> 16/24, java 38/61 -> 56/61,
jose 18/27 -> 25/27, node 11/14 -> 13/14, openssl 27/56 -> 53/56,
php 14/19 -> 18/19, python 26/45 -> 39/45, ruby 13/17 -> 16/17,
rust 9/33 -> 31/33, ssh 23/46 -> 44/46.

C catches 211 aliases A misses; A catches none that C misses. The
largest A gaps the union closes are the C library surface
(`mbedtls_*`, `EVP_PKEY_*`, `crypto_kx`), the .NET provider classes
(`RC2CryptoServiceProvider`, `RSACng`, `ECDsa`), the RustCrypto
crates (`sha1`, `des`, `cbc`), the OpenSSL cipher-name strings in
PHP, the JOSE `algorithms` lists, and the SSH preference constants.

Clean lines flagged: A 200/1546, C 202/1546. The 200 A flags are the
line engine's own precision on this surface - regex rules firing on
algorithm words inside log strings and on `ok`-row compound aliases
(a `3DES-CFB8` mode name hits the 3DES rule), pre-existing behavior
the corpus now measures. The 2 token-added flags are verdicted
arguable-true: an `ok`-row alias can name a cipher built from a
deprecated algorithm, and the token layer reports the inner
algorithm the compound genuinely uses - `IDEA-OFB` in
`openssl_encrypt` contains the deprecated IDEA, and `ES256K` in a JWT
`algorithms` list is ECDSA over secp256k1. The test pins the margin
at 2 so a wider drift fails the suite.

The misses C keeps are deliberate precision gates, not coverage
gaps: ambiguous spellings without a crypto context (`des`, `rsa`,
`ec` as bare words), import paths (a string with a `/` is a
location, never a spelling), the stop words (`crypt`, `random`,
`sha`, `seed`, `cast`) and the stop forms (`system random`, `new
random`, `cast new`). Each is measured as a miss on this corpus and
documented here; removing a gate to raise this number would cost the
healthy corpus its precision.

The answer to the round's question - does the union still earn its
cost now that the rules saturate the development corpora - is yes:
the alias surface is 36 points ahead of the rules (52.2% -> 88.4%)
at no measured precision cost, and the reference is now the single
place a new spelling must be added for the token layer to cover
every ecosystem at once.

### The reference-alias corpus after the prose-suppression default (rules 2026-12.12)

The round that made prose suppression the engine default (a match
of an algorithm or API-name rule inside a comment or a
prose-classified string is dropped, `prose_evidence` the per-rule
opt-out) re-measures the corpus, regenerated in the same round: an
`ok` reference row whose `pqc` is `vulnerable` (the NIST curves,
quantum-vulnerable per NIST IR 8547 while classically sound), an
`ok` row's alias embedding a non-`ok` canonical (`DES-CFB`,
`IDEA-OFB`, `twofish-cbc`, the JCA bare `AES` that resolves to
`AES/ECB/PKCS5Padding`) now label expect lines - the generated
label was wrong, not the engine. 653 expect, 1615 clean.

| | A (line engine) | C (union) |
|---|---|---|
| Overall recall | 336/653 (51.5%) | 550/653 (84.2%) |
| Clean lines flagged | 0/1615 | 0/1615 |

The 167 log-string flags of the 202 are gone with the prose
default; the 35 code-position flags resolved as 34 label fixes
(the corpus now expects them) and one engine fix (the
CBC-without-MAC hint no longer fires on authenticated
encrypt-then-MAC compounds, RFC 7366). The original 584-expect
surface keeps its 516 catches, and the test pins clean flags at
zero on both engines.

## Appendix: commands run

- Baseline reproduction: `env -u LD_LIBRARY_PATH cargo test -p
  scancipher-core --test recall_blind3 -- --ignored --nocapture`
  (271/357, A identical to the harness).
- A/B/C measurement per corpus (labeled, recall, holdout, holdout2,
  blind, blind2, blind3, healthy):
  `TOKEN_MEASURE_CORPUS=$PWD/corpus/<name> env -u LD_LIBRARY_PATH cargo
  test -p scancipher-core --features token-proto --test token_measure
  --release -- --ignored --nocapture measure`; the healthy run adds
  `TOKEN_MEASURE_LIST=1` to print every B-added item with its verdict.
- Rule coverage: the same harness with the `rule_coverage` test,
  aggregated over the six labeled corpora into the section 5 table.
- Unit tests: `env -u LD_LIBRARY_PATH cargo test -p scancipher-core
  --features token-proto --lib token_proto` (10 passed, 2 ignored
  probes); workspace: `env -u LD_LIBRARY_PATH cargo test --workspace`
  (all green, default features).
- Clippy: `env -u LD_LIBRARY_PATH cargo clippy -p scancipher-core
  --features token-proto --all-targets` (0 warnings).
- Perf corpus: `python3 scripts/make_perf_corpus.py /tmp/load-corpus
  100000 10240 100`; A: `./target/release/scancipher-rs --format json
  --output /tmp/load.json /tmp/load-corpus`, best of 3, default and
  `--jobs 1`; B: the token harness over the same corpus with
  `TOKEN_MEASURE_PERF` timings; gate walk from the harness timing
  output (1,133/100,000 files gated).

The prototype, its data table and the harness are committed on this
branch; nothing outside `crates/core/` and this document was touched.
