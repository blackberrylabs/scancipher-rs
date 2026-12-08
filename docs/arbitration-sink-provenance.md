# Arbitration: sink-driven detection (parameter role x value provenance)

Date: December 7, 2026. This is the written arbitration the
specification requires before the sink-provenance layer can leave the
prototype stage. The question, stated generally: can detection driven
by the **role a crypto API assigns a parameter** (key, iv, nonce,
salt, seed, key_size, algorithm, id) crossed with the **provenance of
the value that reaches it** (literal, constant, decoded literal, map
element, key slice, zero buffer, PRNG output, clock, counter, unknown)
raise recall on what the engine still misses, generally rather than
per example?

The trigger condition is met. The blind4 corpus is a development set
since this arbitration began: its single blind run measured **299/342
(87.4%) recall with 4 of 156 clean lines flagged**. Reading the 43
misses one by one, they sort into families the engine cannot cross by
construction: an IV is weak because of *where its bytes come from*
(a slice of the key, a zero-filled buffer), not because of its name; a
key is hardcoded because it is *built from a literal* (plain, base64,
hex, a map entry, a byte array), whatever the variable is called; a
generator is insecure because it is *seeded with a constant or the
clock*; a signature algorithm is named by a spelling (`MD5withRSA`)
the reference's alias lists do not carry; a key size is a constant one
line and a sink argument the next. Every number below was measured on
this machine (AMD Ryzen 9 7950X3D, 32 logical CPUs, 61 GB RAM, rustc
1.94.0 per `rust-toolchain.toml`) with the commands in the appendix;
all measurement code is committed on the branch
(`crates/core/tests/sink_measure.rs`), behind the non-default
`sink` feature, and the default build is byte-identical to
`main` on every corpus measured.

Answer up front: **adopt**. The layer catches **40 of the 43 blind4
misses** (87.4% -> 99.1% recall), adds **zero clean-line flags on
every other corpus except one deliberate label disagreement**, costs
about **9% of scan time**, and its knowledge is data - an API table
built from API documentation with per-row citations, not code.

## 1. What was built

The prototype has three parts, all behind `--features sink`
(`crates/core/Cargo.toml`; the default build does not compile any of
it):

1. **The API signature table** (`crates/core/data/api_roles.toml`),
   loaded and validated once per process (`crates/core/src/sink/table.rs`).
   100 `[[call]]` rows assign a role to every parameter position of a
   crypto call: `Cipher.init(opmode, key, spec)`,
   `IvParameterSpec(iv)`, `GCMParameterSpec(tlen, iv)`,
   `SecretKeySpec(key, alg)`, Node `createCipheriv(alg, key, iv)`,
   Python `AES.new(key, mode, iv=...)` (kwargs included), Go
   `cipher.NewCBCEncrypter(block, iv)` and `aes.NewCipher(key)`,
   `hmac.New(h, key)`, .NET `CreateEncryptor(key, iv)`, Rust
   `Aes256Gcm::new(key)`, `Nonce::from_slice`,
   `cbc::Encryptor::new(key, iv)`, PHP `openssl_encrypt($d, $alg,
   $key, $opts, $iv)`, Ruby and C OpenSSL `EVP_EncryptInit_ex(ctx,
   cipher, eng, key, iv)`, Mbed TLS, libsodium. 22 `[[prng]]` rows
   name the non-cryptographic generators (`Math.random`,
   `java.util.Random`'s `next*`, `kotlin.random.Random`,
   `random.random`, Go `math/rand.*`, the `rand` crate's seeded
   constructors, C `rand`, PHP `mt_rand`, Ruby `rand`); 3 `[[setter]]`
   rows cover `.Key =`, `.IV =`, `.Nonce =` property assignments; 2
   `[[name_role]]` rows map declaration and getter names to roles
   (iv/nonce/id); 8 `[[secret_name]]` rows define the secret families
   (seed, psk, kek, hmac-material, jwt, default-credential,
   declared-key-material, map-key-material) with value gates; 8
   `[[algorithm_name]]` rows carry the `MD5withRSA`-family spellings;
   8 `[[fact]]` rows are the generic rules: `role x provenance ->
   category`. Every row cites a source key; the `[sources]` table maps
   47 keys to public API documentation URLs, fetched with plain GET
   requests. **No CrySL specifications were used**, so the CogniCrypt
   license question does not arise; the Java rows were built from the
   JCA javadoc and the Java Security Standard Algorithm Names page.

   Call rows per ecosystem: **go 14, rs 16, py 14, java 13, kt 13,
   c 14, dotnet 10, node 8, php 6, rb 4** - the main crypto APIs of
   each of the ten ecosystems, not only the blind4 shapes (the corpus
   files exercise maybe a third of the table).

2. **The provenance classifier**
   (`crates/core/src/sink/provenance.rs`): a per-file declaration
   registry (a name -> list of declarations, resolved by position, so
   shadowing across functions is honored) plus one level of in-file
   call resolution, classifying every argument into the kinds above -
   literal, converted/decoded literal, byte array, zero buffer
   (`new byte[16]`, `bytes(16)`, `Buffer.alloc(16)`, `make([]byte,16)`,
   `[0u8;16]`, `{0}`), key slice (`key[:block.BlockSize()]`,
   `Arrays.copyOf(batchKey, n)`), map element, PRNG output, clock,
   counter, or unknown. A runtime fill of a buffer (a read, a CSPRNG
   call) neutralizes its initializer - the declared value never ships.

3. **The analysis passes** (`crates/core/src/sink/analyze.rs`):
   generator marking, call-row sinks, property setters, name roles
   and secret families at declarations, and getters (an `iv`-named
   getter returning a key slice; an `id`-named getter consuming
   non-crypto randomness). The layer rides the parse the tree pass
   already produced and the walk the token layer already runs; its
   findings reuse the token layer's report shape with `SINK-` rule
   ids, and a sink finding that lands on a line an engine item (or a
   token item) of the same category already reports collapses onto
   it (`crates/core/src/scan.rs`). The union is never worse than the
   engine on any line.

## 2. The measured answer on blind4 (the development set)

Command (appendix): the `sink_measure` harness over `corpus/blind4`,
reporting three configurations from one scan: CUR (the engine
exactly - the default build, `SINK-` items dropped), P (the layer
alone), CUR+P (the union the feature build produces).

| Configuration | Recall | Clean lines flagged |
|---|---|---|
| CUR (engine, = `main`) | 299/342 (87.4%) | 4/156 (pre-existing) |
| P alone | 40/342 (11.7%) | 0/156 |
| CUR+P | **339/342 (99.1%)** | 4/156 (the same pre-existing four) |

Per category, CUR -> CUR+P:

| Category | CUR | CUR+P |
|---|---|---|
| weak-iv | 21/32 (65.6%) | 32/32 (100%) |
| hardcoded-secret | 38/55 (69.1%) | 54/55 (98.2%) |
| insecure-randomness | 31/40 (77.5%) | 39/40 (97.5%) |
| short-key | 21/23 (91.3%) | 23/23 (100%) |
| broken-algorithm | 76/79 (96.2%) | 79/79 (100%) |
| deprecated / weak-mode / pqc / quantum-risk | unchanged | unchanged |

**40 of the 43 misses caught.** By family:

- **All 11 weak-iv**: key slices (`iv := key[:block.BlockSize()]`,
  `Arrays.copyOf(batchKey, n)`, `iv=kek[:8]`), zero buffers
  (`iv := make([]byte, n)`, `static const unsigned char iv[kIvLen] =
  { 0 }`, `IV = ("\x00" * 8).b`), an iv-named getter returning a key
  slice, and a decoded literal IV (`Buffer.from("0000000000000000",
  "hex")`, anchored at the argument's line so the multiline call
  matches the label).
- **16 of 17 hardcoded-secret**: byte-array constants
  (`device_seed`, `boardPSK`), base64/base32/hex literals
  (`DEK_B64`, `LICENSE_SEED`, `TOTP_SEED`), a key role at the sink fed
  by a literal (`SecretKeySpec("audit-chain-2017"...)`,
  `StaticSecret::from([0x11u8; 32])`), a converted literal
  (`Encoding.UTF8.GetBytes(...)` shapes in the other files), a
  SecureRandom constructed from a literal, config-map entries
  (`CHANNEL_KEYS`, one finding per entry line, including the
  `process.env.KEY || "..."` fallback), and the
  default-credential family (`spring-jwt-default-signing-key-please-
  change` - a lowercase word chain, but the family requires a digit
  run for exactly this shape and this value carries one). All
  independent of the variable name.
- **8 of 9 insecure-randomness** (7 since section 11): a CSPRNG
  seeded with a constant (`random.setSeed(BOARD_SEED)`, withdrawn in
  section 11; `new SecureRandom("nonce-seed"...)`),
  a seed from a named constant (`random.seed(SAMPLE_SEED)`),
  `StepRng::new(0, 1)`, a deterministic libsodium call
  (`randombytes_buf_deterministic(out, len, boot_seed)` - seed role
  <- constant), and identifiers from non-crypto generators
  (`correlationId()` with `new java.util.Random()`, `BoardNonce()`
  with aliased `mrand.Read`, a homemade LCG over the clock).
- **All 3 signature names**: `Signature.getInstance("MD5withRSA")` and
  the SHA1withRSA spellings, resolved through the algorithm
  reference's canonicals (the `[[algorithm_name]]` rows; at adoption
  these spellings move into the reference's alias lists, section 7).
- **Both 2 short-key**: size-named constants below the reference
  threshold reaching `EVP_PKEY_CTX_set_rsa_keygen_bits` and
  `RSA.Create` (`kTicketRsaBits=1024`, `LegacyRsaBits=1024`),
  anchored at the declaration the label names.

**The 3 not caught, with reasons:**

1. `c/crypto/box.c:92` (quantum-risk, `crypto_scalarmult`): the
   libsodium call is an X25519 key agreement; the layer is silent
   because this is a **reference-alias data gap** in the engine's
   algorithm table, not a role x provenance question. The row could be
   added to `api_roles.toml` - but the fix belongs in
   `crates/core/data/algorithms.toml` (an alias row for
   `crypto_scalarmult`), which the engine's own reference resolution
   would then catch on `main`. Out of this layer's scope by design.
2. `cs/DataProtection.cs:17` (hardcoded-secret): the value IS caught -
   the family fires on the `data-protection-key-0000000000001`
   literal - but the layer anchors a declaration-anchored finding at
   the declaration's first line (16) while the label anchors at the
   literal's line (17). An **anchor-discipline disagreement**, not a
   detection gap; the same file's `Iv` (lines 18-19) matches because
   its declaration and literal sit where both disciplines agree. At
   adoption the corpus labels or the anchor rule must pick one
   discipline (section 7, exit criterion).
3. `rs/handshake/wire.rs:71` (insecure-randomness,
   `ChaCha20Rng::from_seed([seed; 32])`): the seed is a **function
   parameter**; its provenance is unknown without interprocedural
   analysis. The layer is one level of in-file resolution by design
   (the same budget as the existing propagation analysis); the
   caller, three functions up, holds the constant. Interprocedural
   provenance is a separate arbitration.

P alone catches 40 expects and flags **no** clean line: the layer's
facts are strictly additive; they either match a miss or add a finding
on a line no label marks.

## 3. Every other corpus, measured the same way

| Corpus | CUR recall | CUR+P recall | P clean flags | P adds over CUR |
|---|---|---|---|---|
| labeled | 32/32 (100%) | 32/32 | 0 | 0 |
| recall | 563/567 (99.3%) | 563/567 | 1 (see below) | 2 |
| holdout | 129/132 (97.7%) | **130/132 (98.5%)** | 0 | 2 |
| holdout2 | 171/171 (100%) | 171/171 | 0 | 1 |
| blind | 199/201 (99.0%) | 199/201 | 0 | 0 |
| blind2 | 228/228 (100%) | 228/228 | 0 | 0 |
| blind3 | 357/357 (100%) | 357/357 | 0 | 4 |
| blind4 (dev) | 299/342 (87.4%) | **339/342 (99.1%)** | 0 | 48 |
| catalog | 251/251 (100%) | 251/251 | 0 | 0 |
| secrets-matrix | 32/32 (100%) | 32/32 | 0 | 0 |
| reference-aliases | 550/653 (84.2%) | 550/653 | 0 | 2 |
| healthy (2,906 files) | 118 items | 118 items | - | **0** |

Reading every added item:

- **healthy: 0 additions.** The three the layer first produced
  (Django's `natural_key.dependencies = ["contenttypes..."]` list read
  as declared key material; lorem ipsum's `random.sample(WORDS, c)`
  read as a seeded constructor; libm's `SEED_ENV = "LIBM_SEED"` read
  as seed material) were fixed, and each fix is a regression test.
  The false-positive rate on healthy stays at the engine's measured
  2 (0.69 per 1,000 files); the layer adds none.
- **recall: 1 clean flag, and it is a label disagreement, not a
  false positive.** `go/manual_ecb.go:41` is
  `nonce := make([]byte, gcm.NonceSize())` fed straight to
  `gcm.Seal(nonce, nonce, ...)` with no fill anywhere: an all-zero
  GCM nonce, which is a real vulnerability (CWE-1204 at best, nonce
  reuse at worst), but the label marks the line clean - the file's
  point is the manual-ECB functions, and the "modern" GCM function
  was written without its `io.ReadFull`. The layer is right and the
  label is wrong, but the arbitration records it as a disagreement
  to settle at adoption, not silently. The same shape at
  `go/ciphers_legacy.go:35` (unlabeled) is the second add.
- **holdout: +1 expect caught** (the one P catch: an insecure-
  randomness miss), plus two adds on unlabeled lines, both defensible
  true positives: `go/vault.go:22` (a nonce later filled with
  `mrand.Read` - the layer reports the predictable IV; the label's
  expect for the same defect sits on the `mrand` line, which the
  engine still misses for its own reasons) and `rs/keys.rs:30` (a
  session token from the system clock).
- **holdout2: 1 add**, `rs/legacy_ciphers.rs:9`, a hardcoded
  session key the labels do not mention - a true positive the file's
  comment confirms ("Keys the 2020 incident response runbook pinned
  in code").
- **blind3: 4 adds, all true positives**: a reused-IV copy
  (`ReusedIV`), a legacy `Random` identifier, a legacy nonce getter,
  and - after the setter pass was fixed - `cipher.iv = LEGACY_DES_KEY`
  in Ruby (the DES key reused as the IV, anchored at the constant's
  declaration).
- **reference-aliases: 2 adds**, the `MD5withRSA` and `SHA1withRSA`
  literal spellings in `java/reference_aliases.java` - the same alias
  gap the blind4 signature names exposed; true positives on unlabeled
  lines.
- **labeled, catalog, secrets-matrix, blind, blind2: no additions.**

CUR matches `main` exactly on every corpus (the harness restricts the
default build's report to non-`SINK-` items and the totals equal the
recorded baselines), so the union deltas above are entirely the
layer's.

## 4. Failure modes found while measuring, and their mitigations

These are the bugs the measurement itself caught - the honest cost
list of the approach, and the reason each guard exists:

1. **Subset callee matching over-fires** (the multiset cover). A row
   whose tokens are a subset of the call's matches: the C `rand` prng
   row matched `RAND_bytes` (a cryptographic generator) and flagged
   every `RAND_bytes` call as insecure; the legacy 4-argument
   `EVP_EncryptInit` row matched `EVP_EncryptInit_ex` and read the
   `_ex` call's key position as an IV; `SecureRandom`-as-constructor
   matched `secureRandom.generateSeed(12)` and read the byte count as
   a seed; Python `Random(seed)` matched `random.sample(WORDS, c)`.
   Mitigation: per-row `callee_none` exclusion tokens, sourced from
   the same API documentation as the row (`RAND_bytes` excludes the C
   `rand` row; `ex` excludes the legacy EVP row; the `SecureRandom`
   and `Random` rows exclude the documented method families). This is
   the recurring failure mode of token-subset matching; every new row
   must be reviewed against the same table's longer spellings.
2. **Chained invocations leak their "arguments".** The walk records
   `x.CreateEncryptor().TransformFinalBlock(payload, 0, len)` with the
   callee up to the first paren and the rest of the chain as its args;
   positional roles then read `0` (an offset) as the IV. Mitigation:
   an args-text well-formedness guard (a closing paren at depth zero
   means chain, not arguments) plus the rule that an integer in an
   iv/nonce position is a length, never material.
3. **A fill on a temporary receiver is invisible.** The walk has no
   fact for `.fill(&mut nonce)` when the receiver is
   `SystemRandom::new()` - ring's documented idiom - so the zero
   initializer of `nonce` looked like a zero IV. Mitigation: the
   chain text is scanned for fill-shaped inner calls, and decorated
   arguments (`&mut x`, `ref x`, `*x`) resolve to the name they
   decorate.
4. **A neutralizing fill must neutralize everywhere.** The secure
   fill marks the declaration, but the name-role pass classified the
   declaration's initializer directly and still flagged
   `io.ReadFull(rand.Reader, nonce)` shapes. Mitigation: the
   secure-fill flag is checked in every pass that reads a
   declaration's initializer.
5. **A name token buried mid-name is not a role.**
   `decryptFixedNonceAes` (returns the plaintext) matched the
   nonce role and reported its output buffer as a weak IV;
   `fresh_nonce` returning `0` read as a zero IV. Mitigation: a
   getter's name must END in the role token (`fresh_nonce`,
   `ReusedIV`, `legacySessionToken` all do), and an integer return is
   never IV material.
6. **A quoted word inside brackets is a string list, not bytes.**
   `natural_key.dependencies = ["contenttypes.contenttype"]` read as
   a 23-byte declared key. Mitigation: quoted elements of an array
   initializer are byte material only when zero-shaped; and the
   label heuristic (a chain of plain words) now covers
   SCREAMING_SNAKE names (`LIBM_SEED`), so an environment-variable
   name is a label, while material with a digit run
   (`JBSWY3DPEHPK3PXP`, `vector-000000001`) never is.
7. **The receiver list of a setter row names alternatives, not a
   conjunction.** The `.Key =` / `.IV =` rows listed
   `[aes, cipher, des, rc2, tripledes, rijndael]` and the match
   required ALL tokens in one receiver - so the setter pass never
   fired at all (found by the unit tests, fixed to ANY, and the
   corpora confirm the Ruby `.iv =` shapes now fire with no new
   clean-line flag anywhere).
8. **Two passes can name one fact twice.** A declaration matching
   both a secret family and a key name-role produced two findings on
   one line. Mitigation: intra-layer collapse on
   (line, category) - one fact, one finding.

The pattern in the list: every failure was a data-shape assumption
(token subsets, argument lists, name tokens, array shapes) that the
measurement falsified, and each fix is a guard with a comment, a
sourced data change, or a unit test - not a per-corpus exception. The
detection logic and the data of the layer
(`crates/core/src/sink/{analyze,provenance,table}.rs`,
`crates/core/data/api_roles.toml`) match on no corpus file name,
corpus identifier or line number, and their comments use neutral
examples (public API names aside, which corpora naturally share). The
tests are different: some unit-test fixtures of
`crates/core/src/sink/mod.rs` reproduce shapes and names found while
measuring (`LIBM_SEED`, `JBSWY3DPEHPK3PXP`, `vector-000000001`,
`contenttypes.contenttype`) as regressions; each has an
independent-form test beside it. This document quotes corpus lines
because it reports measurements on them.

## 5. Speed

`python3 scripts/make_perf_corpus.py /tmp/sink-perf-100k 100000 10240
100` (100,000 files, 10,240 bytes each), best of 3:

| Configuration | default jobs | `--jobs 1` |
|---|---|---|
| CUR (default build = `main`) | 0.563 s | 5.115 s |
| CUR+P (`sink`) | 0.611 s | 5.600 s |
| overhead | +0.048 s (+8.5%) | +0.49 s (+9.5%) |

The layer runs on the parse and walk the scan already produces (its
one extra walk is the token layer's own), so the cost is the
classification passes over the files that pass the token gate - about
9% of wall time on this corpus, of which most is the declaration
registry build on the gated files.

## 6. Precision analysis on healthy

The layer adds **0 items** to the healthy corpus (2,906 vendored
files from Django, Kubernetes and rust-lang). The engine's measured
false-positive count there (2, 0.69 per 1,000 files, ORIGINS.md) is
unchanged: the sink layer flags nothing on those files, after the
three initial findings were fixed and turned into regression tests
(section 4, items 5-6 and the Python `Random` exclusions). The roadmap
threshold (at most one false positive per 1,000 files) holds with the
engine's existing margin.

## 7. Design if adopted

- **Rule ids.** `SINK-<SUBJECT>-<CATEGORY>`, stable from day one:
  the subject is the role-shaped material (`IV`, `KEY`, `PRNG`,
  `IDENTIFIER`, `SEED`, `PSK`, `KEK`, `HMAC-MATERIAL`, `MAP-KEY-
  MATERIAL`, `DECLARED-KEY-MATERIAL`, `DEFAULT-CREDENTIAL`, the
  canonical algorithm name for the `algorithm` role, `RSA` for
  short-key), the category the existing report vocabulary
  (`WEAK-IV`, `HARDCODED-SECRET`, `INSECURE-RANDOMNESS`,
  `SHORT-KEY`, `BROKEN-ALGORITHM`). One fact, one id; the
  intra-layer collapse guarantees a line+category pair carries one
  finding.
- **Report fields.** The findings already carry the full field set:
  title and recommendation written per category x provenance (a
  non-crypto randomness for an identifier recommends the platform
  generator; a PRNG seeded with a constant recommends reseeding from
  the CSPRNG; a hardcoded secret recommends the secret manager and
  rotation), severity and CWE from the fact table, the subject as the
  `algorithm` field (e.g. "IV", "Symmetric key", the canonical), and
  the evidence span at the anchor.
- **Anchoring discipline.** A finding anchors where the weakness is
  visible: at the sink argument for inline values, at the
  declaration's line for values that flow through a name, per-entry
  for map literals. The blind4 label set follows the same discipline
  except one case (DataProtection.cs, section 2); at adoption the
  corpus label should move (the declaration line is the line a
  reviewer opens).
- **The data contract.** `api_roles.toml` sits next to
  `algorithms.toml`, follows its citation discipline (per-row
  `source` keys, fetched with plain GET requests, date-stamped), and
  validates at load: unknown roles, provenances, ecosystems or
  anchors are load errors, not silent skips. The `callee_none`
  exclusions are part of the row's contract and must be reviewed
  whenever a row's family gains spellings.
- **Signature spellings move to the reference at adoption.** The 8
  `[[algorithm_name]]` rows (`MD5withRSA`, `SHA1withRSA`, ...) exist
  so the prototype leaves the default engine untouched; at adoption
  they become alias entries in `crates/core/data/algorithms.toml` and
  the prototype rows retire. The same applies to the
  `crypto_scalarmult` alias gap (section 2, miss 1), which the
  reference table should carry regardless of this layer.

## 8. Phased plan

- **Phase 1 - merge the layer feature-gated** (this branch, minus
  nothing): the table, the classifier, the passes, the tests, the
  measurement harness and this document, behind `sink`. Exit
  criteria (all met on the branch): default build byte-identical to
  `main` on all twelve corpora; `cargo test --workspace` green with
  default features and with `sink`; healthy adds 0 items;
  blind4 339/342.
- **Phase 2 - promote to default** after one full blind run (the
  next blind corpus stays untouched until then; blind4 is burned as a
  development set). Exit criteria: the new blind run measures the
  recall lift the development run predicts (the weak-iv and
  hardcoded-secret families above), the healthy false-positive rate
  stays under one per 1,000 files, and perf stays within 10% on the
  100k corpus.
- **Phase 3 - fold the data into the engine's tables**: signature
  spellings and the `crypto_scalarmult` alias into
  `algorithms.toml`; the anchor discipline settled (the
  DataProtection label and the manual_ecb.go label re-verified);
  the `SINK-` ids enter the stable-id contract. Exit criteria: the
  engine's own reference resolution catches the alias rows on
  default builds; no report consumer sees an id change.
- **Not in scope**, recorded for the next arbitration: interprocedural
  provenance (the wire.rs:71 shape), and test-file suppression for
  the added true positives in fuzzer/test files if the healthy
  corpus's known-noise class grows.

## 9. Recommendation

**Adopt.** The layer answers the question it was asked: role x
provenance raises recall on what remains - generally, not per
example - because the recall gap the engine cannot cross is exactly
a provenance question. On the development set it takes the engine
from 87.4% to 99.1% (40 of 43 misses, every family represented), it
does so without flagging one more clean line anywhere (healthy
included), its knowledge is a cited data file rather than code, and
it costs 9% of scan time. The residual risks are named and bounded:
token-subset over-matching (the recurring one - kept honest by the
`callee_none` review rule and the corpora), the anchor-discipline
labels to settle at adoption, and the interprocedural boundary the
layer deliberately does not cross. Merge feature-gated, promote
after the next blind run.

## 10. Review fixes (2026-12-07)

An independent review found three blockers, false positives on
ordinary code, table and position defects and a set of misses. A first
pass fixed them; probing that pass found it incomplete, and a second
pass closed the gaps. The feature is renamed `sink-proto` -> `sink`
and stays non-default: promotion waits for a fresh independent review.

Test names are in `sink/mod.rs` unless a file is given. "Report test"
is `tests/sink_report_redaction.rs`.

| Finding | Fix | Tests |
|---|---|---|
| B1 secret in the report | `Evidence::Secret`; the layer records the material's byte ranges, blanks them in the id context and scrubs them from every excerpt of the file | report test: `no_report_surface_carries_a_sink_secret_literal`, `neighboring_excerpts_and_multibyte_material_stay_redacted`; `tests/cli.rs`: `inline_call_secret_never_reaches_any_cli_surface` |
| B2 panic | bounded, boundary-safe slicing (including the id redaction, which still panicked on multibyte text); per-file `catch_unwind` | `ruby_separator_at_end_of_value_does_not_panic`, `the_reviewer_panic_reproducer_is_survived`, `no_panic_on_random_input`, `map_element_positions_are_exact_and_boundary_safe`; report test: `random_files_are_never_dropped`; fuzz target `sink_analyze` |
| B3 blow-up | deduplicated words, memoized resolutions, per-file budget, value-length cap | `deep_arithmetic_chain_is_bounded` |
| M1 random fills | token-sequence fill markers with the written position; fills follow the visibility rule of reads; a text encoder's `GetBytes` is not a fill | `java_filled_buffers_are_not_weak_ivs_in_the_product` (`tests/review_findings.rs`), `csharp_getbytes_fill_is_not_a_zero_iv`, `go_readfull_marks_the_buffer_not_the_reader`, `go_copy_marks_the_destination_only`, `go_put_marks_the_indexed_buffer`, `a_fill_inside_a_closure_reaches_the_outer_buffer`, `a_fill_in_a_sibling_function_does_not_reach_this_buffer`, `text_encoder_getbytes_does_not_neutralize_its_argument` |
| M2 zero allocators | exact allocators only | `randomfillsync_is_not_a_zero_alloc`, `makeiv_is_not_a_zero_alloc` |
| M3 decodes | first argument only | `buffer_from_unknown_name_is_not_a_literal`, `buffer_from_env_is_not_a_hardcoded_secret` |
| M4 dynamic parts | every concatenated part must be constant; a conversion chain must end the expression; interpolated strings are unknown | `literal_concatenated_with_env_is_unknown`, `converted_literal_plus_env_is_not_constant`, `java_converted_literal_plus_env_is_not_constant`, `template_literal_with_a_substitution_is_not_constant`, `python_f_string_is_not_constant`, `ruby_interpolation_is_not_constant`, `php_interpolation_is_not_constant`, `kotlin_interpolation_is_not_constant` |
| M5 secure generators | tokenized exclusions, applied by the classifier too; `setSeed` needs a generator receiver | `secure_random_nextint_is_not_a_seed`, `secure_random_nextlong_is_not_a_noncrypto_id`, `numpy_permutation_is_not_a_seed`, `python_randbytes_is_not_a_seed`, `tensorflow_random_normal_is_not_a_seed`, `csharp_random_shared_next_is_not_a_seed`, `secrets_systemrandom_is_not_a_noncrypto_generator`, `setseed_requires_a_prng_receiver` |
| M6 scope | nearest enclosing declaration, parameters shadow (C/C++ declarators and bare arrow parameters included), case kept | `a_parameter_does_not_resolve_to_another_functions_constant`, `every_declaration_is_evaluated_independently`, `different_case_names_do_not_resolve`, `c_parameter_shadows_the_file_constant`, `cpp_parameter_shadows_the_file_constant`, `bare_arrow_parameter_shadows_the_file_constant`, `enclosing_function_parameter_shadows_the_file_constant` |
| M7 generic names | excluded name spaces; a constant key is a selection, not a slice | `cache_key_is_not_declared_key_material`, `default_sort_key_is_not_declared_key_material`, `sort_keys_map_is_not_key_material`, `hmac_header_is_not_hmac_material`, `a_map_selection_is_not_a_key_slice`, `angle_bracket_placeholder_is_not_material` |
| M8 setters | whole property name | `setters_require_the_whole_property_name` |
| M9 encryptors | the mode must be in the type path | `stream_encryptor_is_not_a_block_mode_encryptor` |
| M10 libsodium | six rows checked against doc.libsodium.org | `table.rs`: `libsodium_aead_rows_carry_nine_arguments`, `libsodium_rows_match_the_documented_prototypes`, `every_call_rows_positions_match_its_signature` |
| M11 positions | real argument start; array-entry and map-entry offsets counted once | `multiline_call_positions_are_exact_javascript`, `multiline_call_positions_are_exact_java`, `multiline_call_positions_are_exact_go`, `multiline_call_positions_are_exact_c_with_comments`, `multiline_call_positions_are_exact_python`, `multiline_call_positions_are_exact_csharp`, `multiline_array_entry_positions_are_exact_php`, `map_element_positions_are_exact_and_boundary_safe` |
| Misses | Go byte slices, Rust lifetime constants, CryptoJS, PHP `private_key_bits` | `go_byte_slice_literal_key`, `go_hmac_with_byte_slice_key`, `rust_lifetime_const_is_read`, `cryptojs_hmacsha256_key`, `php_private_key_bits_below_the_threshold` |
| `ecdsa.GenerateKey` | (curve, rand), per the Go source | `table.rs`: `go_ecdsa_row_follows_the_source_signature` |
| Source dates and URLs | corrected | `table.rs`: `sources_are_well_formed_and_not_dated_in_the_future` |
| Declaration/call duplicate | the sink item collapses onto the engine or token item of the consuming line | report test: `declaration_and_call_line_findings_collapse` |

The per-file `catch_unwind` has no test of its own: no input is known
to panic any more.

**Measurements, before (4374518, `sink-proto`) and after (`sink`),
same machine and harness.** CUR (the engine items) is identical on
every corpus. These are measurements only; no rule was tuned on them.

| Corpus | CUR recall | CUR+P recall before -> after | Clean lines flagged (CUR+P) | P items before -> after |
|---|---|---|---|---|
| labeled | 32/32 | 32/32 -> 32/32 | 0/0 | 0 -> 0 |
| healthy | - | - | - | 0 -> 0 (118 items) |
| recall | 563/567 | 563/567 -> 563/567 | 1/149 -> 1/149 | 2 -> 2 |
| holdout | 129/132 | 130/132 -> 130/132 | 0/43 | 2 -> 2 |
| holdout2 | 171/171 | 171/171 -> 171/171 | 0/54 | 1 -> 1 |
| blind | 199/201 | 199/201 -> 199/201 | 0/81 | 0 -> 0 |
| blind2 | 228/228 | 228/228 -> 228/228 | 0/98 | 0 -> 0 |
| blind3 | 357/357 | 357/357 -> 357/357 | 0/139 | 4 -> 1 |
| blind4 (dev) | 300/342 | 340/342 -> 340/342 | 4/156 -> 4/156 | 48 -> 47 |
| catalog | 251/251 | 251/251 -> 251/251 | 0/234 | 0 -> 0 |
| secrets-matrix | 32/32 | 32/32 -> 32/32 | 0/32 | 0 -> 0 |
| reference-aliases | 553/656 | 553/656 -> 553/656 | 0/1621 | 2 -> 2 |

Item changes: blind3 loses `go/vault.go:140` (a buffer then written by
`copy`), `kt/KeystoreHelper.kt:71` (a bound read as a seed) and
`rb/session_store.rb:15` (duplicate of an engine item). blind4 loses
`c/fw/ota.c:76` (it sat on a comment line) and
`java/TokenService.java:35` (a second reading of an IV constant) and
gains `c/crypto/box.c:84` (the seed of `crypto_sign_seed_keypair`).

**Perf (100k files, best of 3).**

| | CUR | CUR+P before | CUR+P after |
|---|---|---|---|
| default jobs | 0.563 s | 0.612 s (+8%, CUR 0.566) | 0.631 s (+12%) |
| `--jobs 1` | 5.143 s | 5.590 s (+9%, CUR 5.129) | 5.788 s (+13%) |

The "within 10 %" criterion of phase 2 is no longer met. Not tuned;
it belongs to the promotion review.

**Open at that date, closed since.** The token excerpt that quoted a
whole call, literal key included, was closed by ffa4955 (every excerpt
is scrubbed, whatever the features). The `world.setSeed(1)` and
filled-`IvParameterSpec` flags of the default build were closed by the
fixes of section 11.

The tables of sections 2, 3 and 10 are dated measurements; section 11
holds the current ones.

## 11. Second review fixes (2026-12-08)

| Finding | Fix | Tests |
|---|---|---|
| seed-named labels reported as secrets | a literal is a label unless at least eight characters of it are not words, versions, years or dates; URL, path, template and prose shapes are labels; a decoded literal stays material; seed-named maps follow the same gate; a seed finding names `Seed` | `seed_named_labels_are_not_hardcoded_secrets`, `seed_material_is_still_reported_and_named_a_seed`, `word_chain_labels_independent_forms` |
| `SecureRandom.setSeed` reported as predictable | a seeding call on a cryptographic or system generator is silent in the sink and token layers; a `setSeed` on an object nothing identifies as a generator is silent too | `setseed_on_a_secure_generator_is_at_most_a_low_finding`, `setseed_requires_a_prng_receiver`, `java_securerandom_setseed_and_signature_name` |
| random-filled buffers reported as weak IVs (default build) | one recognition of fills, reads and runtime copies (`token/fills.rs`) read by the engine's weak-IV rules, the token layer and this layer; a use before the fill, a non-cryptographic fill and a constant source still report | `java_filled_buffers_are_not_weak_ivs_in_the_product`, `filled_buffers_are_not_weak_ivs_in_other_languages`, `a_buffer_not_filled_in_time_stays_a_weak_iv` |
| glued vocabulary left in excerpts | names glue only as real transformation strings do | `glued_vocabulary_literals_do_not_survive_in_excerpts`, `glued_names_of_real_transformations_are_spellings` |
| placeholder only tested in an assignment | placeholders passed as arguments, six languages; Go `[]byte("<...>")` and conversion calls fixed | `angle_bracket_placeholder_argument_is_not_a_sink_finding` |
| corpus names in comments and fixtures | neutral comment examples, independent-form tests | `dotted_string_list_is_not_declared_key_material_independent_form`, `environment_variable_name_is_a_label_independent_form`, `getter_role_is_the_last_name_token_independent_form` |
| unbounded per-call searches in the new recognition | names indexed, 64 declarations or writes per name | `many_fills_of_one_name_are_bounded` |
| this table could drift | each name is checked against the sources | `the_review_fix_table_names_existing_tests` |

Limits: the fill recognition needs the parse, so a
`--no-default-features` build still reports a filled buffer; a fill
through a project's own helper is not seen, and a name declared or
filled more than 64 times in one file is not followed (its findings
stand). The silence of a seeded `SecureRandom` first covered
`SHA1PRNG` too; section 12 corrects that.

**Measurements, ffa4955 -> this change (`sink_measure`, the twelve
development corpora; CUR is the default build's items).**

| Corpus | CUR recall | CUR+P recall | CUR items | P items | Clean lines flagged (CUR+P) |
|---|---|---|---|---|---|
| labeled | 32/32 | 32/32 | 32 | 0 | 0/0 |
| healthy | - | - | 118 | 0 | - |
| recall | 563/567 | 563/567 | 905 | 2 | 1/149 |
| holdout | 129/132 | 130/132 | 258 | 2 | 0/43 |
| holdout2 | 171/171 | 171/171 | 303 | 1 | 0/54 |
| blind | 199/201 | 199/201 | 392 -> 389 | 0 | 0/81 |
| blind2 | 228/228 | 228/228 | 455 -> 450 | 0 | 0/98 |
| blind3 | 357/357 | 357/357 | 722 -> 709 | 1 | 0/139 |
| blind4 (dev) | 300/342 | **340/342 -> 339/342** | 581 -> 578 | 47 -> 45 | 4/156 |
| catalog | 251/251 | 251/251 | 398 | 0 | 0/234 |
| secrets-matrix | 32/32 | 32/32 | 34 | 0 | 0/32 |
| reference-aliases | 553/656 | 553/656 | 648 | 2 | 0/1621 |

- The 24 CUR items removed are all `weak-iv` findings on unlabeled
  lines whose buffer is filled by `SecureRandom.nextBytes`,
  `RandomNumberGenerator.Fill`/`GetBytes` or `OsRng.fill_bytes`. No
  expect is lost in the default build.
- The one expect lost with `sink` is `blind4`
  `kt/FirmwareKeyStore.kt:106` (insecure-randomness): `setSeed` on a
  fresh `SecureRandom()`. The label is defensible: a constant seed
  adds no entropy and is deterministic on SHA1PRNG-backed providers.
  Section 13 reports it again, at low severity.
- P items: that line is gone, and so is `py/etl_signer.py:44`
  (`SAMPLE_SEED = 20180417`, a date-shaped integer; its use at line 70
  still reports). `holdout2` `rs/legacy_ciphers.rs:9` keeps its finding
  under `SINK-KEY-HARDCODED-SECRET` instead of the declared-material id
  (`session-key-2017` is a label to a name family, material to a key
  parameter). Seed findings now name `Seed`.

Per category, `blind4`, CUR -> CUR+P: broken-algorithm 76/79 -> 79/79,
hardcoded-secret 38/55 -> 54/55, insecure-randomness 31/40 -> 38/40,
short-key 21/23 -> 23/23, weak-iv 21/32 -> 32/32.

**Perf, re-measured.** 100,000 files of 10,240 bytes
(`scripts/make_perf_corpus.py <dir> 100000 10240 100`), the release
CLI (`--format json --output <file> <dir>`, `--jobs 1` for the second
column), wall time of the whole process, one warm-up then the four
binaries interleaved in alternating order: 15 runs each with default
jobs, 7 with `--jobs 1`. Load average 1.8 to 11.7 on 32 logical CPUs.

| Binary | default: best of 3 / median of 3 / median of 15 | `--jobs 1`: best of 3 / median of 3 / median of 7 |
|---|---|---|
| CUR, ffa4955 | 0.583 / 0.585 / 0.586 s | 5.059 / 5.066 / 5.059 s |
| CUR+P, ffa4955 | 0.642 / 0.647 / 0.647 s | 5.680 / 5.684 / 5.684 s |
| CUR, this change | 0.589 / 0.589 / 0.589 s | 5.082 / 5.093 / 5.085 s |
| CUR+P, this change | 0.650 / 0.652 / 0.653 s | 5.737 / 5.740 / 5.737 s |

The overhead of the layer reproduces at `--jobs 1`: +12% to +13%
(section 10: +13%). With default jobs it is +10% to +11% (section 10:
+12%), just above of the 10% criterion of phase 2, which stays unmet.
An earlier text put the cost of this change at about 1%; that is too
low for the `sink` build. Re-measured, ffa4955 -> fe4ad22 (sections 11
and 12 together), medians of 5, this corpus: CUR +1.5% and CUR+P +1.4%
with default jobs, CUR +1.1% and CUR+P +2.2% at `--jobs 1`. An
independent run measured +3.2% for CUR+P at `--jobs 1`.

## 12. Third fixes (2026-12-08)

| Finding | Fix | Tests |
|---|---|---|
| a constant key read as the IV (`createCipheriv(alg, KEY, randomBytes(16))`, default build) | the token layer judges only the IV argument of the APIs that take a key and an IV, at the position their signature gives; a named argument is found by its name and judged when it is a literal; elsewhere a `key`/`secret`-named argument is not an IV | `node_cipheriv_judges_the_iv_argument_only`, `java_parameter_specs_judge_the_iv_argument_only`, `python_ciphers_judge_the_iv_argument_only`, `go_block_modes_judge_the_iv_argument_only`, `csharp_encryptors_judge_the_iv_argument_only`, `php_openssl_judges_the_iv_argument_only`, `ruby_cipher_judges_the_iv_setter_only`, `openssl_evp_judges_the_iv_argument_only`, `options_object_and_slice_constructors_judge_the_iv_only` |
| fixed IVs not reported in several of those APIs | a literal, or a constant whose name says nothing of an IV, is reported at the IV position; the prefilter opens files that only name these APIs; an `iv`/`nonce`-named constant stays reported at its declaration | the tests above, `an_iv_named_constant_is_reported_once_at_its_declaration` |
| a `SHA1PRNG` seeded before its first output silenced with the other `SecureRandom` | `getInstance("SHA1PRNG")`, with no provider or `SUN`, seeded with a literal, a constant or the clock before any `next*`/`generateSeed` call on it, is reported by the token and sink layers | `a_fixed_seed_on_a_fresh_sha1prng_is_predictable_randomness`, `a_runtime_seed_stays_silent`, `sha1prng_seeded_before_use_is_a_sink_finding` |

Limits: the line engine's `WEAK-IV-ARG` still reads any
`Buffer.alloc(n, byte)` as an IV, a constant key included. The use of
an `iv`/`nonce`-named constant is reported only where it already was,
so a declaration no rule reads stays silent outside the sink layer. A
slice of a fixed IV (`IV.subarray(0, 8)`) is not followed. The
`SHA1PRNG` recognition reads the declaration the call sees: a field
assigned in another method is not seen (section 13 resolves a name
held in a constant). A named argument was judged only through a
literal; section 13 extends openssl's.

**Measurements, afa419a -> this change (the twelve development
corpora, default and `sink`).** No expect is gained or lost and no
clean line changes. Four default items disappear, all
`TOK-IV-WEAK-IV` on unlabeled lines: three ECB calls with no IV, where
the key was read as one, and one `createCipheriv` whose IV is a slice
of a constant (its declaration is still reported). `blind4` CUR items
578 -> 577, `blind2` 450 -> 449, `holdout` 258 -> 256; every other
count is unchanged. The goldens and `RULES_VERSION` (2026-12.14,
never released) are unchanged. Perf was not re-measured.

## 13. Fourth fixes: the delta review (2026-12-08)

| Finding | Fix | Tests |
|---|---|---|
| a field, module or closure buffer silenced by a fill elsewhere (default build) | a fill neutralizes a buffer only in the function that declares it, with no use before it and none outside the branch or loop it sits in; a file or class level buffer only when no function touches it | `a_fill_that_does_not_dominate_the_uses_keeps_the_weak_iv`, `a_fill_on_the_way_to_every_use_still_neutralizes` |
| a copy of zeros read as runtime data | an allocation or zero array nobody wrote is a constant source | `a_fill_that_does_not_dominate_the_uses_keeps_the_weak_iv` |
| a generator recognized by the receiver's name | by type or constructor only; an unresolved receiver is not secure, nor is a `SHA1PRNG` after a fixed seed | `a_fill_that_does_not_dominate_the_uses_keeps_the_weak_iv`, `filled_buffers_are_not_weak_ivs_in_other_languages` |
| a long passphrase read as a seed label | an undelimited run of twelve letters or more is material | `a_run_of_letters_reaching_a_crypto_sink_is_material`, `seed_named_labels_are_not_hardcoded_secrets` (section 14 replaces the length rule) |
| constant seeds on a `SecureRandom` silent | reported: high on a `SHA1PRNG` with no output yet, low on any other `SecureRandom`; the algorithm name may be held in a constant; a runtime or clock seed stays silent outside `SHA1PRNG` | `a_constant_seed_is_high_on_sha1prng_and_low_on_any_other_secure_random`, `setseed_on_a_secure_generator_is_at_most_a_low_finding`, `a_runtime_seed_stays_silent` |
| a `SHA1PRNG` string labelled `java.util.Random` | its own algorithm, rule id and title | `a_sha1prng_name_is_not_labelled_java_util_random` |
| PHP 8 named openssl arguments, `str_pad` zero IV, untouched Go AEAD nonce | judged by name; read as a constant; reported at the `Seal` call | `php_padded_and_named_zero_ivs_are_reported`, `go_aead_seal_with_an_untouched_nonce_is_reported` |
| a table name that is no test accepted | the guard requires `#[test]` | `the_review_fix_table_names_existing_tests` |
| recall only measured by ignored runs | a gate on `labeled`, `holdout` and `blind4` | `recall_and_clean_lines_do_not_regress` |

The limits of 0.1.0 are listed in section 14.

**Measurements, fe4ad22 -> this change (twelve development corpora).**

| Corpus | CUR recall | CUR+P recall | CUR items | CUR+P items | Clean lines flagged (CUR / CUR+P) |
|---|---|---|---|---|---|
| labeled | 32/32 | 32/32 | 32 | 32 | 0 / 0 |
| healthy | - | - | 118 | 118 | - |
| recall | 563/567 | 563/567 | 905 -> 907 | 907 -> 908 | 0 -> 1 / 1 -> 1 |
| holdout | 129/132 | 130/132 | 256 | 258 | 0 / 0 |
| holdout2 | 171/171 | 171/171 | 303 | 304 | 0 / 0 |
| blind | 199/201 | 199/201 | 389 | 389 | 0 / 0 |
| blind2 | 228/228 | 228/228 | 449 | 449 | 0 / 0 |
| blind3 | 357/357 | 357/357 | 709 | 710 | 0 / 0 |
| blind4 (dev) | 300 -> 301/342 | 339 -> 340/342 | 577 -> 578 | 622 -> 623 | 4 / 4 |
| catalog | 251/251 | 251/251 | 398 | 398 | 0 / 0 |
| secrets-matrix | 32/32 | 32/32 | 34 | 34 | 0 / 0 |
| reference-aliases | 553/656 | 553/656 | 648 | 650 | 0 / 0 |

- Gained: `blind4` `kt/FirmwareKeyStore.kt:106`, at low severity.
- `recall`: two Go AEAD nonces allocated and never filled are now
  reported (`go/ciphers_legacy.go:36`, `go/manual_ecb.go:42`). The
  second line is labelled clean although the nonce is all zeros; in
  the `sink` build it replaces the finding on line 41, also labelled
  clean. The corpus is not edited.
- `reference-aliases`: one item changes its rule id to
  `TOK-SHA1PRNG-INSECURE-RANDOMNESS`.

**Perf.** The sink layer walked each tree a second time and rebuilt
the writes; it now reads the token layer's. The `sink` items are
identical with and without that reuse on the twelve corpora and the
review probes. 100,000 files, medians of 5 in alternating order:

| Binary | default jobs | `--jobs 1` |
|---|---|---|
| CUR, fe4ad22 | 0.599 s | 5.241 s |
| CUR+P, fe4ad22 | 0.663 s | 5.903 s |
| CUR, this change | 0.605 s | 5.349 s |
| CUR+P, second walk | 0.681 s (+12.6%) | 6.126 s (+14.5%) |
| CUR+P, this change | 0.624 s (+3.1%) | 5.521 s (+3.2%) |

The percentages are over CUR of this change. The 10% criterion of
phase 2 is met again.

## 14. Fifth fixes: field buffers and labels (2026-12-08)

| Finding | Fix | Tests |
|---|---|---|
| a field or module buffer filled then used in one function reported as a weak IV (default build) | the use is judged on its own (rule below) | `a_field_filled_before_its_use_in_the_same_function_is_silent`, `only_the_undominated_use_of_a_field_is_reported`, `a_fill_in_a_body_called_elsewhere_is_not_an_initializer` |
| only the first write after the declaration examined | every fill and constant write is considered | `the_last_dominating_write_before_a_use_decides` |
| a glued label read as seed material | a run of letters with a label's shape is material only when its name reaches a crypto call | `a_run_of_letters_reaching_a_crypto_sink_is_material`, `a_run_of_letters_that_reaches_no_sink_is_a_label` |
| a conditional `rand.Read` silencing the Go AEAD nonce rule | the nonce must be filled on every path; a deferred call is not on the path | `go_aead_seal_after_a_conditional_fill_is_reported` |
| the recall gate matching a label against categories and rule ids alike; `sink` never built in CI | categories match categories, rule labels (`labeled`) match rules; bounds for both builds; CI tests and lints `sink` | `recall_and_clean_lines_do_not_regress`, `recall_and_clean_lines_do_not_regress_with_the_sink_layer` |

**The buffer rule.** A use of a buffer is neutralized when a fill (a
cryptographic random fill, a read, a copy of runtime bytes) is on every
path to it:

- the fill comes earlier in the text of the same function body (or of
  a body nested in it, created after the fill), and the use is still
  inside every branch and loop that holds the fill; or
- the fill is outside every function and every branch (a Java or C#
  static block, module code) and no module-level use precedes it: it
  covers the uses inside functions wherever they are written.

A constant write (`memset`, `Arrays.fill`, `Array.Clear`, a copy of a
literal or of an untouched allocation) between the fill and the use,
conditional or not, cancels the fill. A finding on a use is decided
for that use alone. The declaration is silent only when every use that
sees it is neutralized, local, field and module buffers alike.

**Rule ids changed since 2026-12.13** (2026-12.14 is unreleased):
a `SHA1PRNG` string reports `TOK-SHA1PRNG-INSECURE-RANDOMNESS`, no
longer `TOK-JAVA.UTIL.RANDOM-INSECURE-RANDOMNESS`.

**Limits of 0.1.0.**

| Shape | Result |
|---|---|
| fill through an alias (`byte[] a = iv; rnd.nextBytes(a)`) | the buffer stays reported |
| field filled in a constructor, an `init` method or another method | reported |
| fill in a branch or loop, buffer used after it | reported, the Go and Rust shapes of the next two rows aside |
| Go `make` buffer passed to a block mode: not read by the default build; the sink layer drops it on any visible fill, conditional, deferred or in a goroutine included | silent |
| Rust `let mut` zero buffer: taken as a placeholder, filled or not | silent |
| fill by a helper, another file's method or a generator the file does not resolve | reported |
| more than 64 fills (or constant writes) of one name in a file; a field or module name used more than 64 times | not followed: reported |
| a partial constant copy after a fill (a fixed prefix over a random nonce) | reported |
| a `try` whose `catch` swallows a failing fill | silent |
| a module-level fill written after a module-level call that already ran a function using the buffer | silent |
| Go AEAD nonce touched by anything but a recognized write (a helper, an element write), on any path | silent; the rule reads only a four-argument `Seal` in a file naming `cipher` |
| a run of letters used by a crypto call in another file only | silent |
| a seed name reaching a call by spelling alone (a namesake in another function) | reported |
| named IV arguments other than openssl's | judged only when literal |
| `RND-JAVA` on a clock passed to `setSeed` | reported, a `SecureRandom` receiver included |

**Measurements, 3352562 -> this change.** The twelve development
corpora give the same items, expected lines and clean lines in the
default and `sink` builds. 100,000 files, medians of 5 in alternating
order, same 1031 items:

| Build | default jobs | `--jobs 1` |
|---|---|---|
| CUR, 3352562 | 0.612 s | 5.336 s |
| CUR, this change | 0.619 s | 5.390 s |
| CUR+P, 3352562 | 0.625 s | 5.495 s |
| CUR+P, this change | 0.627 s | 5.526 s |

## Appendix: commands run

```
# The measurement (any corpus, any of the twelve):
SINK_MEASURE_CORPUS=$PWD/corpus/<name> \
  env -u LD_LIBRARY_PATH cargo test -p scancipher-core \
  --features sink --test sink_measure --release \
  -- --ignored --nocapture
# with SINK_MEASURE_LIST=1 to print every item CUR+P adds over CUR

# Perf (100k files):
python3 scripts/make_perf_corpus.py /tmp/sink-perf-100k 100000 10240 100
SINK_MEASURE_PERF=/tmp/sink-perf-100k [SINK_MEASURE_JOBS=1] \
  env -u LD_LIBRARY_PATH cargo test -p scancipher-core \
  --features sink --test sink_measure --release \
  -- --ignored --nocapture
# CUR baseline on the same corpus: the token_measure harness
# (TOKEN_MEASURE_PERF, TOKEN_MEASURE_JOBS) on the default build

# Green suites:
env -u LD_LIBRARY_PATH cargo test --workspace
env -u LD_LIBRARY_PATH cargo test -p scancipher-core --features sink
env -u LD_LIBRARY_PATH cargo clippy --workspace --all-targets
env -u LD_LIBRARY_PATH cargo clippy -p scancipher-core --features sink --all-targets
```
