# Arbitration: where a value finding sits

Date: December 8, 2026. Base: `main` at `0ea7d67` (`sink` is a default
feature). Recall is scored by (file, line, category), so a weakness
born on one line and used on another needs one rule. The labeling
convention of the newest corpora is: label the line where the weakness
is **introduced** (the seed literal, the constant IV or key
construction, the zero allocation, the weak constructor); label the
use line only if the weakness is visible on it alone.

**Decision (owner, December 8, 2026): policy A', introduction
everywhere, seeds included.** A weakness born on one line and used on
others is reported once, on the line that introduces it. Sections 1 to
5 record the arbitration and the IV part built first; section 3's
advice to keep seeds on the seeding call was not followed. Section 6
is what the decision adds.

## 1. The labels

Cross-line flows of the value categories, counted per declaration, as
introduction / use / both labeled. Method: a throwaway script found
expects on, or fed by, a declaration of the same file that binds a
value later used; the use-labeled rows were then read by hand. It is a
heuristic: read the counts as orders of magnitude, the proportions
hold.

| Corpus | weak-iv | hardcoded-secret | insecure-randomness | short-key |
|---|---|---|---|---|
| labeled | 1/0/0 | - | - | - |
| recall | 12/0/0 | 14/0/0 | 1/2/1 | - |
| holdout | 10/0/0 | 9/0/0 | - | - |
| holdout2 | 10/0/0 | 3/0/0 | 3/0/0 | - |
| blind | 15/0/0 | 25/0/0 | 0/1/0 | - |
| blind2 | 23/0/0 | 21/0/0 | - | 2/0/0 |
| blind3 | 28/0/0 | 51/0/0 | 5/0/0 | - |
| blind4 | 21/0/0 | 38/0/0 | 8/4/0 | 2/0/0 |
| catalog | 2/0/0 | - | 4/0/0 | - |
| secrets-matrix, reference-aliases | - | - | - | - |
| **total** | **122/0/0** | **161/0/0** | **21/7/1** | **4/0/0** |

The seven use-labeled randomness flows:

- three generator objects, the constructor unlabeled: recall
  `java/SessionTokens.java:14`, recall `cs/Tokens.cs:16`, blind
  `java/KeyRotationService.java:49`;
- four seeds held in a name, all blind4: `py/etl_signer.py:70`,
  `kt/FirmwareKeyStore.kt:106`, `go/vault/sign.go:153`,
  `c/crypto/box.c:110`.

Algorithm categories are mostly visible on the labeled line (an API or
algorithm name; `initialize(1024)` introduces its size; a block-by-block
`Encrypt` loop is the ECB). The exceptions seen are two algorithm-name
constants labeled at the use (holdout `py/pqc_kem.py:10`,
`go/pqc.go:10`). They are out of scope here.

## 2. The engine on `main`

| Family | Anchor for a value from elsewhere |
|---|---|
| Token IV facts, assignment (`aes.IV = X`, `nonce = X`) | the assignment (**use**) |
| Token IV facts, call (known IV position, `Seal`, IV-named or mode-named call) | the call (**use**) |
| Token key size | the integer argument; no named constant is followed |
| Token PRNG seed | the seeding call; literal and clock arguments only |
| Sink `iv`, `nonce`, `key`, `salt`, `key_size` (`anchor = "birth"`) | the declaration (**introduction**) |
| Sink `seed`, `id`, `algorithm` (`anchor = "source"`) | the consuming call |
| Sink name roles, secret families, getters | the declaration, the map entry, the returned value |
| Line rules `WEAK-IV-CONST`, `SECRET-*` | the line the pattern matches: the declaration |
| Line rules `WEAK-IV-ARG`, `WEAK-IV-KEY`, `RND-*` | the line the pattern matches: the inline value, or the use |
| `scan.rs` collapse | token drops on an engine line; sink drops when its line **or a consuming line** is taken |

Two consequences. `weak-iv` was reported on both lines in 52 of the
122 flows (line rule on the declaration, token on the call). Where only
the sink read the declaration, the collapse kept the call and dropped
the declaration: recall `go/manual_ecb.go`, label on 41, report on 42.

Where the engine reported each labeled flow, introduction only / use
only / both:

| Category | `main` | A (adopted) | B |
|---|---|---|---|
| weak-iv | 69 / 1 / 52 | 121 / 0 / 1 | 69 / 0 / 53 |
| hardcoded-secret | 160 / 0 / 1 | same | same |
| insecure-randomness | 13 / 4 / 12 | same | same |
| short-key | 4 / 0 / 0 | same | same |

## 3. Policies

- **A, introduction, once.** A fixed value that reaches a use through a
  name declared in the same file is reported on the declaration; inline
  values stay on the call; several uses are one finding.
- **B, both lines**, one item per (line, category).
- **C, status quo.**

Measured on the eleven development corpora, default build (A and C are
the built engine; B is a throwaway build whose sink collapse ignores
consuming lines):

| | C | A | B |
|---|---|---|---|
| Items, development corpora | 4755 | 4687 | 4757 |
| Items, `healthy` | 118 | 118 | 118 |
| `weak-iv` items, all of the above | 336 | 268 | not measured |
| recall: found / clean flagged | 563 / 0 | 564 / 0 | 564 / 0 |
| blind4: found / clean flagged | 340 / 4 | 340 / 4 | 340 / 4 |
| blind4, labels normalized | 336 | 336 | 336 |

Every other corpus has the same found and flagged counts under the
three: labeled 32/0, holdout 130/0, holdout2 171/0, blind 199/0,
blind2 228/0, blind3 357/0, catalog 251/0, secrets-matrix 32/0,
reference-aliases 553/0. "Normalized" moves each use-labeled flow of
section 1 to its introduction, virtually; no label file is edited. Only
the four blind4 seeds change an outcome.

**A', seeds on the constant too** (computed from the same runs, not
built): blind4 would read 336 as labeled, which fails the recall gate,
and 340 normalized.

For the reader of a report: the declaration is the one line that holds
the defect whatever the number of uses, and the line a reviewer
changes; a call line saying `aes.IV = LegacyIv` shows nothing without
it. What A gives up is the list of places that consume the constant.
B keeps that list at the price of one item per use, which counts one
defect several times in the summary, the CBOM and any severity gate.
The right carrier for it is one result with the uses as SARIF
`relatedLocations`; the report model has one location per item, so that
is a format change, left open.

The arbitration advised keeping seeds on the seeding call (a constant
is no weakness until something is seeded with it). The owner chose one
rule for every value instead: the constant is reported, but only when
the file does seed from it.

**Stable ids and consumers.** Ids hash rule, path, line text and
occurrence. Against `main`, A removes 70 ids and adds 2 (the Go
`manual_ecb.go:41` and `ciphers_legacy.go:35` allocations); every other
id is unchanged. A `--baseline` run against an older report therefore
flags those two kinds of move once, and nothing else. The SARIF export
carries no
`partialFingerprints`, so a code-scanning consumer sees the same
close-and-open. Suppressions are scoped by rule and path, not by line.

## 4. What was built

No feature flag; this is the engine's behaviour.

- `token/analyze.rs`: an IV fact anchors on `introduced_at` when the
  argument or right side is a name. The call fact now says which
  argument sits in the IV position.
- `token/fills.rs`: `Fills::introduction` resolves one name, read
  whole, sliced or converted, through plain aliases, scope included.
- `scan.rs`: the sink collapse still counts the use sites of moved
  findings, so the sink layer gains nothing from the move.

The finding stays on the use when:

- the value is written there (inline);
- the name says key, secret or password (using a key as an IV is born
  at the use);
- a recognized write touches that declaration (a buffer judged use by
  use);
- the name is a parameter, or the right side is not recognized as
  fixed;
- only the mode-named heuristic fired: it does not say which argument
  is the IV. Without this, the existing false positive
  `Cipher.getInstance("AES/GCM/NoPadding", PROVIDER)` moved onto
  `PROVIDER = "BC"`.

The line engine is untouched: a line rule that matches a use (one case,
`WEAK-IV-ARG` on blind2 `js/file_vault.js:36`) still reports there.

Tests: `crates/core/tests/anchoring.rs`, through `scan_repo`, in Go,
Java, Python, JavaScript, C# and Ruby. The recall gate
(`recall_gate.rs`) is unchanged and passes with both feature sets: A
moves no expected line of its three corpora.

Without `sink` (`--features network,tree`): 69 items removed, the same
2 added, recall 563 to 564, every other found and flagged count equal
to `main`.

## 5. Performance

32 logical CPUs, release builds, warm cache, five alternated runs.

| Corpus | `main` median | A median | Items |
|---|---|---|---|
| `scripts/make_perf_corpus.py`, 100,000 files, 1.2 GB | 0.611 s | 0.618 s | 1031 both |
| One 20,000-function JavaScript file, every call on one constant IV (3 runs) | 9.07 s | 8.46 s | - |

The 1% on the first is within the spread of the runs (0.609 to 0.624 s).
That corpus holds no IV fact, so it measures that nothing else moved.
The second is the worst case for the new lookup: it is faster because
there are fewer items to build, and its nine seconds exist on `main`.

## 6. Seeds and generator objects (A')

### The rule

| Shape | Where it is reported |
|---|---|
| Inline literal or clock seed (`random.seed(42)`) | the call, as before |
| Named seed declared in the file, on a call that only seeds (`random.seed`, `srand`, `setSeed`, `rand.Seed`) | the declaration; the call carries nothing |
| Named seed on a call that builds a weak generator (`new Random(SEED)`, `rand.NewSource(SEED)`, `seedrandom(SEED)`) | **both**: the declaration for the seed, the constructor for the generator, which is weak whatever its seed |
| Named clock reading on a call that builds a generator | the constructor only, as before |
| Weak generator object built on one line, used on others | the constructor line |
| Constant never used as a seed | nothing |

One constant seeding several calls is one item, at the severity of the
worst of them (a `SHA1PRNG` use stays High).

A use line keeps its item when something else on it speaks of
randomness (another rule still matches once the generator's name or the
seeding call is masked), when the declaration carries no finding, or
when the generator is a parameter or otherwise not constructed in the
file.

Limits: a C `#define` seed is not a declaration the walk reads, so
`srand(MSEED)` stays on the call. A text or byte value counts as a seed
only under a name saying seed, except on `setSeed`, which says it
itself (without this, a PHP `seed($data)` moved onto `$data = "..."`).

### What changed in the engine

- `token/analyze.rs`: the seeding fact follows a named first argument
  to its declaration (`token/fills.rs`, `seed_introduction`), in both
  builds. `use_sites` lists the lines that give their item up.
- `data/token_semantics.toml`: `seedrandom` is a seeding call.
- `data/api_roles.toml`: the sink `seed` role anchors on the birth.
- `sink/analyze.rs`: a `Random(..)` constructor no longer counts as
  filling its argument. `random.Random(SEED)` used to mark `SEED` as
  generator output and silence every seeding from it in the file.
- `scan.rs`: use lines give up their engine, token and sink items. This
  is a second place, after the filled-buffer `weak-iv` case, where the
  engine item does not stand: a default build and a
  `--no-default-features` build now differ on those lines.

Tests: `crates/core/tests/anchoring.rs` (Java, Python, C, Go, C#,
JavaScript). Two `review_findings.rs` helpers now count the declaration
lines of the constants too. `RULES_VERSION` stays `2026-12.14`.

### Relabeled expects

Each changed entry carries a comment in its `labels.toml`; category and
algorithm are unchanged.

| Corpus | File | Line |
|---|---|---|
| recall | `java/SessionTokens.java` | 14 -> 9 |
| recall | `cs/Tokens.cs` | 16 -> 9 |
| recall | `java/LegacyCrypto.java` | 25 removed: line 13 already labeled |
| recall | `c/kdf.cpp` | 21 removed: line 17 already labeled |
| blind | `java/KeyRotationService.java` | 49 -> 22 |
| blind4 | `c/crypto/box.c` | 110 -> 103 |
| blind4 | `go/vault/sign.go` | 153 -> 152 |
| blind4 | `kt/FirmwareKeyStore.kt` | 106 -> 36 |
| blind4 | `py/etl_signer.py` | 70 -> 44 |

`c/kdf.cpp:21` also leaves the out-of-scope list of
`recall_independent.rs`. The convention is now written at the head of
the recall, blind, blind4 and catalog label files.

Gate bounds: without `sink`, blind4 goes from 301 to 302 (the token
layer reads the named seed of `py/etl_signer.py`). With `sink` it stays
at 340: the four relabeled seeds are found on their new lines. `labeled`
and `holdout` do not move.

### Measurements

Against the previous commit of this branch (A, IVs only), expected
lines found, each with its own labels:

| Corpus | default | without `sink` |
|---|---|---|
| recall | 563/567 -> 562/565 | 563/567 -> 562/565 |
| blind | 199/201 -> 199/201 | 199/201 -> 199/201 |
| blind4 | 340/342 -> 340/342 | 301/342 -> 302/342 |

The recall count drops by one because two use entries were merged into
entries already counted. No other line is lost or gained: labeled
32/32, holdout 130/132 (129 without `sink`), holdout2 171/171, blind2
228/228, blind3 357/357, catalog 251/251, secrets-matrix 32/32,
reference-aliases 553/656. Flagged clean lines are unchanged (blind4 4,
every other corpus 0).

| Items | `main` | A | A' |
|---|---|---|---|
| default, twelve corpora | 4873 | 4805 | 4789 |
| without `sink` | 4821 | 4754 | 4740 |
| `healthy` (both builds) | 118 | 118 | 118 |

By default, A' removes 21 items and adds 5, all in blind4: the four
introduction lines above, and `c/crypto/box.c:23`, a constant that
seeds a signing key pair (also labeled `hardcoded-secret`; no
randomness label there). The goldens of `corpus/expected` do not
change.

Performance, the 100,000-file corpus of section 5, ten alternated runs,
the first dropped: `main` median 0.610 s (0.61 to 0.71), A 0.610 s
(0.61 to 0.62), A' 0.625 s (0.62 to 0.64), 1031 items each. That corpus
holds no randomness item; the 2% was not traced to a cause.
A 20,000-method Java file drawing from one generator object: 2.65 s
against 2.77 s on `main`, 20,001 items down to 1.

## 7. Open points

- `new Random(SEED)` yields two items (seed and constructor). If one is
  wanted, the constructor is the one to keep.
- `c/crypto/box.c:23` is unlabeled for randomness.
- `srand(MSEED)` through a `#define` stays on the call.
- `RULES_VERSION` stayed `2026-12.14` for this change; it is
  `2026-12.15` since the pre-freeze fixes of 2026-12-08.
- Not implemented: a fixed IV held in another file or another class of
  constants (`new IvParameterSpec(Legacy.VENDOR_IV)`, a static import)
  is not seen at all, neither on the use nor on the declaration. There
  is no cross-file resolution in 0.1.0.
- Names resolve by scope since 2026-12-08: a parameter, a local or a
  destructured name no longer reads a same-named constant of another
  scope, and a mode call on an iv/nonce-named constant anchors on its
  declaration. Closure parameters outside the function kinds (Rust
  `|iv|`, a Ruby block) are not read as shadowing.
- `relatedLocations` for the uses of a reported declaration.
- The `getInstance(..., PROVIDER)` false positive predates this change
  and is untouched.
- A file with tens of thousands of IV calls costs seconds, on `main`
  as here (section 5).
- A value converted by a call the token layer does not read as fixed
  (`CryptoJS.enc.Hex.parse(..)` and the like) keeps its call finding.
