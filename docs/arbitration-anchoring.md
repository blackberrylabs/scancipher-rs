# Arbitration: where a value finding sits

Date: December 8, 2026. Base: `main` at `0ea7d67` (`sink` is a default
feature). Recall is scored by (file, line, category), so a weakness
born on one line and used on another needs one rule. The labeling
convention of the newest corpora is: label the line where the weakness
is **introduced** (the seed literal, the constant IV or key
construction, the zero allocation, the weak constructor); label the
use line only if the weakness is visible on it alone.

Answer up front: **report a named value where it is introduced, once**.
Only the token layer's IV facts departed from that rule. Anchoring them
on the declaration removes 68 duplicate `weak-iv` items (net) on the
development corpora, gains one expected line, loses none.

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

Seeds are different. A constant named `SAMPLE_SEED` is no weakness
until a generator is seeded with it, and the fix is on the seeding
call. The recommendation is to keep seeds there (A, not A') and to word
the convention so: "a seed is labeled where the generator is seeded".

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

## 6. Open points

- `RULES_VERSION` stays `2026-12.14`, unreleased: the change rides it.
  Were `.14` already released, it would need a bump.
- The convention's wording for seeds (section 3), then the four blind4
  labels agree with the engine as they stand.
- Three generator-object flows are labeled at the use while the
  convention names the weak constructor. The line rules already report
  both lines there.
- `relatedLocations` for the uses of a reported declaration.
- The `getInstance(..., PROVIDER)` false positive predates this change
  and is untouched.
- A file with tens of thousands of IV calls costs seconds, on `main`
  as here (section 5).
- A value converted by a call the token layer does not read as fixed
  (`CryptoJS.enc.Hex.parse(..)` and the like) keeps its call finding.
