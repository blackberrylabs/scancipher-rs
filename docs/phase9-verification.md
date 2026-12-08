# Phase 9 verification

The owner's audit and what it measured before `0.1.0`. The blind5 and
public benchmark figures come from one commit, `a8b80e8`, with the rules
frozen at `2026-12.16`, and each was run once, after the freeze. The
development corpora and the speed figures are earlier measurements, dated
where they appear.

The blind5 and benchmark figures were measured on rules `2026-12.16`;
`2026-12.17` corrects the algorithm named by some findings, reports four
PHP RSA encryption and decryption functions it missed and drops the DSA finding raised on
ECDSA and post-quantum names, and was not measured against either set.

The fixes: DSA signatures through the JCA, Ruby `OpenSSL::PKey` classes,
OpenSSL EVP key types, WebCrypto, ring, .NET, Rust and PHP key
constructions, and key sizes introduced by a DSA or DH call or generator,
now name their own algorithm instead of the one of the rule that covers
them; `openssl_public_encrypt`, `openssl_private_decrypt`,
`openssl_private_encrypt` and `openssl_public_decrypt` are reported as RSA;
ECB on a cipher other than AES is named `ECB`, and the `SecP256r1MLKEM768`
and draft Kyber hybrids are no longer named `X25519MLKEM768`.

## What the audit changed

The audit started from the blind3 measurement (75.9% recall) and rebuilt
the engine around three detection bases instead of one.

- A sourced algorithm reference (`crates/core/data/algorithms.toml`,
  [algorithm-reference.md](algorithm-reference.md)) that every layer reads.
- The token layer, which matches algorithm spellings whole against that
  reference whatever API carries them
  ([arbitration-token-semantics.md](arbitration-token-semantics.md)).
- The sink layer, which follows the value passed as a key, an IV, a nonce,
  a salt or a seed back to its origin inside the file
  ([arbitration-sink-provenance.md](arbitration-sink-provenance.md)). It is
  a default feature.
- One anchoring policy for value findings: a weak value is reported once, on
  the line that introduces it ([arbitration-anchoring.md](arbitration-anchoring.md)).
- Secret rules for tokens with a published vendor format, nine of them
  adapted from gitleaks v8.28.0 (MIT, credited in
  [THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md)).
- The MCP server became a module of the command line binary, so two crates
  are published instead of three.

## How the published figure was measured

blind5 is the fifth corpus written for a single measurement: 30 source
files in ten languages (31 scanned with the label file), 560 expected
findings and 223 lines that must stay clean. Claude Sonnet 5.5 wrote it
without access to the rules, the engine or the earlier corpora (`e020186`).
GLM 5.3, run through Mistral Vibe, then audited the labels line by line
(`d8e8cc7`). Nobody
opened the corpus between that audit and the run. The test that computes the
figure is `crates/core/tests/recall_blind5.rs`, ignored by default:

```bash
cargo test -p scancipher-core --test recall_blind5 -- --ignored --nocapture
```

A finding matches an expected entry when the file, the line and the category
agree. A finding of any category on a clean line counts against precision.

Before the freeze, three independent review rounds by DeepSeek V4.1 Flash
read the last changes to the engine. They found a stack overflow on a
destructuring pattern nested a few thousand levels deep, six defects in the
new secret rules, and three regressions in the first fix. All were fixed
and tested before the freeze, in commits `6bf7ad5`, `24883eb` and
`a46e047`. A seventh secret finding, purely alphabetic passwords in URLs,
was kept as a documented limit.

## blind5

| Measure | Value |
|---|---|
| Recall | 394/560 (70.4%) |
| Clean lines left untouched | 196/223 (87.9%) |

| Category | Recall |
|---|---|
| broken-algorithm | 79/107 (73.8%) |
| deprecated-algorithm | 30/32 (93.8%) |
| hardcoded-secret | 48/81 (59.3%) |
| insecure-randomness | 45/61 (73.8%) |
| pqc-detected | 28/35 (80.0%) |
| quantum-risk | 76/100 (76.0%) |
| short-key | 26/50 (52.0%) |
| weak-iv | 39/58 (67.2%) |
| weak-mode | 23/36 (63.9%) |

Per language, recall runs from 59.2% (Go) to 78.9% (C), and flagged clean
lines from one (C, C#, Java) to six (JavaScript).

What the 166 misses have in common, read from the list the test prints:

- The algorithm or the size comes from somewhere else: a configuration map,
  an enum, an options object, a property file, a default keyword argument,
  a function pointer. A line engine and a single-file walk see a variable
  where the algorithm should be.
- An IV derived from the key, or a nonce field that stays zero across
  methods. The sink layer follows a value inside one function and its
  constants, not across fields written elsewhere.
- Hardcoded secrets in human-readable form: passwords in connection
  strings, passphrases in heredocs, a mnemonic seed phrase. The entropy gate
  rejects them by design, a limit recorded since phase 3.
- Four secret labels are label artifacts. The audit replaced the vendor
  tokens with lookalikes that no published format matches (`ghx_`, `xoxz-`,
  `rk_demo_`) but kept the lines labeled as secrets. Counting them out gives
  394/556 (70.9%); the published figure keeps them in.

After the run, the expected entries were split by how their label describes
the case. An entry counts as indirect when its label names an indirection:
the words from, via, through, alias, constant, variable, derived, computed,
table, map, options, profile, enum, dictionary, default, template, function,
pointer, property, config, helper, wrapper, field, and a few others of the
same kind. Every other entry counts as direct. The split is a keyword
approximation made after the measurement, so it explains the published
figure and does not replace it.

| Cases | Recall |
|---|---|
| Direct: the algorithm, size or value is written at the call | 333/408 (81.6%) |
| Indirect: it comes from a map, an enum, an option, another function, or the key | 61/152 (40.1%) |
| Common weak primitives written directly (MD5, SHA-1, DES, RC4, ECB, RSA from 512 to 1536 bits, non-cryptographic PRNGs, fixed IVs) | 135/156 (86.5%) |

Direct cases per category: broken-algorithm 71/75, deprecated-algorithm
30/32, weak-mode 22/24, weak-iv 19/23, short-key 23/29 (3/21 when
indirect). Hardcoded secrets stay the weak point even when direct, 42/63,
because most of the missed ones are human-readable passwords.

The 27 flagged clean lines are mostly `insecure-randomness` on non-security
uses of a PRNG (10 lines) and `quantum-risk` on classical public-key code the
labels call clean (8 lines).

## Public benchmarks

`scripts/fetch-public-benchmarks.sh` downloads the four suites pinned by
SHA-256, and `scripts/public_benchmarks.py` measures the release binary on
them. [public-benchmarks.md](public-benchmarks.md) documents the label
mapping. The baseline column is the first measurement, at rules `2026-12.12`.

| Benchmark | Recall | Precision | Baseline recall |
|---|---|---|---|
| CamBench_Cap, file level | 193/250 (77.2%) | 52.0% | 76.4% |
| CamBench_Cap, labeled line | 26/250 (10.4%) | | 10.8% |
| CryptoAPI-Bench | 87/156 (55.8%) | 97.6% | 56.4% |
| Juliet Java 1.3, crypto CWEs | 136/194 (70.1%) | 100% | 61.3% |
| Juliet C/C++ 1.3, crypto CWEs | 126/238 (52.9%) | 100% | 52.9% |

CamBench precision is low by construction: 217 of its 218 findings in clean
files sit in the flow-sensitivity cases, where the weak value is overwritten
before use, which a scanner that does not order statements flags. One sits
in a corrected variant. The labeled-line recall is low because CamBench
labels the call, while this scanner reports a weak value where it is
introduced.

CryptoAPI-Bench lost one file against the baseline. Static IV dropped from
6/10 to 3/10, predictable seeds rose from 0/18 to 2/18. The three static IV
files were found before only by accident. A build of `ae85bfa`, the
commit before scoped name resolution, reports `weak-iv` at
`ABICase1.java:12`, `ABICase3.java:12` and `ABSCase1.java:26`; the frozen
build reports none of them. The cause: the token layer resolved names in one flat table per file, so a
`bytes` constant in `main` matched the `bytes` parameter of another method.
Scoped name resolution, added to stop a false positive on Rust's
`split_at`, removed that accident. Following a value across a call is
interprocedural analysis, outside what the engine claims.

## Development corpora

These corpora were measured during development, and the rules were tuned
against them. They show that nothing regressed, not how the engine does on
unseen code.

| Corpus | Recall | Clean lines flagged |
|---|---|---|
| labeled | 32/32 | 0 |
| recall | 562/565 | 0 |
| holdout | 130/132 | 0 |
| holdout2 | 171/171 | 0 |
| blind | 199/201 | 0 |
| blind2 | 228/228 | 0 |
| blind3 | 357/357 | 0 |
| blind4 | 340/342 | 4 |
| catalog | 251/251 | 0 |
| secrets-matrix | 32/32 | 0 |
| reference-aliases | 553/656 | 0 |

Each blind corpus was published as a single measurement and then became a
development set: blind3 measured 75.9% before the token layer, blind4
87.4% before the sink layer. blind5 joins them now. The next published
figure needs a sixth corpus.

## Speed

Measured on 2026-12-08 at rules `2026-12.15`, before the review fixes,
which touch secret matching only. Release build, default features, 100,000
Python files holding 1.04 GB, on a 32-thread desktop: 0.65 s and 31 MiB at
default threads, 5.62 s and 19 MiB with `--jobs 1`. The same build without
the sink layer measured 0.62 s and 5.29 s. The method is in the README.

## Limits recorded for after 0.1.0

The roadmap lists them under "After 0.1.0". The ones that weigh on the
figures above:

- no analysis across function calls or files;
- human-readable secrets (passwords, passphrases, seed phrases) are not reported unless a secret-named variable or a URL carries them, and a password of letters only is never reported;
- the algorithm named in a configuration map or an enum is not resolved;
- the command line tool does not build without the `tree` feature.

## What the owner should check by hand

- The three README captures were taken under Xvfb at 1400x900 (the export
  view at 1400x600) after a real drag and drop of `corpus/blind5`, with the
  repository mounted at `/srv/scancipher-rs` in a private mount namespace so
  that no local path shows. Window decorations and font hinting differ from
  a desktop session.
- The four label artifacts of blind5 and the clean lines flagged as
  `quantum-risk`: whether those lines are clean is a labeling choice.
