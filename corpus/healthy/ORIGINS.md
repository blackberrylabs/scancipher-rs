# Healthy corpus: origins and measurement

## Origins

Vendored test data, extracted from pinned upstream tarballs by
`scripts/make_healthy_corpus.py` (not run in CI; the extract is committed).
Upstream licenses are permissive and permit redistribution with notice:

| Subset | Upstream | Tag | License | Scanned path |
|---|---|---|---|---|
| django/ | django/django | 6.1 | BSD-3-Clause | `django/` (906 .py files) |
| kubernetes/ | kubernetes/kubernetes | v1.37.3 | Apache-2.0 | `staging/src/k8s.io/` (1000 .go files, sorted, first 1000) |
| rust/ | rust-lang/rust | 1.99.1 | MIT OR Apache-2.0 | `library/` (1000 .rs files, sorted, first 1000) |

Extraction rule: files under the scanned path with the repository's main
extension, sorted by path, first N; files over 512 KB skipped. The
`SHA256SUMS` file in each subset freezes the extract.

## False-positive measurement (phase 3 review integration, December 6, 2026, at rules version 2026-12.1)

Scan: `scancipher-rs --format json scan-repo corpus/healthy` over 2,906
scanned files. The phase 2 measurement (43 findings) is superseded: rule
coverage grew in the phase 2 review integration and the phase 3 secret
and material families added their first real detections.

- Total findings: 53.
- True detections: 51. Real usages of MD5 (12, Django cache and legacy
  hashers), SHA-1 (5, Django cache keys), non-cryptographic randomness
  (30: Django test runners, Kubernetes fuzzers and tests using
  math/rand), versioned certificates (3, Kubernetes apiextensions test
  fixtures), and one private key versioned in source
  (apiextensions-apiserver test/integration/conversion/webhook.go line
  236). The certificate and key detections are factually correct: the
  tool cannot know the material is throwaway test data, and surfacing
  committed private keys is its job.
- False positives: 2 (0.69 per 1,000 files), unchanged from phase 2.
  Both in Kubernetes
  `staging/src/k8s.io/api/certificates/v1beta1/types_swagger_doc_generated.go` line 140: documentation strings
  mentioning `crypto/ecdsa.SignASN1` and `crypto/ed25519.Sign`, matched
  by the name-mention rules despite the call-context tightening. String
  literals are indistinguishable from code at the regex level; the
  syntax-tree iteration (conditional, after phase 3) removes this class.

Threshold from the roadmap: at most one false positive per 1,000 files.
Measured: 0.69. Met, with the same margin note: one more false positive
crosses the threshold.

Known noise, not counted as false positives: true detections in test
and fuzzer files (`*_test.go`, fuzzers). Test-pattern recognition and
separate reporting is a later engine iteration, per the specification.

## Drift note (syntax-tree track phase 4, December 7, 2026, at rules 2026-12.9)

The count above (53 findings, 2 false positives) was measured at rules
2026-12.1. Two later changes moved the measured total without a
re-measurement of the false-positive rate:

- The library-family widening of the rule table (rules 2026-12.3 and
  2026-12.4, merged before the syntax-tree track started) added the
  `ALG-CONST-BROKEN` family and widened the randomness rules to the
  `rand.New`/`NewSource` shapes: the same corpus now reports 84
  findings (4 broken-algorithm constants, 12 MD5, 6 SHA-1, 56
  randomness, 3 certificates, 1 private key, 2 name-mention findings).
- The syntax-tree pass (phases 1 to 4) adds no finding of its own on
  this corpus and its phase 4 duplicate collapse removes none here;
  the two name-mention false positives at
  `types_swagger_doc_generated.go:140` survive the discrimination
  analysis because their matches sit inside string literals that are
  map values - not arguments of a logging or printing call, not
  standalone messages - which the analysis deliberately keeps: a
  string the tree cannot attribute to prose stays a finding.

The drift guard in `crates/core/tests/healthy.rs` carries the ceiling;
the full false-positive re-measurement belongs to the next review of
this corpus.

## Token-semantic union measurement (December 7, 2026, at rules 2026-12.10)

The token-semantic layer (docs/arbitration-token-semantics.md, union
C) reads its algorithm names from the sourced reference
(`crates/core/data/algorithms.toml`) and adds findings the line
engine cannot see. Scan: `scancipher-rs --format json scan-repo
corpus/healthy`, measured as the union C against the line engine A.

- Total findings: 119 (A alone: 84; the union adds 35).
- Added detections, every one verdicted: 30 in django - the legacy
  password hasher registry (`hashers.py`: `md5$$`, `sha1$$`,
  `PBKDF2SHA1PasswordHasher`, `MD5PasswordHasher`), the cache-key
  MD5 machinery (`staticfiles/storage.py`, `core/cache/`), the
  SQLite digest registrations (`db/backends/sqlite3/_functions.py`:
  MD5, SHA-1, SHA-224), and the database digest function exports
  (`db/models/functions/`: MD5, SHA-1, SHA-224) - and 5 in the Rust
  standard library tests (`compiler-builtins/builtins-test`:
  `Xoshiro128StarStar::seed_from_u64(0)`, a PRNG seeded with a
  fixed value). All are true detections: the code genuinely names
  and registers the algorithms; SHA-224 is deprecated per the
  reference, MD5 and SHA-1 broken. The union surfaces them because
  they sit in string literals and identifiers the line engine's
  call-context rules do not match.
- False positives added by the union: 0. The token layer's
  precision controls (string-position gating, guard and path
  words, local-only signals, the stop lists of
  `crates/core/data/token_semantics.toml`) hold the django
  bound-field `bf` variables, the kubernetes `castNewObj` and
  `NewRandomName` compounds, the Rust `rc2` variables and the
  CSPRNG names (`SystemRandom`, `BCrypt`, `crypt_and_tag`) silent.
- The two phase 2 name-mention false positives at
  `types_swagger_doc_generated.go:140` are unchanged; the union
  adds nothing beside them (EdDSA and ECDSA string mentions are
  held by the string gate).
- Measured false positives: 2 over 2,906 files (0.69 per 1,000),
  unchanged; the roadmap threshold (at most one per 1,000 files)
  still holds with the same margin note.


## Prose-suppression re-measurement (December 7, 2026, at rules 2026-12.12)

The prose suppression became the engine default: a match of an
algorithm or API-name rule lying inside a comment or inside a
string the discriminator classifies as prose (an argument of a
logging, printing or formatting call, or a standalone message) is
dropped, with a per-rule opt-out. The corpus re-measures at 118
findings - one fewer than the union's 119.

- Removed (1): `django/contrib/auth/hashers.py:378`, the
  `SHA1-CALL` match on `PKCS5_PBKDF2_HMAC_SHA1().` inside the
  `PBKDF2SHA1PasswordHasher` class docstring ("compatible with
  other implementations of PBKDF2, such as openssl's
  PKCS5_PBKDF2_HMAC_SHA1()"). A documentation mention, not a use;
  the class's real SHA-1 use, `digest = hashlib.sha1` two lines
  below, stays detected. Verdict: the removal is correct, the
  discriminator classifies the docstring as prose.
- Added: none.
- The two phase 2 name-mention false positives at
  `types_swagger_doc_generated.go:140` are unchanged (Go struct
  tag strings are not prose positions the discriminator knows);
  the measured false positives stay 2 over 2,906 files.
