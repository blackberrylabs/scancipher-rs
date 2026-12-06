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
