# Public benchmarks: survey and recall baseline

This document answers one question the blind corpora cannot: how does the
scanner behave on labeled data written by people outside this project? The
benchmarks surveyed here are public, independent and human-labeled, and the
two scripts mentioned in section 4 measure the release CLI against their own
labels. The numbers in section 5 are a baseline recorded once on the frozen
rules (`2026-12.12`, commit `cfb05f3`, `main`). They are not a tuning signal:
no rule, query or reference table was modified after reading them, and a
future rerun should expect the same numbers until the rules change.

## 1. What was surveyed

Crypto-API misuse benchmarks from the static-analysis literature, checked in
December 2026. License information comes from each repository or its
distribution page. "Vendoring" answers whether the benchmark files may be
committed into this repository: this project is Apache-2.0 and its
dependency policy (`deny.toml`) accepts MIT, Apache-2.0, BSD, ISC, MPL-2.0
and permissive equivalents, refusing GPL and AGPL for dependencies. Test
data under GPL can still be downloaded at measurement time and never
committed, which keeps the measurement reproducible without distributing the
data.

| Benchmark | URL | Maintainer | License | Vendoring | Size | Languages | Ground truth |
|---|---|---|---|---|---|---|---|
| Juliet C/C++ 1.3 | https://samate.nist.gov/SARD/test-suites/112 | NIST SARD | Public domain (17 USC 105), CC0 1.0 for foreign rights | allowed, kept out of the tree by size (153 MB archive) | 110+ CWEs, over 1.1 M test cases; this harness extracts the 5 crypto CWEs (310 C files) | C/C++ | per test case: `bad` flow vs `good` flows, function-level |
| Juliet Java 1.3 | https://samate.nist.gov/SARD/test-suites/111 | NIST SARD | same | same (77 MB archive) | 8 crypto CWEs extracted (296 Java files) | Java | same |
| CryptoAPI-Bench | https://github.com/CryptoAPI-Bench/CryptoAPI-Bench | Ya Xiao group, Virginia Tech | MIT | allowed | 203 Java files, 18 misuse families | Java | per file: misuse family, `*Corrected.java` clean variants; details also in an xlsx |
| ApacheCryptoAPI-Bench | https://github.com/CryptoAPI-Bench/ApacheCryptoAPI-Bench | same | none stated | refused: no license, nothing may be copied in | 50 MB, snippets from Apache projects | Java | per snippet, family-labeled |
| CamBench | https://github.com/CROSSINGTUD/CamBench | Rahaman et al., TU Darmstadt CROSSING | Apache-2.0 | allowed, downloaded at measurement time (38 MB tarball) | CamBench_Cap: 623 labeled Java files; CamBench_Real: labels for 20 external projects | Java | per usage, yaml: violation true/false, file, method, line, root line |
| OWASP Benchmark | https://github.com/OWASP-Benchmark/BenchmarkJava | OWASP | GPL-2.0 | refused for commit; download at measurement time would be legal but was not set up (see below) | about 2,740 test cases, `expectedresults-1.2.csv` | Java | per test case: category (crypto, hash, weakrand among eleven), expected CWE |
| MASC / CryptoGuard benchmarks | https://github.com/CryptoGuardOSS/cryptoguard | Rahaman et al. | CryptoGuard GPL-3.0; the MASC scenario dataset is not redistributed under a clear data license | refused / unclear | tool + benchmarks | Java | per scenario, rule-based |
| LICMA | https://github.com/stg-tud/licma | Algehed et al., TU Dresden | MIT | allowed | analyzer plus a handful of test cases; not a redistributable labeled corpus | Java, Python | per rule, expected misuses in csv |
| CryLogger | https://github.com/lucapiccolboni/crylogger | Piccolboni et al., Columbia | MIT | allowed | dynamic tool; the paper's dataset is Android APKs, not redistributable | Java, Android | runtime rules |
| Go crypto misuse study (SVM 2026) | https://github.com/ASSERT-KTH/crypto-api-misuse-detectors-go | Andersson, Monperrus (KTH) | MIT | allowed | replication package; the 329 analyzed projects are not bundled | Go | per project and rule, tool consensus |
| JScamd artifact (CamNode) | https://zenodo.org/records/20567432 | Wei et al.; JS cases from Badhe et al. | CC-BY-4.0 artifact; the original CamNode repository is gone | attribution required | packaged taint tool plus a JS case set | JavaScript | per case, misuse rules |
| Bandit examples | https://github.com/PyCQA/bandit | PyCQA | Apache-2.0 | allowed | functional test files of the tool, not a labeled crypto corpus | Python | per rule, expected findings |

Known label-quality issues reported in the literature, confirmed where
relevant by this measurement:

- Juliet's ground truth is data-flow, not pattern-based. A `goodG2B` variant
  keeps the bad sink code and prevents the flaw upstream, so a pattern
  scanner reports findings on lines the benchmark labels clean. The
  academic evaluations of CryptoAPI-Bench (arXiv 2112.04037) and the
  CamBench paper (arXiv 2204.06447) both document this misalignment. In
  this baseline the mapped categories produced no finding inside any good
  region, so the misalignment did not materialize; the harness reports the
  split anyway (section 4).
- Juliet's comission-flaw CWEs (CWE-325: a missing cryptographic step, and
  the salt CWEs 759/760) are invisible to any pattern engine by
  construction: the flaw is the absence of a call.
- CryptoAPI-Bench labels live in a spreadsheet, and several families place
  the misuse in an inter-procedural flow (a constant string passed through
  two methods), which a line engine sees only partially. The evaluation
  literature reports exactly this split between intra- and inter-class
  cases.
- CamBench was written to expose these gaps: its sensitivity directories
  (context, field, flow, object, path) hold `falsepositive` cases, where
  the misuse pattern is present but the flow prevents it. A line engine
  flags them by construction. The harness splits that count out (section
  5). One metadata defect was found during the measurement: a few yaml
  files under `fieldflow/falsepositive/` point at the sibling
  `truepositive` file; the harness classifies a file as clean only when
  every labeled usage in it is non-violating.
- OWASP Benchmark labels each test case with a vulnerability category and
  CWE in `expectedresults-1.2.csv`. The crypto-relevant categories are
  crypto (CWE-327), hash (CWE-328) and weakrand (CWE-330). The benchmark
  is GPL-2.0 and most of its 11 categories test non-crypto flaws, so it
  was not wired into the harness: the two Java suites measured here cover
  the same ground with permissive licenses and cleaner labels.

## 2. What was measured and why

Four suites, chosen because their licenses allow both the download and the
measurement, and their labels are parseable without a JDK or a build tool:

1. **CamBench_Cap** (Apache-2.0): the only suite with per-line yaml labels
   written for crypto detectors, including corrected variants and
   flow-sensitivity traps.
2. **CryptoAPI-Bench** (MIT): the most cited Java crypto benchmark, 18
   misuse families with clean corrected variants per family.
3. **Juliet Java 1.3** and **Juliet C/C++ 1.3** (public domain): the
   reference suite of NIST SARD, independent of every other corpus here,
   with two languages. Only the cryptographic CWE directories are
   extracted.

ApacheCryptoAPI-Bench carries no license and is excluded from measurement.
OWASP Benchmark is GPL-2.0; downloading it at measurement time would be
legal but its labels add nothing the four suites above do not cover.

## 3. Mapping the labels to the scanner's categories

The scanner's categories are those of SPEC section 6.1: `broken-algorithm`,
`deprecated-algorithm`, `short-key`, `weak-mode`, `weak-iv`,
`insecure-randomness`, `quantum-risk`, `pqc-detected`, `hardcoded-secret`,
`versioned-material`. A benchmark family maps to the categories that
express its misuse; a family the scanner has no category for is measured as
"not mapped" and stays out of the recall denominators, so the headline
numbers never reward or punish a scope the tool never claimed.

| Benchmark label | Scanner categories | Notes |
|---|---|---|
| CamBench brokencrypto | broken-algorithm, deprecated-algorithm | DES and RC4 are broken, 3DES and Blowfish deprecated |
| CamBench brokenhash | broken-algorithm | MD2, MD5, SHA-1 |
| CamBench ecbmode | weak-mode | |
| CamBench insecurerandom | insecure-randomness | |
| CamBench smallkeysize | short-key | |
| CamBench staticiv | weak-iv | |
| CamBench pbeparameters | none | PBE iteration count: no category |
| CryptoAPI-Bench brokencrypto, brokenhash, brokenmac | broken-algorithm, deprecated-algorithm | |
| CryptoAPI-Bench ecbcrypto | weak-mode | |
| CryptoAPI-Bench insecureasymmetriccrypto | quantum-risk | the benchmark calls RSA cipher use a misuse; the scanner reports classical asymmetric use as quantum-risk by design |
| CryptoAPI-Bench credentialinstring, predictablecryptographickey, predictablekeystorepassword, predictablepbepassword | hardcoded-secret | |
| CryptoAPI-Bench predictableseeds, untrustedprng | insecure-randomness | |
| CryptoAPI-Bench staticinitializationvector | weak-iv | |
| CryptoAPI-Bench pbeiteration, staticsalts | none | iteration count, salts: no category |
| CryptoAPI-Bench http, dummycertvalidation, dummyhostnameverifier, impropersslsocketfactory | none | plaintext transport and TLS certificate validation are out of scope for the code scanner |
| Juliet CWE-321 | hardcoded-secret | |
| Juliet CWE-327 | broken-algorithm, deprecated-algorithm | |
| Juliet CWE-328 | broken-algorithm | MD2, MD5, SHA-1 hashes |
| Juliet CWE-329 | weak-iv | |
| Juliet CWE-338 | insecure-randomness | |
| Juliet CWE-325, CWE-759, CWE-760 | none | missing cryptographic step, unsalted hash, predictable salt: comission flaws and salt properties |

The `quantum-risk` category is an inventory finding by design (SPEC 6.4):
it enters the measurement only where a benchmark family maps to it, and
the counts of quantum findings on clean files are printed separately, not
as false positives.

## 4. The harness

Two scripts, no vendoring, plain HTTP GET to public sources only.

`scripts/fetch-public-benchmarks.sh [cache-dir]` downloads four pinned
archives into a cache directory outside the repository (default
`${XDG_CACHE_HOME:-$HOME/.cache}/scancipher-benchmarks`, overridable
through `SCANCIPHER_BENCH_CACHE`), verifies each SHA-256 before extracting,
and refuses on mismatch. Pinned sources:

| Source | Pinned reference | Archive SHA-256 |
|---|---|---|
| CamBench | commit `3c5aeb7151fbee0074520a3730f71d299e18b20d` | `af5fbf69bb10dcc23593aa8f2359f2de28900cf8ef2a79a250120c413e799664` |
| CryptoAPI-Bench | commit `e6b6b50fef6970151300c1ac2de62e188ba6de19` | `ceb16a333d356e5b903c2e251b78b270ee13c2774e69b7dda493d79ea886bd2d` |
| Juliet Java 1.3 | SARD archive of 2017-10-01 | `d985f4177c2bcd7b03455a05c1c8f2e755f55c9eb250accd052f05f877347e60` |
| Juliet C/C++ 1.3 | SARD archive of 2017-10-01 | `ada9d7e1c323d283446df3f55bdee0d00bda1fed786785fe98764d58688f38eb` |

The Juliet extraction pulls only the cryptographic CWE directories; the
full archives stay compressed in the cache. Prerequisites: `curl`,
`sha256sum`, `tar`, `unzip`.

`scripts/public_benchmarks.py` runs the release CLI on each suite and
computes the metrics against each benchmark's own labels:

```
scripts/fetch-public-benchmarks.sh
env -u LD_LIBRARY_PATH cargo build --release -p scancipher-rs
env -u LD_LIBRARY_PATH python3 scripts/public_benchmarks.py --json /tmp/public-benchmarks.json
```

Options: `--cache DIR`, `--cli PATH` (default
`<repo>/target/release/scancipher-rs`), `--benchmarks LIST` (default all
four), `--report-dir DIR` (scan reports, default `<cache>/reports`),
`--max-list N` (entries printed in the missed and flagged lists),
`--json PATH` (machine-readable summary). Python 3, standard library only.
The scan exit code 1 (detections at or above the fail threshold) is
treated as a successful scan.

Measurement granularity, per benchmark:

- **CamBench_Cap**: recall counts a labeled violation when a mapped
  finding sits on the labeled usage line or root line (strict), and a
  second number accepts the whole labeled file, because a line engine
  legitimately reports the literal or the declaration line rather than
  the API call line the yaml names. Precision counts mapped findings
  inside the files labeled clean, split between the corrected variants
  and the flow-sensitivity `falsepositive` cases.
- **CryptoAPI-Bench**: recall counts a bad file with at least one mapped
  finding; precision counts mapped findings inside the `*Corrected.java`
  files.
- **Juliet**: each test file's `bad` function(s) (or the whole file when
  the filename carries `_bad`) are the flawed regions, the `good*`
  functions the clean ones, reconstructed by brace counting over
  comment-stripped text. Recall counts a test file when a mapped finding
  sits inside a bad region; precision is finding-level, the share of
  mapped findings that land in bad rather than good regions, split by
  good-flow kind (`goodG2B` keeps the bad sink, `goodB2G` the bad source,
  plain `goodN` fixes both). Mapped findings outside both regions, mostly
  algorithm names inside class names, are counted and printed but enter
  neither rate. Driver files (`Main.java`, `ServletMain.java`) and build
  files are excluded.

## 5. Baseline numbers

One run, release CLI `0.1.0-alpha.1`, rules `2026-12.12`, commit `cfb05f3`
on `main`, December 2026, tree feature on. Full output reproduced by the
commands of section 4.

| Suite | Expected (mapped) | Recall | Precision |
|---|---|---|---|
| CamBench_Cap | 250 labeled violations | 76.4% file-level (10.8% on the labeled line) | 51.3% (478 mapped findings, 233 in clean files: 3 in corrected variants, 230 in flow-sensitivity cases) |
| CryptoAPI-Bench | 156 bad files | 56.4% | 96.9% (128 mapped findings, 4 in corrected files) |
| Juliet Java | 194 bad test cases | 61.3% | 100% (289 findings in bad regions, 0 in good regions) |
| Juliet C/C++ | 238 bad test cases | 52.9% | 100% (486 in bad regions, 0 in good regions) |

Recall per scanner category. The denominators are the expected units
(violations or bad files) of the families that map to the category.

| Category | CamBench_Cap | CryptoAPI-Bench | Juliet Java | Juliet C/C++ |
|---|---|---|---|---|
| broken-algorithm | 88/107 (82.2%) | 44/74 (59.5%) | 85/85 (100%) | 90/108 (83.3%) |
| deprecated-algorithm | 23/69 (33.3%) | 16/40 (40.0%) | 17/34 (50.0%) | 36/54 (66.7%) |
| short-key | 7/36 (19.4%) | not in this suite | not in this suite | not in this suite |
| weak-mode | 23/23 (100%) | 8/8 (100%) | not mapped for CWE-327 | not mapped |
| weak-iv | 34/36 (94.4%) | 6/10 (60.0%) | 0/17 (CWE-329) | not in this suite |
| insecure-randomness | 22/25 (88.0%) | 1/19 (5.3%) | 34/34 (100%) | 18/18 (100%) |
| hardcoded-secret | not in this suite | 7/38 (18.4%) | 0/58 (CWE-321) | 0/112 (CWE-321) |
| quantum-risk | not measured | 6/7 (85.7%) | not mapped | not mapped |

Juliet per CWE (bad files recalled): Java CWE-327 34/34, CWE-328 51/51,
CWE-338 34/34, CWE-321 0/58, CWE-329 0/17; C/C++ CWE-327 54/54, CWE-328
54/54, CWE-338 18/18, CWE-321 0/112. The CWE-325, CWE-759 and CWE-760
files are excluded from the denominators as not mapped.

CryptoAPI-Bench per family (bad files recalled): brokencrypto 30/40,
brokenhash 28/32, brokenmac 2/2, ecbcrypto 8/8, insecureasymmetriccrypto
6/7, predictablecryptographickey 6/9, staticinitializationvector 6/10,
credentialinstring 1/8, predictablekeystorepassword 0/10,
predictablepbepassword 0/11, predictableseeds 0/18, untrustedprng 1/1;
the seven not-mapped families are excluded from the headline.

What the baseline shows, read from the missed lists:

- The flows a line engine cannot cross dominate the misses. Juliet CWE-321
  assigns the hardcoded key to a variable named `data` and the sink is
  identical in the bad and good flows, so both the secret-binding name
  gate and any pattern on the sink stay silent, by the precision design of
  the rules. CryptoAPI-Bench's predictablekeystorepassword and
  predictablepbepassword families hide the constant behind an identifier
  the same way, and predictableseeds passes a byte-array literal to
  `SecureRandom.setSeed` through a variable while the Java seed rule covers
  clock-derived seeds.
- Two name-shape gaps are measurable and precise. Juliet CWE-329 Java
  declares `byte[] initializationVector`, a name that contains no `iv`
  substring, so the `WEAK-IV-CONST` name-based heuristic and the
  token-semantic IV analysis cannot match it. CamBench's smallkeysize
  cases set `KeyPairGenerator.initialize(1024)`, which produces no
  `short-key` finding; the 7 recalled cases come from other shapes.
- The CamBench precision number is what it measures: 230 of the 233
  findings in clean files sit in the flow-sensitivity `falsepositive`
  cases, where the DES or MD5 pattern is present and the flow, not the
  pattern, is what CamBench says prevents the misuse. A pattern engine
  flags them; the 3 findings in corrected variants are the real false
  positives: the class name `CorrectedEcbMode` carries the ECB token, and
  the IV declaration of `CorrectedIv` is filled by `SecureRandom` two
  lines below the declaration the heuristic flags.
- The token-semantic layer carries CWE-327 in both languages: `TOK-DES`
  and `TOK-3DES` findings, and RC5, which no regex rule lists, reported
  as `deprecated-algorithm` through the token reference. CWE-328 splits
  between the token layer and the `MD5-JAVA` and `SHA1-JAVA` rules;
  CWE-338 is the `RND-C` and `RND-JAVA` rules (`rand()`,
  `java.util.Random`).
- Juliet's fixed variants call `Cipher.getInstance("AES")`, ECB by default
  in JCA. The scanner flags those lines with `JCA-AES-DEFAULT`; weak-mode
  is not a mapped category for CWE-327, so this enters neither rate, and
  the finding is correct against the benchmark's own label.

## 6. Limitations

- The measurement pins benchmark versions (section 4). A benchmark update
  changes the expected sets; the pin, not the benchmark, is the reference.
- The harness parses CamBench's generated yaml with a fixed-shape reader,
  not a yaml parser, to keep the script dependency-free. CamBench's files
  are machine-generated; the reader documents the exact shapes it reads.
- Juliet granularity is the flow variant, not the individual finding: a
  test file counts once, however many findings land in its bad region.
  Finding-level numbers are printed for the good-region side only.
- The `falsepositive` directories of CamBench measure flow sensitivity, a
  property the engine documents as out of scope (SPEC 6.2). Their findings
  are reported, not hidden, and the precision headline keeps them.
- CWE-321 recall is structurally zero for a pattern engine that refuses to
  flag unnamed string assignments: the benchmark hides the key behind
  `data`. The number is honest, and so is the design that produces it.
- No rule, query, stop list or reference table was modified after these
  numbers were read. The run of section 5 is the baseline; any rerun after
  a rules change should record its own output beside it, not overwrite it.
