# scancipher-rs specification

Version 0.10, December 6, 2026. Incorporates the two independent counter-reviews of the earlier draft, the four owner arbitrations (GUI without Tauri in phase 1, `mcp` subcommand, MPL-2.0 accepted, MSRV 1.94), the rename to scancipher-rs, the switch to an all-English codebase and documentation, the phase 4 arbitrations (not-yet-valid certificates reported, key sizes checked across the chain, an explicit finding when the certificate analysis is skipped, failure semantics of a hostile endpoint, the Heartbleed probe reading the echoed payload length, the probe version cross-check), the phase 5 arbitrations (a file target of the MCP server is governed by the project root's configuration while a directory target is a scan root of its own, every failure of a named tool surfaces as an `isError` result, an allow list that names no real root refuses startup, the network-off CI configuration built and tested per crate for real, the salted finding id carrying its full truncated HMAC), and the phase 6 arbitrations: the desktop application rides the stable Tauri v2 line (v3 exists only as an alpha at this date and was rejected), the compiled frontend bundle is committed so the CI needs no npm and its only network egress stays the RustSec database, the last scan report lives in the application state so an export serializes what the engine produced rather than a webview payload, the actions view sorts migrations by priority then by scope (the report model carries no effort field, and scope - the number of detections to migrate - is the honest, measurable proxy for the effort the earlier wording promised), the window capabilities are narrowed to the three permissions the application uses, and the bundle coherence and the architecture boundary are frozen by tests so a dead interface cannot ship green. The phase 8 arbitrations: the project license moves from MIT to Apache-2.0 (owner decision, so that the patent grant binds every user instead of being one branch of a choice; the MCP SDK `rmcp` already declares Apache-2.0, which made the MIT label inexact for a distribution carrying it), the desktop interface is restyled without touching logic (the report model, the exposure verdicts and the command signatures are the engine's, the styling stays in `crates/gui/ui`), and the committed frontend bundle remains the reproducible artifact the CI builds against; three crates go to the registry, not five - `scancipher-gui` and the umbrella `scancipher` carry `publish = false` (a Tauri application installs from source, needing the system webview and the committed bundle, and the umbrella crate has no content of its own). The phase 7 arbitrations: no Apple Developer ID account exists, so notarization is deferred until one does and the macOS archive ships un-notarized with the Gatekeeper first-run consequence stated in the README; the crates.io publication and the v0.1.0 tag are deferred to the owner's own audit of the software (the package contents and the publish order - core, then mcp, then the binary - verified by dry-runs, docs/release.md being the runbook, phase 9 carrying the release); the vendored dependency tree is not committed (the Tauri stack weighs hundreds of megabytes), reproducibility resting on the committed Cargo.lock plus scripts/vendor.sh and its verified --locked --offline build; the speed guard asserts the scanned file count because a regression that skips files reads as speed, and the GitHub fleet not being pinned to one CPU model is why its floor keeps twice the target as margin; a release directory verifies completely or not at all - the signed manifest first, coverage of every entry including dotted names, checksums, per-archive signatures, and nothing else in the directory - a guarantee six adversarial review rounds sharpened arm by arm and the CI pins by driving the shipped script against fabricated holes.

## 1. Purpose

scancipher-rs is a cryptographic inventory and compliance analysis scanner, written in Rust. It answers two questions about a target: which algorithms, protocols and keys are in use, and which of them would survive an attacker with a quantum computer or AI-assisted cryptanalysis. Two target types are covered: a code base (repository or directory of files) and a network endpoint (TLS host). Results come out as native JSON, CycloneDX 1.6 CBOM, SARIF for CI, or readable terminal text.

The tool is designed as a post-quantum migration instrument, not a mere list of defects: every detected use of classical asymmetric cryptography carries its NIST replacement target and its migration priority, derived from the lifetime of the data it protects.

The tool offers three surfaces sharing one engine: a CLI, an MCP server for coding assistants, and a desktop application. A first diagnostic needs a single command: `scancipher-rs .` on a path, `scancipher-rs example.com` on a host. The explicit subcommands `scan-repo` and `scan-endpoint` remain available; the target is detected automatically when no subcommand is given.

## 2. Context: asymmetric cryptography at the end of 2026

In early December 2026, the durability of classical asymmetric cryptography, RSA first with its dominant deployment size of 2048 bits, left the specialized venues for the general news wires.

On December 1, Anthropic announced it had found, using unreleased Claude models, a theoretical way to break encryptions that protect the Internet. The Cryptography Incident Review Group, a body of cryptographers from MIT, Stanford and other institutions, examined the results; Scott Aaronson assessed that no deployed system was in immediate danger. On December 5, Anthropic and OpenAI jointly stated they had identified "weaknesses" in cryptographic protocols, with no "immediate threat" to the public, and had reported this work to the US government; the New York Times reports that the NSA asked them to suspend their cryptanalysis research.

On December 2, the NSA, the Office of the National Cyber Director and CISA jointly stated that AI and quantum computing "represent a significant threat" to cryptographic systems in use, while not constituting an "immediate and widespread threat", and called for an immediate acceleration of the transition to post-quantum cryptography for national security systems. On December 3, the European Union echoed the call, following the Quantum Act presented in late November. The deadlines circulating in these announcements: 2031 for high-risk organizations, 2035 for the rest. In the United States, NIST IR 8547 sets the same trajectory: RSA-2048 deprecated by 2030, disallowed after 2035.

The "harvest now, decrypt later" rule makes the topic urgent even without a quantum computer: data captured today will be decrypted the day the break becomes practical, so any long-lived confidential data protected by classical asymmetric cryptography is already in deferred risk.

The operational consequence is an inventory: every organization must know where its classical asymmetric algorithms and keys live, and the lifetime of the data they protect. That is precisely what scancipher-rs produces, in the CBOM format transition programs expect. The December 2026 news is the reason for this project, not a wrapper: without an inventory, no migration plan starts.

## 3. Positioning

Three open source tools serve as references. CryptoScan (IBM Research, Python) audits source code and produces CBOMs; it remains slow on large code bases and assumes a virtual machine. CBOMkit (IBM) provides the services and dashboards, in Java, with server components to deploy. testssl.sh (bash) remains the reference for command line TLS auditing; it requires bash and external binaries, and does not cover source code. None of the three runs as a single local binary with no deployed service, and none ties code inventory to post-quantum migration priorities.

scancipher-rs occupies that gap, with one precision: the CLI is a single binary with no runtime dependency; the graphical application is a separate package that ships or installs its web view (WebView2 bootstrapping on Windows, WebKitGTK on Linux), as Tauri requires. The tool unifies code audit and TLS audit, scores quantum exposure by data lifetime, and exposes its capabilities to AI assistants over MCP. The audience is the security engineer, the continuous integration pipeline, and the AI agent that writes code.

## 4. Principles

**Local by default.** The tool sends nothing: no telemetry, no remote API, no report upload. The nuance must be written down: an AI assistant consuming the MCP server may be remote, and whatever enters its context leaves the machine. The MCP server therefore redacts the `evidence` field by default, and its documentation says so. Certificate revocation checking, which queries the issuing authority, is out of scope for v0.1.

**Deterministic for the code part.** Two runs over the same code base produce the same report, up to the timestamp: detections sorted in a stable order (relative path, line, rule), timestamps in UTC in RFC 3339 format, report identifier as a UUID version 5 derived from a defined subset (root, rules version, normalized detections) that excludes the timestamp and secret bytes, with a namespace frozen in the code, paths relative to the scanned root. The network audit is time-dependent by nature (certificate expiry) and by server state: for it, the guarantee covers probe order and result sorting, not report identity.

**Simple by default.** `scancipher-rs .` works with no configuration and prints a readable report. Every advanced option has a sensible default. The tool never asks for an account, an API key, or a network connection for the code part. A single suppression mechanism in v0.1: the `.scancipher.toml` file, versionable and reviewed in code review. The inline suppression comment comes after v0.1, with a per-language syntax (`#` in Python, `//` in Rust and Go, `--` in SQL), tested in table by extension.

**Migration-oriented.** Every detection of classical asymmetric cryptography carries three extra fields: the NIST replacement target (ML-KEM, ML-DSA, SLH-DSA or hybrid), the migration priority (high, medium or low, based on the lifetime of the protected data), and the reference of the targeted standard (FIPS 203, 204 or 205). Every rule also carries its classical replacement: replacing MD5 with SHA-256, 3DES with AES-256, RC4 with AES-GCM is the same migration discipline, in the classical sense this time. A report without an exit plan does not serve the transition.

**Confidential.** When a hardcoded secret is detected, the report signals its presence, its type, its length and its position, nothing more. No excerpt, no fingerprint: a truncated prefix shrinks an attacker's search space, and an unsalted fingerprint lets a candidate key be confirmed offline. Non-disclosure is tested automatically (see section 11).

**Open source.** Apache-2.0 license for the code, rules and documentation included, with its express patent grant and its trademark clause; pattern borrowings from gitleaks (MIT) and the WebKitGTK LGPL relinking obligation are credited in the third-party notices file.

## 5. Architecture

The project is a Cargo workspace of four crates. The engine is a library without a user interface (file walking, network and serialization live in it): the CLI, the MCP server and the graphical application only call it and format its results. The `core` network stack is isolated behind the Cargo feature `network`, disableable for code-only auditing.

```
scancipher-rs/
  Cargo.toml            # workspace root
  fuzz/                 # cargo-fuzz targets, detached manifest (nightly)
  crates/
    core/               # scan engine, models, rules (network and tree features)
      data/cyclonedx/   # pinned CycloneDX 1.6 schemas, shipped with the crate
      rules/*.toml      # detection rules, versioned data
      queries/<lang>/   # tree-sitter queries of the syntax-tree pass, versioned data
    cli/                # scancipher-rs binary, mcp subcommand included
    mcp/                # MCP server over stdio (rmcp), called by cli
    gui/                # Tauri v2 application (phase 6)
  corpus/               # labeled, healthy, tls, expected (golden reports)
```

Detection rules are data, not code. Each rule lives in `crates/core/rules/*.toml`, embedded at compile time through `include_str!` and deserialized at startup. A rule carries its identifier (within a per-language family, for instance `PY-RND-001`), its category, its pattern, its severity, its recommendation, its reference (CWE, NIST publication, compliance framework), and its replacement: the modern algorithm for a classical deprecation (MD5 to SHA-256), the NIST target for classical asymmetric cryptography. This split lets rules be tested in table, added without touching the engine, and versioned: the report contains `rules_version`. A labeled corpus (file, line, expected rule) freezes the expected behavior; without one, neither recall nor precision can be measured.

Selected dependencies, to be pinned during the relevant phase:

| Domain | Crates |
|---|---|
| CLI and errors | `clap` (derive), `serde`, `serde_json`, `thiserror` |
| Walking and rules | `ignore` (built-in parallel walking), `rayon` (processing), `regex` with `RegexSet` (multi-pattern prefilter), `toml`, `sha2` (stable identifiers), `uuid` (v5, frozen namespace), `time` (RFC 3339) |
| Encoding | `encoding_rs` (non UTF-8 files, UTF-16) |
| Network and certificates (`network` feature) | `tokio`, `rustls` with its `aws-lc-rs` provider (ML-KEM hybrid groups; cmake required at build time), `x509-parser`, `webpki-roots` (MPL-2.0, accepted) |
| MCP server | `rmcp` (Apache-2.0) |
| Graphical interface (phase 6) | `tauri` v2 (the stable line; v3 is alpha-only at this date and rejected), `tauri-plugin-dialog` (save dialog); HTML/TypeScript + Tailwind frontend, bundled by esbuild with the result committed |
| Tests and validation | `jsonschema`, `quick-xml` (`pom.xml`), `rcgen` and `tokio-rustls` (test servers), `cargo-fuzz` |

`walkdir` is not retained: the `ignore` crate provides parallel walking. Syntax-tree confirmation via `tree-sitter` was the conditional track this specification reserved: the trigger condition was met (the blind2 corpus measured the line engine at 86.0 percent recall, below the phase 2 thresholds), the arbitration was written before any grammar was added ([docs/arbitration-syntax-tree.md](arbitration-syntax-tree.md): twelve grammar crates behind one tree-sitter core, all MIT, a 22 MB binary increase, parsing confined to prefiltered candidate files), and the track is built: the `tree` feature of `scancipher-core`, on by default, carries the grammars and the query files under `crates/core/queries/`, versioned data like the rules. A `--no-default-features` build of the core carries neither the network stack nor the grammars and is the regex-only line engine.

## 6. Source code audit (scan-repo)

### 6.1 Detection categories

| Category | Detections | Default severity |
|---|---|---|
| Broken algorithm | MD5, SHA-1, DES, RC4, including the CryptoJS spellings (`CryptoJS.DES`, `CryptoJS.HmacMD5`, `CryptoJS.HmacSHA1`), Ruby's `OpenSSL::HMAC.hexdigest("MD5")` and `OpenSSL::Digest::MD5`/`SHA1`, and PHP's mcrypt constants (`MCRYPT_ARCFOUR`, `MCRYPT_DES`) | High |
| Deprecated algorithm | 3DES, Blowfish, including PHP's `MCRYPT_3DES` and `MCRYPT_BLOWFISH` | Medium |
| Key too short | RSA < 2048 bits (RGS profile: 3072), ECC < 224 bits, weak curves (secp112r1/r2, secp128r1, secp160r1/r2, secp192r1, prime192v1, brainpoolP160r1) under any library spelling (`nistP192`, `MBEDTLS_ECP_DP_SECP192R1`, `P192SigningKey`), and short sizes passed to a library generator (`RSA::createKey(1024)`, `RSACryptoServiceProvider(512)`, a receiver-less `initialize(1024)` in a Kotlin apply block, the Rust `dsa` crate's `KeySize::DSA_1024_160`) | High |
| Weak mode | AES-ECB, including manual block-by-block encryption (a raw `Encrypt`/`encrypt_block` loop over fixed chunks is ECB built by hand, emitted as a to-confirm hint when the loop is not visible on the line), the Rust `ecb` crate's `ecb::Encryptor`/`EcbDecryptor` type names, and PHP's `MCRYPT_MODE_ECB` | High |
| Nonce or IV | Fixed or reused IV on authenticated encryption (AEAD, GCM): Critical; an IV or nonce assigned from a literal or a fixed byte initializer through a named constant (`STATIC_IV`, `fixedIv`, `legacyNonce`, any language form, including the Rust `const ..._IV: [u8; N] = *b"..."`), including the declaration line of a named IV or nonce whose byte-array initializer opens on the following lines (`fixed_nonce[12] = {`, `var agentIV = [16]byte{`): High; and, as a documented heuristic for the line-based engine, a `byte[]`-typed declaration whose name contains iv or nonce and whose line ends right after `=` (`byte[] ArchiveIV =`, `byte[] IV =`): the initializer sits on the next line, so the declaration line is flagged: High; "CBC without MAC" or "reused IV" hints across files: Low, marked as to-confirm | case by case |
| Non-cryptographic randomness | `Math.random`, `random.random`, `java.util.Random`, Kotlin's `new`-less `Random(<seed>)` and `kotlin.random.Random`, `rand.Intn`, `System.Random`, `rand(time(NULL))`: one rule per language; a PRNG seeded with any fixed value, a token or identifier derived from the clock (`SystemTime`, `Instant`, `currentTimeMillis`), and PHP's `str_shuffle`/`array_rand` for tokens | Medium |
| Quantum risk | RSA, ECC, ECDSA, ECDH, DH, EdDSA, through generic names and whole API families: JCA `KeyAgreement.getInstance("XDH"/"X25519"/"X448")` and `Signature.getInstance("Ed25519"/"Ed448"/"EdDSA")`, a JCA key-pair generator's `initialize(256/384/521)`, JJWT `SignatureAlgorithm.EDDSA/ES256/RS256/PS256` and `Jwts.SIG.*`, JWT/JOSE `alg` names (`alg: "EdDSA"`, `algorithms: ["RS256"]`, `algorithm="ES256"`), the .NET `ECDsa.Create()`/`ECDiffieHellman.Create()`/`RSA.Create()`/`DSA.Create()` factories, the Go `crypto/rsa` calls (`rsa.EncryptOAEP`, `rsa.SignPSS`...) and `crypto/ecdh` curves (`ecdh.P256()`, `ecdh.X25519()`), the Python `cryptography` key types (`X25519PrivateKey`, `Ed25519PrivateKey`, `ec.ECDH()`, `padding.OAEP`/`PSS`), and PHP's sodium `sodium_crypto_sign*`/`box*`/`kx*` | Info (`quantum` profile: Medium) |
| PQC detected | ML-KEM, ML-DSA, SLH-DSA (states `pqc-ready`, `pqc-hybrid`), round-3 names still present in real code: `kyber`, `dilithium`, `falcon`, `sphincs`, `liboqs`, `oqs` (state `pqc-legacy-name`, Info) | Info, positive mention |
| Hardcoded secret | private key files, `BEGIN PRIVATE KEY` blocks, literal symmetric key (entropy heuristic), a key- or secret-named variable initialized from a byte-array literal (the declaration line is flagged when the bytes follow on later lines), a secret-named declaration, assignment or getter bound to a human-readable string or byte literal through the tree pass's secret-binding analysis (the name is tokenized on camelCase and snake_case, and the value gate rejects placeholders, lookup keys, URLs, paths, format strings, prose and namespace names - the entropy gate stays the path for unnamed literals), provider-prefixed API tokens (Stripe `sk_live_`/`sk_test_`/`rk_live_`/`whsec_`, GitHub `ghp_`/`gho_`/`ghs_`/`github_pat_`, Slack `xox[abpr]-`, Google `AIza`), a high-entropy literal wrapped in a parse or encode call and assigned to a key- or credential-named variable (`CryptoJS.enc.Utf8.parse("...")`), Python byte-string `*_KEY` constants (`DES_KEY = b"..."`, entropy-gated), and C/C++ `static const char api_token[N] = "..."` arrays | Critical |
| Versioned cryptographic material | certificates and public keys in the repository (`.pem`, `.crt`, `.pub`) | Info, feeds the CBOM |

Two design caveats. A `pqc-ready` state means "standardized algorithm detected", not "validated implementation": the FIPS compliance of an implementation cannot be read from calling code, and the report does not claim it. The "CBC without MAC" and "reused IV" hints are cross-file properties that a pattern engine cannot establish: they are emitted as Low with an uncertainty note, excluded from recall thresholds, and inter-procedural detection stays out of scope.

The engine is no longer line-oriented alone: the syntax-tree pass (section 6.2) closes the limits a line could not cross - a key size passed to a user-defined wrapper through the wrapper analysis, the Kotlin `(a..b).random()` range draw through the range analysis, a string literal returned by an IV-named getter through the getter analysis. The limits that remain, because a rule that would catch them also fires on correct code: inter-procedural flow beyond one in-file call level (a wrapper's own callers are not followed, a parameter forwarded twice is invisible), wrapper call sites that pass the size as a keyword argument (the analysis reifies positional integer literals), getters whose return is not a string literal (a decoded byte array, a referenced constant), and hand-written LCGs (any arithmetic loop can be one). Each is measured out or arbitrated on the corpora rather than chased.

Thresholds depend on the targeted framework: the `default` profile follows NIST thresholds, the `rgs` profile follows annex B1 of the French general security reference framework (higher RSA sizes), the `strict` profile raises the hints, and the `quantum` profile raises classical asymmetric cryptography. The rule carries its framework, the report displays it.

### 6.2 Detection engine

First engine iteration: regex over text content, line by line, with line and column capture, gated by a literal prefilter before fine application. Every rule's pattern is parsed with `regex-syntax` - the same parser the `regex` engine compiles with - and reduced to a set of mandatory-literal branches: every match of the pattern contains at least one literal of each clause of one branch. The branch sets of an alternation are kept per alternative and the branch sets of a concatenation are crossed, so a match must satisfy a whole branch - one alternative's mandatory literals and nothing else - to reach a rule's regex, however the parser has factored or reordered the pattern. Case-insensitive patterns contribute their case variants as literals, folded to ASCII lowercase so one literal covers each ASCII cluster, while the non-ASCII fold variants (U+017F, U+212A) keep their own. Each language bucket holds one `aho-corasick` automaton over the folded literals of its rules plus the language-agnostic rules: a file, then a line, that contains none of a rule's branch literals cannot match it and is dismissed without a single regex pass. A pattern with no usable literal set always runs: the prefilter only ever over-approximates. Per-rule regexes compile lazily, on the first prefilter hit. The regex is a prefilter, a confirmation heuristic limits false positives: call context (`hashlib.md5(` counts, the word `md5` in a documentation URL does not), language inferred from the extension, test patterns recognized as such and reported separately.

On the files the prefilter kept - and only those, a property the arbitration froze and a test pins - the syntax-tree pass ([docs/arbitration-syntax-tree.md](arbitration-syntax-tree.md)) parses the file with `tree-sitter` (twelve grammars, one core, behind the `tree` feature of `scancipher-core`, on by default) and composes three kinds of decisions over the regex findings. Confirm: a candidate of a confirming analysis (a positional size argument, a receiver-bound size, a range draw, a receiver factory) is a finding only once the tree establishes its fact. Add: a finding the regex could not see - an import alias resolved to its package, a multi-line literal initializer flattened to its declaration line, a wrapper's generator call reified with the caller's literal, an IV-named getter synthesized from its return, a secret-named binding (a declaration, an assignment or a getter) whose value literal the tree extracted and the secret-binding analysis gated: a human-readable secret bound to an unmistakable name is a finding whatever its entropy, while placeholders, lookup keys, URLs, paths, format strings, prose and namespace names are not. Suppress: a finding of an opted-in rule whose match sits in a comment or a prose string, and a receiver use whose declaration already carries the same rule's detection. One fact, one item: a tree-produced finding that lands on a line a plain regex item of the same category already reports is a duplicate, and the regex item is the one that stands - a deterministic choice, so a regex-only build and a default build agree on every line the regex already flagged. The fallback is total: no grammar for the bucket, a parse past its timeout, a tree contaminated with `ERROR` nodes past the threshold - each yields "no opinion" and the regex result stands, so the engine is never worse than the line engine on any file. With the feature off (`--no-default-features`), the confirming candidates never existed and the engine is the regex-only line engine of before.

Measured on the 100,000-file performance corpus (release build, tree feature on): 0.49 s wall time at default threads (best of 3: 0.49, 0.50, 0.49 s), 4.31 s with `--jobs 1` (4.31, 4.32, 4.33 s), 21 to 22 MB peak memory at default threads; the tree pass parses only the prefiltered candidates, 1,031 of the 100,000 files on this corpus (1.03 percent), a count the test suite pins against the prefilter's own decision.

Behavior is measured on a labeled corpus with explicit thresholds (per-category recall and precision, see the roadmap). The syntax-tree iteration of this section is built (arbitration and phased trail in [docs/arbitration-syntax-tree.md](arbitration-syntax-tree.md) and the roadmap); the effective reading of PEM and DER files for key size remains a conditional track, arbitrated on the blind3 measurement.

### 6.3 Walking and performance

Walking relies on the `ignore` crate, which honors `.gitignore` and `.ignore`. Hidden files are walked (`.env` and friends are prime secret locations); hidden directories are walked too, except a fixed deny list of VCS metadata, virtualenvs and caches (`.git`, `.hg`, `.svn`, `.bzr`, `.venv`, `.tox`, `.nox`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, `.cache`, `.gradle`, `.idea`, `.vscode`, `.next`, `.nuxt`, `.terraform`, `.direnv`, `.yarn`, `.pnpm-store`, `.cargo`): a secret committed under `.github/workflows` or `.aws` is first-party material and must be reported. Binary files are skipped after null-byte detection; the exception is handled: UTF-16 and UTF-32 files (Windows, Java, C# sources) are recognized by their byte order mark and transcoded with `encoding_rs` instead of being silently ignored. Scanned size is capped at 10 MB per file, dependency inventory files included, processing is parallelized. Configuration files (`.env`, YAML, JSON, properties, extensionless `Dockerfile*`, `id_rsa*`) are scanned for secrets only, through a dedicated bucket. Target: speed measured in files per second and MB/s over a corpus of 100,000 files of about 1 GB, in under 30 seconds on an 8-core laptop, tracked as a non-regression guard on a pinned CI runner. The `--jobs` option bounds parallelism.

### 6.4 Data lifetime and migration priority

Quantum risk is scored by what the algorithm protects, not just by the algorithm. The `.scancipher.toml` file annotates project paths with the lifetime of the data they handle: `short` (session, ephemeral token), `long` (persistent key, certificate, archive, personal data), `unknown` by default. Every classical asymmetric detection inherits the lifetime of the nearest path and derives its migration priority:

| Data lifetime | Migration priority | Rationale |
|---|---|---|
| `long` | High | data exposed to the "harvest now, decrypt later" scenario |
| `unknown` | Medium | to clarify with the code owner |
| `short` | Low | the exposure window rarely outlives the break |

Every replacement target follows the NIST standards: RSA or ECDH key exchange to ML-KEM (FIPS 203) or hybrid X25519+ML-KEM; RSA, ECDSA or EdDSA signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) depending on the certification context.

The report's quantum exposure is derived as follows: any classical asymmetric algorithm breakable today (RSA < 2048, DH < 2048, weak curve) present in the target yields `at-risk`, which takes precedence over everything; otherwise the presence of a `long` usage yields `long-lived`; otherwise any classical asymmetric detected yields `legacy-only`, with `unknown` usages counting there at medium priority with a "to clarify" note; total absence of classical asymmetric yields `none`. For a network target, the quantum block reports acceptance of the X25519MLKEM768 hybrid and an exposure derived from the observed exchange: `at-risk` if the certificate key is undersized, `long-lived` otherwise, a certificate being by nature a long-lived secret.

### 6.5 Validated post-quantum algorithms and mapping table

The tool implements no cryptographic primitive. Writing a KEM or a signature without side-channel leakage requires implementation cryptography skills (constant time, hardware) that this project has no vocation to mobilize: a homegrown implementation would be the weak link of a tool meant as a guardrail. The tool recommends validated algorithms and, when it must negotiate (TLS audit), relies on existing, proven implementations: `rustls` 0.23.22 and later integrate the X25519MLKEM768 and SecP256r1MLKEM768 hybrid groups through their `prefer-post-quantum` feature, with the `aws-lc-rs` crypto provider.

The algorithms exist and are validated. State of the standards as of December 6, 2026:

| Algorithm | Former name | NIST standard | Status | Use |
|---|---|---|---|---|
| ML-KEM | Kyber | FIPS 203 (August 2024) | published | key encapsulation |
| ML-DSA | Dilithium | FIPS 204 (August 2024) | published | general signatures |
| SLH-DSA | SPHINCS+ | FIPS 205 (August 2024) | published | signatures, hash-based security |
| FN-DSA | Falcon | FIPS 206 | draft expected late 2026 or early 2027 | compact signatures; not recommendable before publication |
| HQC | | selected March 11, 2025 | standard expected around 2027 | ML-KEM backup for encapsulation |

Positions of the authorities that frame the tool's recommendations:

- NIST (IR 8547): RSA-2048 deprecated by 2030, disallowed after 2035.
- NSA (CNSA 2.0 suite, for US national security systems): ML-KEM-1024, ML-DSA-87, LMS and XMSS for firmware, full transition targeted by 2033.
- ANSSI (December 2023 follow-up notice, restated in recent positions): systematic hybridation between a proven classical algorithm and a post-quantum algorithm, except for hash-based signatures (SLH-DSA, XMSS, LMS); sensitive systems migrated by the end of 2030; qualification requirements including the quantum threat from 2027 for the most critical products, 2028 for the others. Aligned with the German BSI.

Mapping table the tool applies in its recommendations, for classical replacement and for the post-quantum target:

| Detection | Recommended target |
|---|---|
| MD5, SHA-1 (hashing) | SHA-256 minimum, SHA-3 for long-lived uses |
| DES, 3DES, RC4, Blowfish (symmetric encryption) | AES-256 in GCM, or ChaCha20-Poly1305 |
| AES-ECB, CBC without MAC (modes) | AES-GCM, authenticated encryption |
| Non-cryptographic randomness | language-certified generator (`crypto/rand`, `secrets`, `crypto.getRandomValues`) |
| Weak ECC curves | X25519 or P-256 in transition, then hybrid ML-KEM |
| RSA, ECDH, DH for key exchange (TLS and the like) | hybrid X25519MLKEM768; ML-KEM-1024 for CNSA 2.0 uses |
| RSA, ECDSA, EdDSA for general signatures | ML-DSA-65; ML-DSA-87 for CNSA 2.0 uses |
| Certification or long-lived signatures | SLH-DSA |
| Firmware or update signing | LMS or XMSS |
| Any other key encapsulation | ML-KEM (HQC cited as backup once its standard is published) |

Each rule carries one primary recommendation, the one most cases should follow without debate, and up to two conditional alternatives, shown only when context genuinely changes the answer: certification regime, firmware, size or speed constraints. An alternative always carries its condition and its cost. Examples: SLH-DSA verifies more slowly and produces larger signatures than ML-DSA, in exchange for purely hash-based security; ML-KEM-1024 makes exchanges heavier than ML-KEM-768, as required by CNSA 2.0. The profile (`default`, `rgs`, `strict`, `quantum`) selects the primary recommendation; alternatives remain visible in full outputs.

### 6.6 Dependency inventory

Hand-written code is not the majority of a project's cryptographic material: libraries are. The engine reads the dependency files of the usual package managers (`Cargo.lock`, `package-lock.json`, `go.sum`, `requirements.txt`, `pom.xml`, read with `quick-xml`), lockfiles or manifests as the case may be, and maps known cryptographic libraries (`ring`, `openssl`, `bouncycastle`, `liboqs`, and others) to the algorithms they provide. Package names are matched as each manifest spells them: crates.io names for `Cargo.lock`, npm names (scoped names compared whole), Go module paths, `groupId:artifactId` coordinates for Maven, and PyPI names normalized per PEP 503 (lowercase, runs of `-`, `_` and `.` collapsed to one `-`) for `requirements.txt`. A dependency file that is unreadable, over the size cap or fails to parse is counted as a skipped file in the report, never silently treated as an empty inventory. Transitive coverage varies by package manager: the report says so instead of suggesting otherwise. These detections are marked `dependency` and distinguished from first-party code in the report and in the CBOM. The inventory is not CVE matching (out of scope, section 12): it describes what is present, not what is vulnerable.

### 6.7 Suppressions and profiles

A single mechanism in v0.1: the project's `.scancipher.toml` file (ignored rules, excluded path patterns, dated suppression validity). A suppression may carry a `path`: it then silences the rule only for findings whose file is under that path, with the same component-prefix semantics as the exclusions; without a `path` it is project-wide, and network findings - which carry no file - are only reachable by suppressions without one. Suppressed alerts are counted in the summary, without detail, to stay honest about what was ignored. An expired suppression changes the report although the target did not move: this is an assumed exception to determinism, specific to the code part and documented as such. Four predefined profiles carry the framework and the severity: `default` (NIST), `rgs` (annex B1 of the French framework), `strict`, `quantum`.

## 7. Network audit (scan-endpoint)

Invocation: `scancipher-rs scan-endpoint example.com` (port 443 by default, `--port` option).

### 7.1 Checks

- Certificate: expiry (less than 30 days: Medium; expired: Critical; not valid yet: High), signature algorithm of the leaf and intermediates (SHA-1: High; SHA-256 and beyond: compliant), key sizes across the chain, leaf and intermediates alike (RSA < 2048: High), self-signed (High), unknown issuing authority (High, distinct from self-signed), hostname mismatch (High), incomplete chain (Medium), intermediates whose basic constraints do not mark them CA (Medium). Broader RFC 5280 conformance linting is arbitrated after phase 4.
- Protocols: SSLv3, TLS 1.0 or TLS 1.1 accepted: High. TLS 1.2 and TLS 1.3 accepted: Info, positive mention.
- Cipher suites: RC4, 3DES, NULL, EXPORT: High. Suites without ephemeral key exchange, hence without forward secrecy: Medium. ECDHE suites (forward secrecy): Info, positive mention. The report shows the strongest suite negotiated and the weakest accepted.
- PQC negotiation: X25519MLKEM768 hybrid exchange accepted (detected through the reference `rustls` negotiation on the `aws-lc-rs` provider, whose default group order prefers the hybrid): Info, positive mention; absence: a mention in the report's quantum block, without severity, since availability depends on the server.
- Heartbleed probe (heartbeat request whose declared length exceeds its payload; the answer counts as a leak only when it is longer than the request, so an honest RFC 6520 echo is not flagged) and TLS compression extension reading (CRIME): two cheap probes, included in version 1 of the TLS audit. Both probes carry the server name and the full suite offer, like every other probe, so their answer describes the audited virtual host, not the default one. A protocol answer counts only when it carries the version offered: a version-intolerant stack that answers TLS 1.2 to every hello is reported as accepting TLS 1.2, not everything.

### 7.2 Technical note: TLS enumeration

`rustls` negotiates neither SSLv3 nor TLS 1.0/1.1, and implements only modern suites. It therefore cannot observe that a server accepts a weak protocol: you do not detect what you refuse to speak. Enumeration relies on a minimal homegrown TLS client (forged ClientHellos, reading of ServerHellos and alerts), but not by opening one connection per suite: the method is testssl.sh's, one ClientHello offers all suites of a given version, the server's chosen suite is read, removed, and the loop repeats. Cost is proportional to the number of accepted suites, not to the number of existing suites; the 20-second-per-endpoint target remains attainable.

Second point: `rustls` aborts the handshake as soon as a certificate is invalid (expired, self-signed, unknown authority). A scanner must report these cases, not stop: the reference negotiation therefore uses a custom verifier that accepts the handshake, collects the chain and lets the engine classify. `rustls` remains the reference for healthy negotiation and cryptographic validation. When the reference negotiation cannot complete at all - a server that only speaks obsolete protocols, a non-conforming stack - the certificate checks are skipped and the report says so with an explicit finding (`CERT-ANALYSIS-SKIPPED`, Info) instead of failing silently. This homegrown layer is the most expensive part of the project; it is isolated in a dedicated module of `core`, tested offline against local servers, and its parsers (handshakes, PEM, DER) are continuous fuzzing targets.

Third point, failure semantics and bounding. An endpoint that cannot be connected to at all (refused, unroutable) is a runtime error, not an empty report: the first probe doubles as the reachability check, and no extra connection is spent. Everything after that is a probe, and a probe that fails mid-way (a reset, an oversized record, a hostile stream of records) reads as "no answer". Every read syscall is bounded individually: the record layer sets the socket timeout to the remaining budget before each read and fails once the deadline is reached, so a peer that dribbles one byte at a time cannot stretch a single record past its bounds; the reference negotiation drives `rustls` through a deadline-bounded stream wrapper for the same reason. The endpoint budget caps every step - protocol probes, suite enumeration, the two dedicated probes and the reference negotiations - and an expired budget truncates the report: the findings gathered before the deadline are kept and returned, never discarded.

### 7.3 Determinism and revocation

Timeouts bounded at 5 seconds per attempt, protocols and suites probed in a fixed order, results sorted: two scans of an unchanged server produce the same report up to the timestamp. The 20-second endpoint budget is enforced end to end: every probe, every read syscall and the reference negotiations are capped at the remaining budget, so the total audit time stays within the budget plus at most one socket timeout. Revocation checking (OCSP or the issuing authority's revocation list) is out of scope for v0.1: it requires communication with a third party, its fit with the local-first principle is debatable, and it will be arbitrated after phase 4.

## 8. Reports

### 8.1 Native ScanReport format

Main JSON structure:

```json
{
  "schema_version": 1,
  "id": "urn:uuid:5e7a2c41-9b6d-5f8e-a3c2-1d4b7e9f0a2c",
  "timestamp": "2026-12-06T09:00:00Z",
  "target": { "type": "code", "root": "/path/to/project" },
  "scanner": { "version": "0.1.0", "rules_version": "2026-12" },
  "files_scanned": 412,
  "items": [],
  "summary": { "critical": 1, "high": 3, "medium": 2, "low": 0, "info": 8, "suppressed": 4 },
  "quantum": {
    "exposure": "long-lived",
    "at_risk": false,
    "classical_usages": 5,
    "long_lived_usages": 2,
    "pqc_ready_usages": 1,
    "migration_priorities": { "high": 2, "medium": 3, "low": 0 }
  }
}
```

The report `id` is a UUID version 5 derived from the subset defined in section 4, excluding the timestamp and secret bytes. Each `CryptoItem` contains: a stable identifier (rule, relative path, hash of the normalized context; for a secret, the hash excludes the secret bytes). The normalized context is the trimmed line with inner whitespace runs collapsed to one space - for a secret, with the matched span replaced by a fixed placeholder - plus an occurrence index that keeps identical lines distinct; the line number stays in `location` and out of the id, so inserting lines above a finding does not shift the ids below it and `--baseline` reports only real changes (ids took this shape before 0.1.0). Secret item ids are therefore not injective: two different secrets of the same length at the same place share one id, and a rotation is invisible to `--baseline`. This is the price of the redaction requirement and it is a documented limit, not an accident; a project that needs rotation detection sets a salt in `.scancipher.toml` (`[secrets] salt = "..."`), and the id then embeds a truncated HMAC-SHA256 of the bytes under that salt - twenty-four hex characters, 96 bits, above the MAC truncation floor of NIST SP 800-107. The salt is a project field, therefore public: a salted id is a verification oracle for the secret at that slot, bounded only by the secrecy of the secret itself. It confirms a guess; it does not reveal. The id-excludes-bytes criterion above holds by default, unless a salt is configured, and the configuration is this deliberate, documented opt-in. `rule_id`, title, severity (`Info`, `Low`, `Medium`, `High`, `Critical`), category, algorithm, PQC state (`pqc-ready`, `pqc-hybrid`, `pqc-legacy-name`, `vulnerable`, `n/a`), origin (`first-party` or `dependency`), location (relative path, line, column for code; host, port for network), an actionable recommendation, the CWE reference and framework, and `evidence` written per category (type, length, position for a secret; a short excerpt for a plain algorithm pattern). Classical asymmetric items add: `migration` (NIST target algorithm), `data_lifetime` (`short`, `long`, `unknown`) and `migration_priority` (`high`, `medium`, `low`), and every rule up to two `alternatives` (algorithm, usage condition, cost), present in the full report and detailed by `--explain`, never forced into the default display.

The quantum block's exposure follows its own scale, distinct from severity so that a reader never confuses `summary.critical` with the quantum level:

| `exposure` value | Reading |
|---|---|
| `none` | no classical asymmetric detected |
| `legacy-only` | classical asymmetric limited to short-lived data |
| `long-lived` | classical asymmetric protecting long-lived data |
| `at-risk` | asymmetric breakable today in the classical sense: migration is immediate, regardless of lifetime |

The SARIF export deliberately omits `uriBaseId`: artifact URIs are relative paths, so the exports stay machine-independent (golden reports compare byte to byte across runners) and local-first (no absolute paths leak a machine's layout). Network findings of phase 4 use `host:port` as the artifact URI under the same rule. This arbitration is final for v0.1.

Severity measures classical risk (MD5, short key), exposure measures quantum risk (presence of classical asymmetric and the secret's lifetime). The two scales are deliberately separate: against Shor's algorithm, RSA-1024 and RSA-4096 both fall, and it is severity that notes the classical weakness of RSA-1024, not quantum exposure.

### 8.2 CycloneDX 1.6 CBOM export

The mapping strictly follows the 1.6 schema:

- one component per distinct algorithm (deduplicated by primitive, parameter set and OID), not one entry per occurrence; each first-party algorithm component carries `evidence.occurrences`, one reference per finding (relative file path and line, deduplicated, sorted),
- `assetType` takes its values from the schema: `algorithm`, `certificate`, `protocol`, `related-crypto-material`,
- certificates are `certificate` assets with `certificateProperties` (subject, issuer, validity, signature algorithm, format); `related-crypto-material` covers keys and material (private, public, symmetric), never carrying their value,
- origin accompanies the inventory: first-party algorithm components reference their findings through their `evidence.occurrences`, and dependency components (type `library`) record their origin as a component property (`scancipher:origin` = `dependency`); certificates, protocols and cryptographic material carry neither, and secret values never enter the document; the deduplication key remains the triple (primitive, parameter set, OID),
- audited endpoints become `protocol` assets with `protocolProperties` (type `tls`, version, negotiated and accepted suites), emitted from the TLS phase onward.

The produced document is validated in tests against the official CycloneDX 1.6 JSON Schema and its referenced files (`spdx.schema.json`, `jsf-0.82.schema.json`), embedded and pinned under `crates/core/data/cyclonedx/` (inside the crate, not at the repository root, so that `cargo publish` ships them) so that validation does not depend on the network. The CBOM serial number is a UUID version 5 derived from the content, so that two exports of the same target differ only by timestamp. The CBOM is the inventory format post-quantum transition programs expect: it is the output to aim for when the inventory must leave the security team.

### 8.3 Terminal and exit codes

With no option, the report prints as text: per-severity counters, sorted detections, recommendations, and a quantum block (exposure, migration priorities). Options: `--format json|cbom|sarif|text`, `--output <file>`, `--quiet` (one-line summary), `--explain <rule_id>` (prints the rule, its reference, its remedy and its alternatives with conditions and costs), `--baseline <report>` (only stops on new detections, to install the tool on an existing repository), `--fail-severity <level>` (default `high`: High and Critical detections fail the run), `--jobs <n>`. The default text display shows only the primary recommendation: alternatives are an explicit request, not permanent noise.

`--baseline` semantics: comparison is by detection identifier, with the same `schema_version` required; suppressions apply before comparison; only detections absent from the reference report trigger the `--fail-severity` threshold.

SARIF export follows version 2.1.0: one `reportingDescriptor` per rule, one `ruleId` per result, the SARIF schema pinned under `crates/core/data/` and validated in tests like the other formats. Report text and recommendations are in English; field names and enum values are technical English. Further localizations remain an open item, not a v0.1 commitment.

Exit codes: 0 if no detection reaches the requested threshold, 1 if the threshold is reached, 2 for a usage error (`clap` argument errors, which already exit 2), 3 for a runtime error (nonexistent path, unreachable target). This contract is designed for continuous integration.

## 9. MCP server

The server speaks MCP over stdio through the `rmcp` crate (Apache-2.0, compliant with the license policy): the MCP specification (version negotiation, capabilities, notifications, `tools/list` pagination, cancellation, structured content) is too fine to be half-reimplemented, and strict clients reject an approximate server. It starts through the `scancipher-rs mcp` subcommand: a single published binary, the `cli` crate depends on the `mcp` crate. Two tools, with disjoint descriptions:

1. `crypto_scan`: `{ "target": string, "format": "summary"|"full" }`. The target is a file, a directory or a host (with optional port); a target that does not exist on disk is a host only in an explicit form - `host:port`, a bracketed IPv6, an IP address, or a dotted name whose last label is not a source or config extension - and anything else, including a broken symlink, is refused, so a typo like `config.py` never triggers a DNS lookup. `summary` (default) returns counters and the first 20 detections, `full` stops at the 100 cap with an explicit `truncated` field. The tool description explicitly states that the scan is local and network-free for the code part.
2. `crypto_export_cbom`: `{ "target": string }`. Writes the CBOM to a file under the project root and returns its path with a summary; the full CBOM is never returned inline, it saturates the assistant's context.

Received paths are canonicalized (including symlink resolution) before checking, and refused outside the project except by explicit configuration. The explicit configuration is the `SCANCIPHER_MCP_ALLOW` environment variable, a path list of additional scan roots; a variable that is set but names no real root - an unresolved editor variable, a lone separator, stray whitespace - is refused at startup with a message naming it, because an empty entry would match every path and silently disable the confinement. The CBOM export destination obeys the same confinement from the writing side: the file is written without following symlinks - an existing symlink at the destination is refused - and its directory must itself be under an allowed root, so allowing only a single file does not allow writing next to it. Responses are capped (100 detections, explicit `truncated` field), and the `evidence` field is redacted by default, more strictly still for secrets (type, length, position). Two documented exceptions travel with the responses: the absolute path of the scan root (needed to locate findings), and, when the project configures a secret salt, the finding id that embeds a truncated HMAC of the secret under that public salt - a verification oracle that confirms a guess without revealing anything.

A file target is governed by the configuration of the project root the server started in (or of the additional root it matched): profiles, dated suppressions, secret salt, lifetime annotations and exclusions apply exactly as the CLI's scan of that root would, and a file explicitly named inside an excluded path is skipped and counted. A directory target is a scan root of its own, like the CLI's `scan-repo`: its `.scancipher.toml` governs it. Every failure of a named tool - policy refusal, unreachable host, malformed parameters, scan error - surfaces as an `isError` tool result, the channel coding assistants display inline; only an unknown tool name stays a JSON-RPC error, which is protocol-level and the SDK's. An AI agent writing code thus gets a direct guardrail: the tool flags classical asymmetric cryptography and proposes the NIST target, before the code ships.

## 10. Graphical application

Tauri v2 (the stable line; v3 is alpha-only at this date and rejected), a single window, four views: target (drag and drop a folder or enter a host), report (the quantum block on top, filters by severity and category), actions (the five most urgent migrations), export (JSON, CBOM, SARIF through the save dialog). No scan logic in the frontend: every action calls `core` through a Tauri command, verified by an architecture test (the `gui` crate does not depend on rule data, command signatures are restricted to serialization types, the frontend makes no network call). The frontend is HTML/TypeScript with Tailwind, bundled by esbuild into a self-contained script; the compiled bundle is committed so the CI builds the application without npm, keeping the RustSec advisory database the only network egress of the CI jobs. Progress is streamed as Tauri events during the scan: the engine reports every walked file through an optional callback on the scan options (a pure observer), the interface coalesces the stream so a 100,000-file scan does not flood the webview, and the final event carries the walked total from that same counter rather than the report's skipped count.

Two integrity arbitrations. The last scan report lives in the application state, server side: an export serializes what the engine produced, never a payload the webview hands back - a compliance artifact's integrity must not rest on the frontend. The window capabilities are narrowed to the three permissions the application uses (events, the webview drag-and-drop listener, the save dialog) instead of the default core set. The actions view sorts the five most urgent migrations by priority, then by scope (the number of detections to migrate): the report model carries no effort field, and scope is the honest, measurable proxy for the effort the earlier wording promised - recorded here rather than left ambiguous.

Three tests freeze the phase's own criteria: the bundle coherence test (every reference of the shipped page resolves inside the bundle, no bare module specifier survives, no shipped script makes a network call), the architecture boundary test, and the export identity, pinned transitively and crate by crate so the headless CI never needs the webview's system dependencies: the gui render equals the engine serialization, and the CLI binary's output equals that same serialization on the same target, timestamp aside. The CI therefore splits in two: the headless job builds, tests and lints the workspace without the gui crate (which needs webkit2gtk), and a dedicated gui job installs the WebKitGTK system dependencies and builds, tests and lints it.

Distribution assumes its host dependency, credited in the third-party notices: Windows installer with WebView2 bootstrapping, macOS bundle on the system viewer, Linux AppImage bundling WebKitGTK (assumed LGPL relinking obligation).

## 11. Non-functional requirements

- Performance: speed measured in files per second and MB/s, target 100,000 files of about 1 GB in under 30 seconds on an 8-core laptop; an endpoint in under 20 seconds. Measured on a pinned CI runner (known CPU), with a non-regression guard, and the number published in the README. Arbitrated at phase 7: the runner image is pinned (`ubuntu-24.04`, 4 vCPU) but GitHub does not pin one CPU model across its fleet, so the guard asserts the scanned file count (a regression that skips files reads as speed, not as failure) and keeps a floor at twice the target; the published figure cites the runner and its vCPU count.
- Tests: rules tested in table (one entry per rule and per counter-example), labeled corpus with numeric thresholds (per-category recall and precision), golden reports compared field by field for every fixture and format, CBOM schema and its dependencies embedded, TLS tests against local servers, no network access in tests and corpora vendored into the repository, MCP tests with a simulated client, and the network-off configuration built and tested per crate in CI (the core default being the network feature, a workspace-wide `--no-default-features` builds nothing without it: the `mcp` crate pins core with default features off, and the CI runs both crates' tests without the feature, so the host-refusal branch of the MCP server is compiled and exercised). The graphical application adds three families: the bundle coherence test (every reference of the shipped page resolves inside the bundle however it is quoted, no bare module specifier survives, no shipped script makes a network call - comments and constructors included), the architecture boundary test (no rule data in the gui crate, command signatures restricted, dependencies restricted, no frontend network call), and the export identity, pinned transitively and crate by crate (the gui render equals the engine serialization, the CLI binary output equals the same) so the headless CI job never needs the webview's system dependencies.
- Secret non-disclosure, tested automatically: the bytes of a fixture secret and its substrings of 6 characters or more are searched in every produced surface (stdout, stderr, `--quiet`, `--output` file, JSON, CBOM, SARIF, logs, panic messages).
- Fuzzing: parsers exposed to untrusted input (TLS handshakes, PEM and DER, TOML rules) are `cargo-fuzz` targets, with size and depth limits.
- Quality: `rustfmt`, `clippy -D warnings`, MSRV pinned to 1.94 (`rust-version`) and the `cargo-deny` `deny.toml` installed from the first phase, with the rule that every new dependency goes through CI.
- Supply chain: `cargo-deny` (MIT, Apache-2.0, BSD, ISC and MPL-2.0 licenses accepted; GPL and AGPL refused), `cargo-audit` in CI (CVE matching on the tool's own dependencies, distinct from the scanned target, stays in scope). The RustSec advisory database consulted by these two tools is the only network egress of the CI jobs, explicitly authorized and documented as such.
- Signed distribution: SHA-256 sums and minisign signature for every archive, locked builds (`--locked`) and vendored dependencies for reproducible artifacts, Apple notarization for macOS (Developer ID, `notarytool`). Arbitrated at phase 7 (owner decision, December 2026): no Apple Developer ID account exists, so notarization is deferred until one does - the macOS archive ships un-notarized, with the Gatekeeper first-run consequence stated in the README, and the desktop application builds from source. The vendored dependency tree is not committed (the Tauri stack weighs hundreds of megabytes): reproducibility rests on the committed `Cargo.lock` plus `scripts/vendor.sh`, verified by a `--locked --offline` build. The signed-manifest rule: the checksums file is itself signed, and a release directory verifies completely (every archive listed, signed and checksummed, nothing else in the directory) or not at all.
- Installation: one archive per platform (Linux x86-64, Windows, macOS) published with every release; `cargo install scancipher-rs` also works once the crates are on crates.io. Arbitrated at phase 7 (owner decision, December 2026): the crates.io publication is deferred until the owner's own audit of the software is done; the package contents and the publish order (`scancipher-core`, then `scancipher-mcp` - the binary depends on both - then `scancipher-rs`) are verified by dry-runs, and `docs/release.md` is the runbook. The release tag `v0.1.0` is likewise the owner's to push: no tag, no archive and no publication leave the repository without his decision. Arbitrated at phase 8: three crates reach the registry, not five - `scancipher-gui` and the umbrella `scancipher` carry `publish = false`, since a Tauri application installs from source with the system webview and the committed bundle, and the umbrella crate has no content of its own; `cargo metadata` reports the other three as publishable.
- Documentation: README in English with five command examples covering common uses, one file per output format, third-party notices (gitleaks, WebKitGTK LGPL relinking) kept from the first phase.

## 12. Out of scope

No CVE matching on the target's dependencies: other tools do it, and an SBOM export, which would let those tools pick up the crypto inventory, remains an open decision, not a commitment. No automatic code fixing. No passive network traffic analysis. No online service or results database. No inter-procedural analysis (cross-file hints stay Low, to confirm). No Git history audit: a key removed from the latest commit stays in history, the tool only looks at the current state, and this choice is documented to avoid a false sense of coverage. Revocation checking is out of v0.1 (arbitrated after the TLS phase). The tool does not replace a formal risk analysis: it provides the inventory and the priorities, the migration decision remains with the organization.

## 13. Glossary

- CBOM: cryptographic bill of materials for a piece of software, standardized by CycloneDX 1.6 (`cryptoProperties`).
- SARIF: static analysis result interchange format, understood by GitHub Code Scanning and GitLab.
- PQC: post-quantum cryptography. NIST standards: ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), FN-DSA (FIPS 206, in progress) and HQC (selected, standard expected).
- Hybridation: combining a proven classical algorithm and a post-quantum algorithm in a single exchange or signature; recommended by ANSSI and BSI everywhere except for hash-based signatures.
- Forward secrecy: property of a key exchange where compromising a long-term private key does not decrypt past sessions.
- Harvest now, decrypt later: capturing encrypted data today to decrypt it when the break becomes practical.
- MCP: open protocol exposing tools to an AI assistant, typically over stdio.
- Finding: an individual result produced by a rule, located and assigned a severity.
