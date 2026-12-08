# Algorithm reference table

`crates/core/data/algorithms.toml` is a sourced inventory of 130 cryptographic algorithms, modes, key sizes and curves. It is the single source of truth for algorithm names: the token layer reads it ([arbitration-token-semantics.md](arbitration-token-semantics.md)), and a gate holds the scanner to it (see "The coverage gate"). The consistency invariants are pinned by `crates/core/tests/algorithm_reference.rs` (parsing, unique canonicals, one canonical per alias per ecosystem, category and state values drawn from fixed sets, every cited source resolvable). The table carries its own `version` field, `2026-12.1`, which the build script of `scancipher-core` reads: reports state it as `scanner.reference_version` next to `rules_version`, and the CBOM as the `scancipher:reference-version` property of its tool component. SARIF carries neither version. Change the field whenever a row, an alias or a source changes.

## Sources

Every source below was retrieved on 2026-12-07 with a plain GET request for the public document. Nothing about this project was sent anywhere. Two ANSSI documents could not be fetched: cyber.gouv.fr and ssi.gouv.fr sit behind Imperva bot protection and answer plain GETs with a challenge page, including for direct PDF paths. Their values in the table (the 3072-bit RGS minimum for RSA and DH) are marked `source_verified = false` and rest on the project specification (SPEC sections 6.1 and 6.7) plus memory. Every other source was fetched and read.

| Key | Title | Version | URL | Verified |
|---|---|---|---|---|
| cyclonedx-registry | CycloneDX cryptography definitions | lastUpdated 2026-02-24 | https://github.com/CycloneDX/specification/blob/master/schema/cryptography-defs.json | yes |
| iana-jose | IANA: JOSE signature and encryption algorithms | live registry | https://www.iana.org/assignments/jose/web-signature-encryption-algorithms.csv | yes |
| iana-jose-curves | IANA: JOSE elliptic curves | live registry | https://www.iana.org/assignments/jose/web-key-elliptic-curve.csv | yes |
| iana-ssh | IANA: SSH protocol parameters | live registry | https://www.iana.org/assignments/ssh-parameters/ssh-parameters.txt | yes |
| iana-tls-groups | IANA: TLS supported groups | live registry | https://www.iana.org/assignments/tls-parameters/tls-parameters-8.csv | yes |
| iana-tls-signatures | IANA: TLS SignatureScheme | live registry | https://www.iana.org/assignments/tls-parameters/tls-signaturescheme.csv | yes |
| nist-ir-8547 | NIST IR 8547, Transition to Post-Quantum Cryptography Standards | final, October 2026 | https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf | yes |
| nist-sp800-131ar2 | NIST SP 800-131A Rev. 2 | March 2019 | https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf | yes |
| nist-sp800-131ar3-ipd | NIST SP 800-131A Rev. 3 | initial public draft | https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar3.ipd.pdf | yes |
| nist-sp800-57pt1r5 | NIST SP 800-57 Part 1 Rev. 5 | May 2020 | https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf | yes |
| nist-fips-203 | FIPS 203, ML-KEM | August 2024 | https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf | yes |
| nist-fips-204 | FIPS 204, ML-DSA | August 2024 | https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf | yes |
| nist-fips-205 | FIPS 205, SLH-DSA | August 2024 | https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf | yes |
| nist-sp800-38d | NIST SP 800-38D, GCM and GMAC | November 2007 | https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf | yes |
| bsi-tr-02102-1 | BSI TR-02102-1, Cryptographic Mechanisms | 2026-01 (2026-01-23) | https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf | yes |
| anssi-rgs-b1 | ANSSI RGS v2, annexe B1 | referentiel v2 | https://cyber.gouv.fr/sites/default/files/2014/11/rgs_annexe_B1.pdf | no (bot protection) |
| anssi-guide-mecanismes | ANSSI, Guide des mecanismes cryptographiques | 2.05 | https://cyber.gouv.fr/publications/guide-des-mecanismes-cryptographiques | no (bot protection) |
| rfc7465 | RFC 7465, Prohibiting RC4 Cipher Suites | February 2015 | https://www.rfc-editor.org/rfc/rfc7465.txt | yes |
| rfc8996 | RFC 8996, Deprecating TLS 1.0 and TLS 1.1 | May 2021 | https://www.rfc-editor.org/rfc/rfc8996.txt | yes |
| rfc8439 | RFC 8439, ChaCha20-Poly1305 | June 2018 | https://www.rfc-editor.org/rfc/rfc8439.txt | yes |
| rfc9325 | RFC 9325 (BCP 195) | August 2023 | https://www.rfc-editor.org/rfc/rfc9325.txt | yes |
| iacr-sha1-collision | The first collision for full SHA-1 | 2017 | https://eprint.iacr.org/2017/190 | yes |
| iacr-sha1-shambles | SHA-1 is a Shambles | 2020 | https://eprint.iacr.org/2020/014 | yes |
| iacr-md4-md5-collisions | Collisions for MD4, MD5, HAVAL-128 and RIPEMD | 2004 | https://eprint.iacr.org/2004/199 | yes |
| iacr-md5-rogue-ca | Chosen-prefix MD5 collisions, rogue CA | 2009 | https://eprint.iacr.org/2009/111 | yes |
| sweet32 | Sweet32, birthday attacks on 64-bit block ciphers | 2016 | https://sweet32.info | yes |
| weakdh-logjam | Logjam, weak Diffie-Hellman | 2015 | https://weakdh.org | yes |
| roca-ches17 | ROCA, practical factorization of Infineon RSA moduli | 2017 | https://crocs.fi.muni.cz/public/papers/rsa_ches17 | yes |
| jca-standard-names | Java Security Standard Algorithm Names | Java SE 21 | https://docs.oracle.com/en/java/javase/21/docs/specs/security/standard-names.html | yes |
| openssl-evp-ciphers | OpenSSL EVP_CIPHER manual pages | master | https://github.com/openssl/openssl/tree/master/doc/man7 | yes |
| openssl-evp-digests | OpenSSL EVP_MD manual pages | master | https://github.com/openssl/openssl/tree/master/doc/man7 | yes |
| python-hashlib | Python standard library, hashlib | live | https://docs.python.org/3/library/hashlib.html | yes |
| python-cryptography | Python cryptography library | latest | https://cryptography.io/en/latest/hazmat/primitives/cryptographic-hashes/ | yes |
| pycryptodome-docs | PyCryptodome cipher modules | latest | https://pycryptodome.readthedocs.io/en/latest/src/cipher/cipher.html | yes |
| node-crypto | Node.js crypto module | live | https://nodejs.org/api/crypto.html | yes |
| go-crypto-packages | Go standard library crypto index | live | https://pkg.go.dev/crypto | yes |
| go-xcrypto | Go golang.org/x/crypto | live | https://pkg.go.dev/golang.org/x/crypto | yes |
| dotnet-cross-platform-crypto | .NET cross-platform cryptography | live | https://learn.microsoft.com/en-us/dotnet/standard/security/cross-platform-cryptography | yes |
| libsodium-docs | libsodium documentation | live | https://doc.libsodium.org | yes |
| rustcrypto-hashes | RustCrypto hashes | master | https://github.com/RustCrypto/hashes | yes |
| rustcrypto-block-modes | RustCrypto block modes | master | https://github.com/RustCrypto/block-modes | yes |
| rustcrypto-aeads | RustCrypto AEADs | master | https://github.com/RustCrypto/AEADs | yes |
| rustcrypto-signatures | RustCrypto signatures | master | https://github.com/RustCrypto/signatures | yes |
| rustcrypto-kems | RustCrypto KEMs | master | https://github.com/RustCrypto/KEMs | yes |
| rustcrypto-elliptic-curves | RustCrypto elliptic curves | master | https://github.com/RustCrypto/elliptic-curves | yes |
| rustcrypto-password-hashing | RustCrypto password hashing | master | https://github.com/RustCrypto/password-hashing | yes |
| liboqs-readme | liboqs | main | https://github.com/open-quantum-safe/liboqs | yes |
| mbedtls-v36-headers | Mbed TLS v3.6.0 headers | v3.6.0 | https://github.com/Mbed-TLS/mbedtls/tree/v3.6.0/include/mbedtls | yes |
| php-openssl-ciphers | PHP openssl_get_cipher_methods | live | https://www.php.net/manual/en/function.openssl-get-cipher-methods.php | yes |
| php-sodium | PHP Sodium | live | https://www.php.net/manual/en/book.sodium.php | yes |
| ruby-openssl | Ruby OpenSSL module | master | https://docs.ruby-lang.org/en/master/OpenSSL.html | yes |
| crypto-js-readme | crypto-js library | master | https://github.com/brix/crypto-js | yes |

Two facts were checked and came back negative. FIPS 206 (FN-DSA) has no page on csrc.nist.gov at the retrieval date, so the Falcon row carries no conformance claim and cites IR 8547's statement that the standard is in development. SP 800-131A Rev. 3 exists only as an initial public draft; its statements are labeled with that status everywhere they appear.

## Method

The CycloneDX registry supplied the canonical families and variants (104 algorithm families, 15 curve groups). IANA supplied the protocol-facing names: JOSE `alg` and `enc` values, JOSE curve names, SSH kex, encryption, MAC and host-key names, TLS supported groups and signature schemes. The TLS cipher suites are deliberately absent from the table: `crates/core/src/tls/suites.rs` already carries the full IANA transcription, and duplicating it here would create two copies of the same data.

Each row carries: `canonical`, `family` (hash, mac, block-cipher, stream-cipher, mode, aead, signature, kem, key-agreement, kdf, password-hash, prng, curve), `category` in the scanner's vocabulary (broken-algorithm, deprecated-algorithm, short-key, weak-mode, weak-iv, insecure-randomness, quantum-risk, pqc-detected, hardcoded-secret, versioned-material, or `ok` for safe algorithms kept as precision anchors), `pqc` (vulnerable, pqc-ready, pqc-hybrid, pqc-legacy-name, n/a), `state` as of 2026-12-07 (recommended, acceptable, legacy, deprecated, disallowed, broken), `quantum` (vulnerable for Shor, weakened for Grover-halved margins, resistant, n/a for non-cryptographic generators), `aliases` per ecosystem with the exact spelling each ecosystem uses, `ambiguous_tokens` for spellings that collide with common words (des, cast, seed, rand), `key_size` rules where relevant (minimum bits per profile), `profiles` where NIST, ANSSI and BSI disagree, `end_of_life` keyed by source, `status` keyed by source, `known_issues` (named attack, year, source), `replacement`, `cwe`, and `sources` (keys into `[sources]`).

The `state` and `quantum` values apply a documented reading of Grover's algorithm: a 128-bit symmetric margin halves to an effective 64 bits, so AES-128, SHA-256, SHA3-256 and 128-bit-tag AEADs are `weakened` while AES-256, SHA-384/512, SHA3-384/512 and ML-KEM/ML-DSA/SLH-DSA are `resistant`. `recommended` means future-proof under that reading: quantum-resistant primitives, or symmetric and hash primitives with at least a 128-bit post-quantum margin. The `n/a` quantum value marks non-cryptographic PRNG rows, where the question has no answer.

Aliasing choices: where one ecosystem spelling genuinely covers two canonicals (the Go `crypto/des` package provides DES and 3DES, the JCA `EC` name covers ECDSA and the curves), the alias sits on the row where it is most specific and the test forbids one alias pointing at two canonicals inside one ecosystem. Mode-bearing OpenSSL names (`AES-128-CBC`, `DES-ECB`) sit on the mode rows; the raw cipher rows keep only cipher identities.

`source_verified` defaults to true. 23 of 130 rows carry `source_verified = false`. The flag is conservative: one memory-derived value flags the whole row. The recurring causes: the ANSSI values (RSA row, DH row, secp256r1 row), the PHP `MCRYPT_*` constants (the mcrypt documentation was removed from php.net), .NET curve spellings taken from the scanner's own rules, the `SHA` JCA alias for SHA-1, `P192SigningKey`, the CryptoJS cipher spellings (the fetched README documents only AES, HmacSHA1 and SHA256 constructions), and the non-crypto PRNG rows, whose aliases come from the scanner rules rather than an API reference.

## Counts

130 algorithm rows, 52 sources, 962 aliases.

By family: hash 24, block-cipher 15, signature 19, aead 11, prng 10, mac 7, key-agreement 7, kem 7, mode 6, password-hash 6, stream-cipher 4, kdf 2, curve 12.

By category: ok 56, pqc-detected 20, deprecated-algorithm 14, quantum-risk 13, broken-algorithm 11, insecure-randomness 8, short-key 6, weak-mode 2.

By state: acceptable 59, recommended 27, broken 15, deprecated 14, disallowed 13, legacy 2.

By quantum: weakened 54, resistant 44, vulnerable 25, n/a 7.

By PQC state: n/a 85, vulnerable 25, pqc-ready 12, pqc-hybrid 4, pqc-legacy-name 4.

Aliases per ecosystem: generic 265, openssl 104, java 103, python 101, ssh 58, rust 67, c 50, dotnet 52, jose 47, php 29, node 29, go 36, ruby 21.

28 rows carry `end_of_life`, 19 carry `known_issues`, 19 carry `key_size`, 5 carry diverging `profiles`.

## The coverage gate

`crates/core/tests/reference_coverage.rs` scans `corpus/reference-aliases`, one code line per alias per ecosystem generated from the table by `scripts/make_reference_alias_corpus.py`. An alias is detected when its line carries a finding of the expected category whose `algorithm` is the row's canonical name or one of its aliases, ignoring case and separators. The gate asks for detection by something that names the algorithm, not by a given rule: removing one rule passes when another still reports the line under a name of the row. The test runs in the default build and is compiled out without the `tree` feature.

The aliases that are not detected are listed in `crates/core/tests/reference_coverage_allow.toml`, grouped under one reason per group. Some groups are real gaps, some deliberate precision gates, and some come from the generated line itself (invalid code, or the name placed in the wrong API); the reason says which. The gate fails:

- when an alias outside the list is not detected;
- when a listed alias becomes detected: delete it, so the list only shrinks;
- when a row with expect lines has no detected alias and is not under `unreached_rows`;
- when a row or alias of the table is missing from the corpus.

Rows of category `ok` whose aliases are all labeled clean (SHA-256, AES-GCM and the other sound algorithms) must stay silent and are not asked to be detected.

After a change of the table: run `python3 scripts/make_reference_alias_corpus.py`, review the corpus diff, then `cargo test -p scancipher-core --test reference_coverage`. A new alias that nothing detects needs a rule or a spelling the token layer can derive; adding it to the allow list is a decision to record, with its reason.

## The monthly refresh

`.github/workflows/refresh-algorithms.yml` runs `scripts/refresh_algorithms.py` once a month and on demand. The script reads every `[sources]` URL with a plain GET (user agent `scancipher-refresh`, nothing about the project or its users) and compares it with the snapshot `crates/core/data/algorithms.sources.lock.json`: a SHA-256 per document, the names of the CycloneDX and IANA registries, and the status and date of four NIST pages (SP 800-131A Rev. 3 final, FIPS 206 draft and final, IR 8547 final). When something changed, could not be fetched or has to be checked by hand, the workflow opens the issue "Algorithm reference: sources changed" with the label `algorithm-refresh`, or rewrites the body of the open one that has this label and title. The script stops fetching after 20 minutes (`--deadline`, in seconds) and reports the remaining sources as not fetched. It never edits the table or the snapshot.

The hash of an HTML page covers its visible text only. A github.com source is read as its raw file, its README or, for a directory, the list of its file names; the lock records the URL actually read. The two ANSSI documents answer plain GETs with a bot challenge: they have no stored hash, so every report lists them to be checked by hand in a browser, and the issue comes back each month.

```
python3 scripts/refresh_algorithms.py                 # report on stdout; exit 0, 2 (read it) or 1 (error)
python3 scripts/refresh_algorithms.py --update-lock   # accept the current state of the sources
```

To act on a refresh issue:

1. New or removed names: decide for each whether the table gains, changes or keeps a row.
2. NIST watch list: a final publication replaces the draft or the "in development" statement the table cites. Read it, then update `[sources]` and the rows.
3. Changed documents: open the source and see whether a value the table takes from it moved. A documentation page often changes without consequence.
4. Fetch failures: run the script again; if the address moved, update the `url` in `[sources]`.
5. If the table changed: update `retrieved` and `version`, apply the coverage gate procedure above and regenerate the golden reports ([release.md](release.md)).
6. Sources to check by hand: open each in a browser and compare it with what the table takes from it.
7. Run `python3 scripts/refresh_algorithms.py --update-lock`, commit the snapshot with the changes and close the issue.

## Coverage comparison against the rules

The comparison is computed by `scripts/algorithm_coverage.py`, committed with the table. Exact command, from the repository root:

```
python3 scripts/algorithm_coverage.py
```

The script loads the table and the detection rules (all files under `crates/core/rules/` except `dependencies.toml`, which lists libraries rather than detection rules), then compares by case-insensitive substring matching over the raw rule text. Substring matching is an approximation, chosen deliberately: a rule can only match a spelling that appears literally in its pattern or metadata. Its known blind spot works in one direction: a rule whose regex composes the spelling (the weak-curve rule builds `secp(?:112|128|160|192)[kr][12]` from parts) does not contain the literal `secp112r1`, so those rows show as reference-ahead even though the rule detects them. The doc summary below separates the real gaps from this artifact.

### Reference-ahead: table tokens no rule mentions

98 of 130 canonicals have at least one token no rule file contains. Read in three groups.

Safe algorithms without a rule (expected, and harmless): the SHA-2 and SHA-3 variants (SHA-384, SHA-512, SHA3-*), SHAKE, BLAKE2, Whirlpool, SM3, HMAC, CMAC, KMAC, Poly1305, SipHash, the recommended AEADs (AES-GCM-SIV, AES-OCB, AES-SIV, AES-KW, AES-CBC-HMAC, XChaCha20-Poly1305, XSalsa20-Poly1305, AEGIS), Camellia, ARIA, SM4, Twofish, Serpent, the post-quantum families (ML-DSA-44, SLH-DSA variants, LMS, XMSS, HQC, FrodoKEM, Classic-McEliece, ML-KEM-512), the hybrid groups SecP256r1MLKEM768 and sntrup761x25519, HKDF, PBKDF2, Argon2, scrypt, yescrypt, and the approved DRBGs. A scanner should not flag these, and the table keeps them as precision anchors.

Detected through composed regexes, not literals (artifact of the method): DES-EDE3 (the 3DES rule builds `des[-_]?ede3`), the weak curves (secp112r1 through secp192r1, prime192v1, nistP192, brainpoolP160r1, matched by character-class patterns), Curve25519 (matched as `x25519`), des-ede3, and the `c`-ecosystem function families (mbedtls_*, crypto_*).

Real gaps worth a rule one day, each a detection the scanner cannot make today: SHA-224 and the 224-bit hashes (NIST Rev. 3 draft retires them after 2030; no rule fires on `sha224`), HMAC-MD5 and HMAC-SHA1 in SSH configuration contexts (`hmac-sha1`), RC5, IDEA outside SSH, Skipjack, CAST-128, the SSH draft ML-KEM kex names, PBES2 in JWT libraries, ElGamal, and the `Dual_EC_DRBG` name itself.

### Rules-ahead: rule algorithm values without a table row

15 `algorithm = "..."` values in the rules have no row. Nine are not algorithm names: `Private key`, `Symmetric key`, `Certificate`, `Public key`, `AWS access key`, `API token` (material kinds, not algorithms), `Broken algorithm` and `Deprecated algorithm` (catch-all values of the constant rules), `JWT` and `JWT / JOSE` (protocol labels). The remaining four are real: `liboqs` and `circl` are library names the pqc rules detect as such; `kotlin.random`, `math/rand` and `Kernel#rand` are non-cryptographic generators the randomness rules detect but the table does not model, since the table rows cover their language siblings (`java.util.Random`, `libc rand`) and the Kotlin, Go and Ruby entries were cut for scope.

## Limits

The table has no Node `webcrypto` alias column and no WebCrypto `SubtleCrypto` spellings (RSASSA-PKCS1-v1_5, RSA-OAEP, ECDSA, ECDH appear in a rule but not in an ecosystem alias list). The `dotnet` aliases come from one overview page; class names the page does not show (the SHA-3 classes, `Rfc2898DeriveBytes` was kept and flagged) are unverified. The OpenSSL digest names come from the EVP_MD manual pages of the master branch, not a released version. ANSSI remains unfetched: whoever reruns the collection should retry the RGS annexe B1 with a browser session and update the two rows that cite it. The coverage script's composed-regex blind spot is documented above; a more precise comparison would extract literal branches from each pattern with the same `regex-syntax` parser the engine uses, which is exactly what the future consumer of this table would do.
