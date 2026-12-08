//! Sink-driven detection: parameter role x value provenance
//! (docs/arbitration-sink-provenance.md), behind the `sink`
//! feature, on by default. The API signature table
//! (`crates/core/data/api_roles.toml`) assigns a cryptographic role
//! to the parameters and receivers of the main crypto APIs of the
//! ten ecosystems; the provenance classifier says what each value is
//! born from (a literal, a named constant, a decoded literal, a map
//! element, a slice of a key, a zero-filled buffer, a non-crypto
//! generator, a clock, arithmetic over those); and the generic fact
//! table maps `role x provenance` to a category - a weak IV is weak
//! whatever the variable is called, a key built from a literal is a
//! hardcoded secret whatever the API is.
//!
//! The layer rides the parse the tree pass already produced and the
//! walk the token layer already runs, so a file is parsed and walked
//! once whatever asks for it. Its findings reuse the token layer's
//! report shape with `SINK-` rule ids, and a sink finding that lands
//! on a line an engine item of the same category already reports
//! collapses onto it, the engine item standing - the union is never
//! worse than the engine on any line.

pub(crate) mod analyze;
pub(crate) mod provenance;
pub(crate) mod table;

pub use table::ApiTable;

use crate::rules::Profile;
use crate::token::TokenFinding;
use crate::tree::{Grammar, discriminate::Discrimination};

/// Analyze one already-parsed file: the tree, the walk facts and the
/// discrimination the scan's tree pass produced. The findings carry
/// the full report field set; the scan collapses them against the
/// engine's own items of the same line and category and builds the
/// report items with the stable-id contract.
pub(crate) fn find(
    grammar: Grammar,
    facts: &crate::token::walk::FileFacts,
    fills: &crate::token::fills::Fills,
    text: &str,
    discrimination: &Discrimination,
    profile: Profile,
) -> Vec<TokenFinding> {
    analyze::analyze(
        grammar,
        facts,
        fills,
        text,
        discrimination,
        ApiTable::shared(),
        profile,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Profile;

    /// The `file:line [rule]` set of the layer's findings on one
    /// sample.
    fn rules_of(grammar: Grammar, text: &str) -> Vec<String> {
        let (tree, analysis) = crate::tree::analyze_file_full(grammar, text, true).expect("parses");
        let analysis = analysis.expect("analyzes");
        let facts = crate::token::walk::walk(grammar, &tree, text, &analysis);
        let fills = crate::token::fills::Fills::new(&facts, text);
        find(grammar, &facts, &fills, text, &analysis, Profile::Default)
            .into_iter()
            .map(|finding| format!("{} [{}]", finding.line + 1, finding.rule_id))
            .collect()
    }

    /// The findings of one sample with their exact coordinates, for
    /// the line-and-column tests.
    fn positions_of(grammar: Grammar, text: &str) -> Vec<(usize, u32, String)> {
        let (tree, analysis) = crate::tree::analyze_file_full(grammar, text, true).expect("parses");
        let analysis = analysis.expect("analyzes");
        let facts = crate::token::walk::walk(grammar, &tree, text, &analysis);
        let fills = crate::token::fills::Fills::new(&facts, text);
        find(grammar, &facts, &fills, text, &analysis, Profile::Default)
            .into_iter()
            .map(|finding| (finding.line, finding.column, finding.rule_id))
            .collect()
    }

    fn assert_has(rules: &[String], needle: &str) {
        assert!(
            rules.iter().any(|rule| rule.contains(needle)),
            "expected a finding containing {needle:?}, got {rules:?}"
        );
    }

    fn assert_lacks(rules: &[String], needle: &str, sample: &str) {
        assert!(
            !rules.iter().any(|rule| rule.contains(needle)),
            "no finding may contain {needle:?} on:\n{sample}\ngot {rules:?}"
        );
    }

    // ---- The call-row sinks, one sample per grammar. ----

    #[test]
    fn java_key_and_iv_literals() {
        let rules = rules_of(
            Grammar::Java,
            "class A {\n    void seal() throws Exception {\n        Cipher c = Cipher.getInstance(\"AES/CBC/PKCS5Padding\");\n        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(\"0123456789abcdef\".getBytes(), \"AES\"), new IvParameterSpec(\"fedcba0987654321\".getBytes()));\n    }\n}\n",
        );
        assert_has(&rules, "SINK-KEY-HARDCODED-SECRET");
        assert_has(&rules, "SINK-IV-WEAK-IV");
    }

    #[test]
    fn java_securerandom_setseed_and_signature_name() {
        let rules = rules_of(
            Grammar::Java,
            "class A {\n    void f() {\n        SecureRandom r = new SecureRandom();\n        r.setSeed(20180417);\n        Signature.getInstance(\"MD5withRSA\");\n    }\n}\n",
        );
        // setSeed on a SecureRandom supplements its entropy.
        assert_lacks(&rules, "SINK-PRNG", "SecureRandom.setSeed");
        assert_has(&rules, "SINK-MD5-BROKEN-ALGORITHM");
        // generateSeed is a secure generator, not a seed argument.
        assert_lacks(&rules, "generateSeed", "r.setSeed + generateSeed sample");
    }

    #[test]
    fn java_generate_seed_is_not_a_seed_argument() {
        let rules = rules_of(
            Grammar::Java,
            "class A {\n    String nonce() {\n        return Base64.getUrlEncoder().encodeToString(secureRandom.generateSeed(12));\n    }\n}\n",
        );
        assert!(rules.is_empty(), "got {rules:?}");
    }

    #[test]
    fn go_key_slice_iv() {
        let rules = rules_of(
            Grammar::Go,
            "package main\n\nfunc seal(key []byte) {\n    block, _ := aes.NewCipher(key)\n    iv := key[:block.BlockSize()]\n    mode := cipher.NewCBCEncrypter(block, iv)\n    _ = mode\n}\n",
        );
        assert_has(&rules, "SINK-IV-WEAK-IV");
    }

    #[test]
    fn go_zero_iv_vs_securely_filled_nonce() {
        let zero = rules_of(
            Grammar::Go,
            "package main\n\nfunc seal(key []byte) {\n    block, _ := aes.NewCipher(key)\n    iv := make([]byte, block.BlockSize())\n    mode := cipher.NewCBCEncrypter(block, iv)\n    _ = mode\n}\n",
        );
        assert_has(&zero, "SINK-IV-WEAK-IV");
        let filled = rules_of(
            Grammar::Go,
            "package main\n\nimport (\n    \"crypto/rand\"\n    \"io\"\n)\n\nfunc seal(key []byte) {\n    nonce := make([]byte, 12)\n    io.ReadFull(rand.Reader, nonce)\n    _ = nonce\n}\n",
        );
        assert_lacks(
            &filled,
            "SINK-IV-WEAK-IV",
            "io.ReadFull(rand.Reader, nonce)",
        );
    }

    #[test]
    fn go_aliased_math_rand_identifier() {
        let rules = rules_of(
            Grammar::Go,
            "package main\n\nimport (\n    \"encoding/hex\"\n    mrand \"math/rand\"\n)\n\nfunc DeviceNonce() string {\n    buf := make([]byte, 16)\n    mrand.Read(buf)\n    return hex.EncodeToString(buf)\n}\n",
        );
        assert_has(&rules, "SINK-IDENTIFIER-INSECURE-RANDOMNESS");
    }

    #[test]
    fn go_status_getter_is_not_an_iv() {
        let rules = rules_of(
            Grammar::Go,
            "package main\n\nfunc freshNonce(nonce []byte, len int) int {\n    return 0\n}\n",
        );
        assert!(rules.is_empty(), "got {rules:?}");
    }

    #[test]
    fn python_seed_constant_and_kwarg_iv() {
        let rules = rules_of(
            Grammar::Python,
            "FIXED_RUN_SEED = 12345\nrandom.seed(FIXED_RUN_SEED)\n",
        );
        assert_has(&rules, "SINK-PRNG-INSECURE-RANDOMNESS");
        let kwarg = rules_of(
            Grammar::Python,
            "master = b\"0123456789abcdef\"\ncipher = DES.new(master, DES.MODE_CBC, iv=master[:8])\n",
        );
        assert_has(&kwarg, "SINK-IV-WEAK-IV");
    }

    #[test]
    fn python_random_sample_is_not_a_seeded_constructor() {
        let rules = rules_of(
            Grammar::Python,
            "import random\nword_list = random.sample(WORDS, 3)\n",
        );
        assert!(rules.is_empty(), "got {rules:?}");
    }

    #[test]
    fn js_decoded_literals_and_map_entries() {
        let rules = rules_of(
            Grammar::Javascript,
            "const decipher = crypto.createDecipheriv(\n  \"bf-cbc\",\n  Buffer.from(keyHex, \"hex\"),\n  Buffer.from(\"0000000000000000\", \"hex\")\n);\n",
        );
        // A decoded literal IV is weak whatever the API is; a key from
        // an unknown name carries no static provenance.
        assert_has(&rules, "SINK-IV-WEAK-IV");
        assert_lacks(&rules, "SINK-KEY", "keyHex");
        let map = rules_of(
            Grammar::Javascript,
            "const CHANNEL_KEYS = {\n  alpha: \"alpha-only-shared-secret\",\n  beta: \"beta-channel-secret-2024\",\n};\n",
        );
        assert_has(&map, "SINK-MAP-KEY-MATERIAL-HARDCODED-SECRET");
    }

    #[test]
    fn rust_byte_key_and_zero_nonce_and_chained_fill() {
        let rules = rules_of(
            Grammar::Rust,
            "fn f() {\n    let k = StaticSecret::from([0x11u8; 32]);\n    _ = k;\n}\n",
        );
        assert_has(&rules, "SINK-KEY-HARDCODED-SECRET");
        let zero = rules_of(
            Grammar::Rust,
            "fn seal(key: &[u8; 16]) {\n    let mut nonce = [0u8; 12];\n    let enc = cbc::Encryptor::new(key, &nonce);\n    _ = enc;\n}\n",
        );
        assert_has(&zero, "SINK-IV-WEAK-IV");
        // ring's documented idiom fills the buffer from the CSPRNG:
        // the zero initializer never ships.
        let chained = rules_of(
            Grammar::Rust,
            "fn fresh_nonce() -> [u8; 12] {\n    let mut nonce = [0u8; 12];\n    ring::rand::SystemRandom::new().fill(&mut nonce).expect(\"system randomness\");\n    nonce\n}\n",
        );
        assert_lacks(
            &chained,
            "SINK-IV-WEAK-IV",
            "SystemRandom::new().fill(&mut nonce)",
        );
    }

    #[test]
    fn c_evp_roles_and_the_legacy_init_row() {
        let rules = rules_of(
            Grammar::C,
            "static const unsigned char card_key[16] = \"0123456789abcdef\";\nint seal(void) {\n    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();\n    EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, card_key, NULL);\n    EVP_CIPHER_CTX_free(ctx);\n    return 0;\n}\n",
        );
        assert_has(&rules, "SINK-KEY-HARDCODED-SECRET");
        // The 4-argument legacy EVP_EncryptInit row must not read the
        // 5-argument _ex call's key position as an IV.
        assert_lacks(
            &rules,
            "SINK-IV-WEAK-IV",
            "card_key through EVP_EncryptInit_ex",
        );
    }

    #[test]
    fn c_rand_bytes_is_cryptographic() {
        let rules = rules_of(
            Grammar::C,
            "int nonce(unsigned char *out) {\n    return RAND_bytes(out, 32);\n}\n",
        );
        assert!(rules.is_empty(), "got {rules:?}");
    }

    #[test]
    fn dotnet_setters_and_the_chain_guard() {
        let setters = rules_of(
            Grammar::CSharp,
            "class A {\n    byte[] Seal() {\n        var aes = Aes.Create();\n        aes.Key = Convert.FromBase64String(\"MDEyMzQ1Njc4OWFiY2RlZg==\");\n        aes.IV = Convert.FromBase64String(\"YWJjZGVmMDEyMzQ1Njc4\");\n        return aes.CreateEncryptor().TransformFinalBlock(new byte[16], 0, 16);\n    }\n}\n",
        );
        assert_has(&setters, "SINK-KEY-HARDCODED-SECRET");
        assert_has(&setters, "SINK-IV-WEAK-IV");
        // The chained CreateEncryptor().TransformFinalBlock(payload, 0,
        // len) fact carries the rest of the chain as its args; its
        // integer offset must not read as an IV.
        assert_lacks(&setters, "TransformFinalBlock", "chain args");
    }

    #[test]
    fn php_and_ruby_iv_literals() {
        let php = rules_of(
            Grammar::Php,
            "<?php\n$iv = \"0123456789abcdef\";\n$tag = openssl_encrypt($data, \"aes-128-cbc\", $key, OPENSSL_RAW_DATA, $iv);\n",
        );
        assert_has(&php, "SINK-IV-WEAK-IV");
        let ruby = rules_of(
            Grammar::Ruby,
            "cipher = OpenSSL::Cipher.new(\"aes-256-cbc\")\ncipher.key = \"0123456789abcdef0123456789abcdef\"\ncipher.iv = \"fedcba0987654321\"\n",
        );
        assert_has(&ruby, "SINK-KEY-HARDCODED-SECRET");
        assert_has(&ruby, "SINK-IV-WEAK-IV");
    }

    // ---- Provenance shapes. ----

    #[test]
    fn byte_array_shapes() {
        use provenance::byte_array_of;
        assert_eq!(byte_array_of("[0x11u8; 32]"), Some((32, false)));
        assert_eq!(byte_array_of("{ 0 }"), Some((1, true)));
        assert_eq!(byte_array_of("[]byte{0x9f, 0x2a}"), Some((2, false)));
        assert_eq!(byte_array_of("[0u8; 12]"), Some((12, true)));
        // A quoted word is a string list, not byte material.
        assert_eq!(byte_array_of("[\"contenttypes.contenttype\"]"), None);
    }

    #[test]
    fn args_helpers() {
        use provenance::{arg_identifier, args_are_list, split_args};
        assert!(args_are_list("key, iv"));
        assert!(!args_are_list(").TransformFinalBlock(payload, 0, len"));
        assert_eq!(arg_identifier("&mut nonce"), Some("nonce"));
        assert_eq!(arg_identifier("ref out"), Some("out"));
        assert_eq!(arg_identifier("*seed"), Some("seed"));
        assert_eq!(arg_identifier("[]byte, 16"), None);
        assert_eq!(split_args("a, b, c").len(), 3);
    }

    #[test]
    fn word_chain_labels() {
        // The label heuristic covers both word-case families.
        assert!(analyze::is_label("session-key"));
        assert!(analyze::is_label("LIBM_SEED"));
        // Material with a digit run is never a label.
        assert!(!analyze::is_label("JBSWY3DPEHPK3PXP"));
        assert!(!analyze::is_label("vector-000000001"));
    }

    /// The same label rule on forms written for this test, not taken
    /// from any corpus.
    #[test]
    fn word_chain_labels_independent_forms() {
        for label in [
            "cache-warmup",
            "QUEUE_SEED",
            "report.v3",
            "invoice-run-2032",
        ] {
            assert!(analyze::is_label(label), "{label} is a label");
        }
        for material in ["KRUGKIDROVUWG2ZA", "ledger-000000777", "p7!Qz2#mV9@x"] {
            assert!(!analyze::is_label(material), "{material} is material");
        }
    }

    #[test]
    fn dotted_string_list_is_not_declared_key_material_independent_form() {
        let rules = rules_of(
            Grammar::Python,
            "primary_key.requires = [\"billing.invoice\", \"billing.line\"]\n",
        );
        assert!(rules.is_empty(), "got {rules:?}");
    }

    #[test]
    fn environment_variable_name_is_a_label_independent_form() {
        let rules = rules_of(
            Grammar::Go,
            "package main\n\nconst SeedVariable = \"WORKER_SEED_OVERRIDE\"\n",
        );
        assert!(rules.is_empty(), "got {rules:?}");
    }

    /// A getter's role comes from the END of its name.
    #[test]
    fn getter_role_is_the_last_name_token_independent_form() {
        let operation = rules_of(
            Grammar::Go,
            "package main\n\nfunc openWithNonceBox(sealed []byte) []byte {\n\tout := make([]byte, 32)\n\treturn out\n}\n",
        );
        assert_lacks(&operation, "WEAK-IV", "the name ends in box");
        let getter = rules_of(
            Grammar::Go,
            "package main\n\nfunc staticNonce() []byte {\n\treturn make([]byte, 12)\n}\n",
        );
        assert_has(&getter, "SINK-IV-WEAK-IV");
    }

    #[test]
    fn string_list_is_not_declared_key_material() {
        let rules = rules_of(
            Grammar::Python,
            "def natural_key(self):\n    return (self.codename,)\n\nnatural_key.dependencies = [\"contenttypes.contenttype\"]\n",
        );
        assert!(rules.is_empty(), "got {rules:?}");
    }

    #[test]
    fn uppercase_snake_constant_is_a_label() {
        let rules = rules_of(
            Grammar::Rust,
            "pub(crate) const SEED_ENV: &str = \"LIBM_SEED\";\n",
        );
        assert!(rules.is_empty(), "got {rules:?}");
    }

    // ---- Table. ----

    #[test]
    fn api_table_loads_and_covers_the_ecosystems() {
        let table = ApiTable::shared();
        assert!(!table.calls.is_empty());
        assert!(!table.prngs.is_empty());
        for ecosystem in [
            "node", "java", "kt", "py", "go", "rs", "dotnet", "c", "php", "rb",
        ] {
            assert!(
                table
                    .calls
                    .iter()
                    .any(|row| { row.ecosystems.iter().any(|e| e == ecosystem) }),
                "no call row for ecosystem {ecosystem}"
            );
        }
    }
    /// A deterministic xorshift: the property test is reproducible.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
    }

    /// The token soup the generator draws from: the shapes the
    /// scanners must survive - quotes of every bracket style,
    /// comments, nesting, slices, separators at the end of a value,
    /// multibyte characters - and the crypto spellings that pull a
    /// file through the gates.
    const SOUP: &[&str] = &[
        "key",
        "iv",
        "nonce",
        "seed",
        "salt",
        "secret",
        "AES",
        "cbc",
        "hmac",
        "sha256",
        "createHmac",
        "createCipheriv",
        "NewCBCEncrypter",
        "IvParameterSpec",
        "SecretKeySpec",
        "new",
        "make",
        "Buffer.from",
        "[]byte",
        "copy",
        "nextBytes",
        "GetBytes",
        "ReadFull",
        "PutUint64",
        "cipher",
        "OpenSSL",
        "Cipher",
        "Random",
        "SecureRandom",
        "secrets",
        "SystemRandom",
        "randint",
        "\"0123456789abcdef\"",
        "'aes-256-cbc'",
        "b\"material-98765432\"",
        "\"tenant-prefix:\"",
        "process.env.SECRET",
        "[x] + ?:",
        "{0}",
        "[0u8; 12]",
        "/* comment */",
        "// don't shift",
        "# py comment",
        "(",
        ")",
        "[",
        "]",
        "{",
        "}",
        ",",
        ":",
        "=",
        "+",
        "*",
        "&",
        "?",
        "::",
        "->",
        "$key",
        "\u{e9}",
        "\u{65e5}\u{672c}\u{8a9e}",
        "\"unterminated",
        "'static",
        "`backtick",
        "0x400",
        "1024",
        "nil",
    ];

    /// One pseudo-random input: soup entries joined with newlines
    /// and spaces.
    fn random_text(rng: &mut Rng) -> String {
        let lines = 3 + (rng.next() % 12) as usize;
        let mut text = String::new();
        for _ in 0..lines {
            let tokens = 1 + (rng.next() % 8) as usize;
            for index in 0..tokens {
                let entry = SOUP[(rng.next() as usize) % SOUP.len()];
                if index > 0 {
                    text.push(if rng.next().is_multiple_of(4) {
                        '\n'
                    } else {
                        ' '
                    });
                }
                text.push_str(entry);
            }
            text.push('\n');
        }
        text
    }

    /// The full parse-walk-analyze pipeline of one file, as the scan
    /// runs it: any panic fails the test.
    fn analyze_safely(grammar: Grammar, text: &str) {
        let Some((tree, Some(analysis))) = crate::tree::analyze_file_full(grammar, text, true)
        else {
            return;
        };
        let facts = crate::token::walk::walk(grammar, &tree, text, &analysis);
        let fills = crate::token::fills::Fills::new(&facts, text);
        let _ = find(grammar, &facts, &fills, text, &analysis, Profile::Default);
    }

    /// No panic on arbitrary input: two hundred pseudo-random files
    /// per grammar, deterministically generated (the same seed, the
    /// same inputs, the same result).
    #[test]
    fn no_panic_on_random_input() {
        let grammars = [
            Grammar::Python,
            Grammar::Javascript,
            Grammar::Typescript,
            Grammar::Java,
            Grammar::Kotlin,
            Grammar::Go,
            Grammar::Rust,
            Grammar::CSharp,
            Grammar::C,
            Grammar::Cpp,
            Grammar::Php,
            Grammar::Ruby,
        ];
        let mut rng = Rng(0x5eed_1234);
        for grammar in grammars {
            for _ in 0..200 {
                analyze_safely(grammar, &random_text(&mut rng));
            }
        }
    }

    /// The reviewer's panic reproducer, with and without the
    /// trailing newline.
    #[test]
    fn the_reviewer_panic_reproducer_is_survived() {
        analyze_safely(
            Grammar::Ruby,
            "cipher = OpenSSL::Cipher.new('aes-256-cbc')\nkeys = [x] + ?:\n",
        );
        analyze_safely(
            Grammar::Ruby,
            "cipher = OpenSSL::Cipher.new('aes-256-cbc')\nkeys = [x] + ?:",
        );
    }

    // ---- Review fixes: the blockers. ----

    /// B2, the reviewer's panic reproducer: a map-shaped declaration
    /// whose value ends in the separator (`keys = [x] + ?:`) used to
    /// advance the search window past the text's end and panic.
    #[test]
    fn ruby_separator_at_end_of_value_does_not_panic() {
        let rules = rules_of(
            Grammar::Ruby,
            "cipher = OpenSSL::Cipher.new('aes-256-cbc')\nkeys = [x] + ?:\n",
        );
        // The layer stays silent; it must above all stay upright.
        assert!(
            rules.iter().all(|rule| !rule.contains("MAP-KEY")),
            "{rules:?}"
        );
    }

    /// B3: a chain of thousand-term sums over thousand-term sums is
    /// linear now (deduplicated words, memoized weak resolutions, a
    /// per-file budget and a value-length cap), not exponential -
    /// the reviewer's 12 KB reproducer took over a minute before.
    #[test]
    fn deep_arithmetic_chain_is_bounded() {
        let terms = |name: &str, base: &str, count: usize| -> String {
            let mut line = format!("{name} = {base}");
            for _ in 1..count {
                line.push_str(&format!(" + {base}"));
            }
            line
        };
        let mut text = String::new();
        for (name, base) in [("a", "b"), ("b", "c"), ("c", "d")] {
            text.push_str(&terms(name, base, 1000));
            text.push('\n');
        }
        text.push_str("d = 1\niv = a + 1\nAES.new(k, 1, iv=a)\n");
        // The same chain declared in dependency order, so every
        // level resolves.
        for (name, base) in [("d2", "1"), ("c2", "d2"), ("b2", "c2"), ("a2", "b2")] {
            text.push_str(&terms(name, base, 1000));
            text.push('\n');
        }
        text.push_str("AES.new(k, 1, iv=a2)\n");
        let start = std::time::Instant::now();
        let rules = rules_of(Grammar::Python, &text);
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "the arithmetic chain classifies in well under a second, took {elapsed:?}"
        );
        assert!(
            rules.iter().all(|rule| !rule.contains("WEAK-IV")),
            "{rules:?}"
        );
    }

    // ---- Review fixes: M1, the random fills. ----

    #[test]
    fn csharp_getbytes_fill_is_not_a_zero_iv() {
        let rules = rules_of(
            Grammar::CSharp,
            "class A {\n    byte[] Seal() {\n        var aes = Aes.Create();\n        byte[] buf = new byte[16];\n        RandomNumberGenerator.Create().GetBytes(buf);\n        aes.IV = buf;\n        return aes.CreateEncryptor().TransformFinalBlock(buf, 0, 16);\n    }\n}\n",
        );
        assert_lacks(&rules, "WEAK-IV", "GetBytes(buf) fills the buffer");
    }

    #[test]
    fn go_readfull_marks_the_buffer_not_the_reader() {
        let rules = rules_of(
            Grammar::Go,
            "package main\n\nimport \"crypto/cipher\"\n\nfunc seal(block cipher.Block, r Reader) {\n    iv := make([]byte, block.BlockSize())\n    io.ReadFull(r, iv)\n    mode := cipher.NewCBCEncrypter(block, iv)\n    _ = mode\n}\n",
        );
        assert_lacks(&rules, "WEAK-IV", "io.ReadFull(r, iv) fills iv");
    }

    #[test]
    fn go_copy_marks_the_destination_only() {
        let rules = rules_of(
            Grammar::Go,
            "package main\n\nimport \"crypto/cipher\"\n\nfunc seal(block cipher.Block) {\n    iv := make([]byte, block.BlockSize())\n    copy(iv, blob[:16])\n    mode := cipher.NewCBCEncrypter(block, iv)\n    _ = mode\n}\n",
        );
        assert_lacks(&rules, "WEAK-IV", "copy(iv, blob) fills iv");
    }

    #[test]
    fn go_put_marks_the_indexed_buffer() {
        let rules = rules_of(
            Grammar::Go,
            "package main\n\nfunc seal(gcm AEAD, ctr uint64) {\n    nonce := make([]byte, 12)\n    binary.BigEndian.PutUint64(nonce[4:], ctr)\n    gcm.Seal(nil, nonce, plaintext, nil)\n}\n",
        );
        assert_lacks(
            &rules,
            "WEAK-IV",
            "PutUint64(nonce[4:], ctr) writes into nonce",
        );
    }

    // ---- Review fixes: M2, the exact zero allocators. ----

    #[test]
    fn randomfillsync_is_not_a_zero_alloc() {
        let rules = rules_of(
            Grammar::Javascript,
            "const iv = crypto.randomFillSync(new Uint8Array(16));\nconst c = crypto.createCipheriv(\"aes-128-cbc\", key, iv);\n",
        );
        assert_lacks(&rules, "WEAK-IV", "randomFillSync fills the buffer");
    }

    #[test]
    fn makeiv_is_not_a_zero_alloc() {
        let rules = rules_of(
            Grammar::Javascript,
            "const iv = makeIv();\nconst c = crypto.createCipheriv(\"aes-128-cbc\", key, iv);\n",
        );
        assert_lacks(&rules, "WEAK-IV", "makeIv() builds the buffer");
    }

    // ---- Review fixes: M3, decode reads the first argument only. ----

    #[test]
    fn buffer_from_unknown_name_is_not_a_literal() {
        let rules = rules_of(
            Grammar::Javascript,
            "const decipher = crypto.createDecipheriv(\"bf-cbc\", Buffer.from(ivHex, \"hex\"), iv);\n",
        );
        assert_lacks(
            &rules,
            "HARDCODED-SECRET",
            "Buffer.from(ivHex, \"hex\") is unknown",
        );
    }

    #[test]
    fn buffer_from_env_is_not_a_hardcoded_secret() {
        let rules = rules_of(
            Grammar::Javascript,
            "const key = Buffer.from(process.env.KEY, \"base64url\");\nconst c = crypto.createCipheriv(\"aes-256-cbc\", key, iv);\n",
        );
        assert_lacks(
            &rules,
            "HARDCODED-SECRET",
            "the environment carries the key",
        );
    }

    // ---- Review fixes: M4, constant-only concatenation. ----

    #[test]
    fn literal_concatenated_with_env_is_unknown() {
        let rules = rules_of(
            Grammar::Javascript,
            "const secret = \"tenant-prefix:\" + process.env.SECRET;\nconst h = crypto.createHmac(\"sha256\", secret);\n",
        );
        assert_lacks(
            &rules,
            "HARDCODED-SECRET",
            "the environment carries the material",
        );
    }

    #[test]
    fn constant_concatenation_stays_hardcoded() {
        let rules = rules_of(
            Grammar::Javascript,
            "const h = crypto.createHmac(\"sha256\", \"tenant\" + \"-prefix-2024\");\n",
        );
        assert_has(&rules, "SINK-KEY-HARDCODED-SECRET");
    }

    // ---- Review fixes: M5, the PRNG exclusions. ----

    #[test]
    fn secure_random_nextint_is_not_a_seed() {
        let rules = rules_of(
            Grammar::Java,
            "class A {\n    int code() {\n        return secureRandom.nextInt(900000);\n    }\n}\n",
        );
        assert!(rules.is_empty(), "got {rules:?}");
    }

    #[test]
    fn secure_random_nextlong_is_not_a_noncrypto_id() {
        let rules = rules_of(
            Grammar::Kotlin,
            "fun code(): Long {\n    val requestId = secureRandom.nextLong()\n    return requestId\n}\n",
        );
        assert!(rules.is_empty(), "got {rules:?}");
    }

    #[test]
    fn numpy_permutation_is_not_a_seed() {
        let rules = rules_of(
            Grammar::Python,
            "import numpy as np\nshuffle = np.random.permutation(100)\n",
        );
        assert!(rules.is_empty(), "got {rules:?}");
    }

    #[test]
    fn python_randbytes_is_not_a_seed() {
        let rules = rules_of(
            Grammar::Python,
            "import random\nbuf = random.randbytes(16)\n",
        );
        assert!(rules.is_empty(), "got {rules:?}");
    }

    #[test]
    fn tensorflow_random_normal_is_not_a_seed() {
        let rules = rules_of(
            Grammar::Python,
            "import tensorflow as tf\nnoise = tf.random.normal(3)\n",
        );
        assert!(rules.is_empty(), "got {rules:?}");
    }

    #[test]
    fn csharp_random_shared_next_is_not_a_seed() {
        let rules = rules_of(
            Grammar::CSharp,
            "class A {\n    int Code() {\n        return Random.Shared.Next(100);\n    }\n}\n",
        );
        assert!(rules.is_empty(), "got {rules:?}");
    }

    #[test]
    fn secrets_systemrandom_is_not_a_noncrypto_generator() {
        let rules = rules_of(
            Grammar::Python,
            "import secrets\nrng = secrets.SystemRandom()\ntoken = rng.randint(0, 999999)\nprint(token)\n",
        );
        assert!(rules.is_empty(), "got {rules:?}");
    }

    #[test]
    fn sha1prng_seeded_before_use_is_a_sink_finding() {
        let rules = rules_of(
            Grammar::Java,
            "class A {\n    void seed() throws Exception {\n        SecureRandom d = SecureRandom.getInstance(\"SHA1PRNG\");\n        d.setSeed(987654321L);\n    }\n}\n",
        );
        assert_has(&rules, "SINK-PRNG");
        let used = rules_of(
            Grammar::Java,
            "class A {\n    void seed(byte[] out) throws Exception {\n        SecureRandom d = SecureRandom.getInstance(\"SHA1PRNG\");\n        d.nextBytes(out);\n        d.setSeed(987654321L);\n    }\n}\n",
        );
        assert_lacks(&used, "SINK-PRNG", "seeded after an output");
    }

    #[test]
    fn setseed_requires_a_prng_receiver() {
        let world = rules_of(
            Grammar::Java,
            "class A {\n    void spawn() {\n        world.setSeed(1);\n    }\n}\n",
        );
        assert!(world.is_empty(), "got {world:?}");
        // A cryptographic generator, however it is named: the seed
        // only supplements its entropy.
        for sample in [
            "class A {\n    void seed() {\n        SecureRandom secure = new SecureRandom();\n        secure.setSeed(424242L);\n    }\n}\n",
            "class A {\n    void seed() {\n        SecureRandom random = SecureRandom.getInstanceStrong();\n        random.setSeed(424242L);\n    }\n}\n",
        ] {
            let rules = rules_of(Grammar::Java, sample);
            assert!(rules.is_empty(), "got {rules:?} for {sample}");
        }
        // The same call on a generator the declaration names as a
        // Random family instance still fires.
        let seeded = rules_of(
            Grammar::Java,
            "class A {\n    void seed() {\n        Random r = new Random();\n        r.setSeed(20180417);\n    }\n}\n",
        );
        assert_has(&seeded, "SINK-PRNG-INSECURE-RANDOMNESS");
    }

    // ---- Review fixes: M6, scope, per-declaration and case. ----

    #[test]
    fn a_parameter_does_not_resolve_to_another_functions_constant() {
        let rules = rules_of(
            Grammar::Python,
            "import hmac\n\n\ndef outer():\n    salt = \"static-test-salt\"\n\n\ndef derive(salt, data):\n    return hmac.new(salt, data, \"sha256\")\n",
        );
        assert_lacks(
            &rules,
            "HARDCODED-SECRET",
            "the parameter shadows the other function's salt",
        );
    }

    #[test]
    fn every_declaration_is_evaluated_independently() {
        let rules = rules_of(
            Grammar::Python,
            "BOARD_SEED = \"seed-98765432\"\n\n\ndef later():\n    seed = fetch_seed()\n    return seed\n",
        );
        assert_has(&rules, "SINK-SEED-HARDCODED-SECRET");
    }

    #[test]
    fn different_case_names_do_not_resolve() {
        let lowercase_use = rules_of(
            Grammar::Python,
            "import hmac\n\n\ndef holding():\n    Secret = \"material-salt-123456\"\n\n\ndef using():\n    return hmac.new(secret, b\"m\", \"sha256\")\n",
        );
        assert_lacks(
            &lowercase_use,
            "HARDCODED-SECRET",
            "secret (lowercase) is not Secret",
        );
        let same_case_use = rules_of(
            Grammar::Python,
            "import hmac\n\n\ndef holding():\n    Secret = \"material-salt-123456\"\n    return hmac.new(Secret, b\"m\", \"sha256\")\n",
        );
        assert_has(&same_case_use, "SINK-KEY-HARDCODED-SECRET");
    }

    // ---- Review fixes: M7, the generic name spaces. ----

    #[test]
    fn cache_key_is_not_declared_key_material() {
        let rules = rules_of(Grammar::Python, "CACHE_KEY = \"user-profile-2024\"\n");
        assert!(rules.is_empty(), "got {rules:?}");
    }

    #[test]
    fn default_sort_key_is_not_declared_key_material() {
        let rules = rules_of(Grammar::Python, "default_sort_key = \"created_at_desc\"\n");
        assert!(rules.is_empty(), "got {rules:?}");
    }

    #[test]
    fn sort_keys_map_is_not_key_material() {
        let rules = rules_of(
            Grammar::Python,
            "SORT_KEYS = {\"name\": \"first_name\", \"age\": \"age\"}\n",
        );
        assert!(rules.is_empty(), "got {rules:?}");
    }

    #[test]
    fn hmac_header_is_not_hmac_material() {
        let rules = rules_of(Grammar::Python, "HMAC_HEADER = \"x-hub-signature-256\"\n");
        assert!(rules.is_empty(), "got {rules:?}");
    }

    #[test]
    fn a_map_selection_is_not_a_key_slice() {
        let rules = rules_of(
            Grammar::Python,
            "secret = \"0123456789abcdef\"\niv = secret[\"iv\"]\ncipher = DES.new(master, DES.MODE_CBC, iv=iv)\n",
        );
        assert_lacks(&rules, "WEAK-IV", "secret[\"iv\"] is a map selection");
    }

    // ---- Review fixes: M8, the whole property name. ----

    #[test]
    fn setters_require_the_whole_property_name() {
        let rules = rules_of(
            Grammar::Ruby,
            "cipher = OpenSSL::Cipher.new(\"aes-256-cbc\")\ncipher.key_alias = \"alias/prod-signing\"\ncipher.key_name = \"name/prod-signing\"\ncipher.encrypt\n",
        );
        assert_lacks(&rules, "HARDCODED-SECRET", "key_alias is not key");
    }

    // ---- Review fixes: M9, the block-mode type path. ----

    #[test]
    fn stream_encryptor_is_not_a_block_mode_encryptor() {
        let rules = rules_of(
            Grammar::Rust,
            "fn f(out: &mut Vec<u8>) {\n    let mode = StreamEncryptor::new(out, \"report-header-v1\");\n    let _ = mode;\n}\n",
        );
        assert_lacks(
            &rules,
            "WEAK-IV",
            "StreamEncryptor takes a header, not an IV",
        );
    }

    // ---- Review fixes: the minor misses, each a positive test. ----

    #[test]
    fn go_byte_slice_literal_key() {
        let rules = rules_of(
            Grammar::Go,
            "package main\n\nfunc seal() {\n    block, _ := aes.NewCipher([]byte(\"0123456789abcdef\"))\n    _ = block\n}\n",
        );
        assert_has(&rules, "SINK-KEY-HARDCODED-SECRET");
    }

    #[test]
    fn go_hmac_with_byte_slice_key() {
        let rules = rules_of(
            Grammar::Go,
            "package main\n\nimport \"crypto/hmac\"\n\nfunc tag() {\n    mac := hmac.New(sha256.New, []byte(\"0123456789abcdef\"))\n    _ = mac\n}\n",
        );
        assert_has(&rules, "SINK-KEY-HARDCODED-SECRET");
    }

    #[test]
    fn rust_lifetime_const_is_read() {
        let rules = rules_of(
            Grammar::Rust,
            "pub(crate) const SIGNING: &'static [u8] = b\"material-98765432\";\n\nfn sign() {\n    let mut mac = Hmac::<Sha256>::new_from_slice(SIGNING).unwrap();\n    mac.update(b\"msg\");\n}\n",
        );
        assert_has(&rules, "SINK-KEY-HARDCODED-SECRET");
    }

    #[test]
    fn cryptojs_hmacsha256_key() {
        let rules = rules_of(
            Grammar::Javascript,
            "const sig = CryptoJS.HmacSHA256(\"message\", \"0123456789abcdef\");\n",
        );
        assert_has(&rules, "SINK-KEY-HARDCODED-SECRET");
    }

    #[test]
    fn php_private_key_bits_below_the_threshold() {
        let rules = rules_of(
            Grammar::Php,
            "<?php\n$res = openssl_pkey_new([\n    \"private_key_bits\" => 0x400,\n    \"private_key_type\" => OPENSSL_KEYTYPE_RSA,\n]);\n",
        );
        assert_has(&rules, "SINK-RSA-SHORT-KEY");
    }

    // ---- Review fixes: M11, exact line and column on multiline calls. ----

    #[test]
    fn multiline_call_positions_are_exact_javascript() {
        let positions = positions_of(
            Grammar::Javascript,
            "const decipher = crypto.createDecipheriv(\n  \"bf-cbc\",\n  Buffer.from(keyHex, \"hex\"),\n  Buffer.from(\"0000000000000000\", \"hex\")\n);\n",
        );
        assert!(
            positions.contains(&(3, 3, "SINK-IV-WEAK-IV".to_string())),
            "the decoded IV anchors at its own line and column, got {positions:?}"
        );
    }

    #[test]
    fn multiline_call_positions_are_exact_java() {
        let positions = positions_of(
            Grammar::Java,
            "class A {\n    void seal() throws Exception {\n        Cipher c = Cipher.getInstance(\"AES/CBC/PKCS5Padding\");\n        c.init(Cipher.ENCRYPT_MODE,\n                new SecretKeySpec(\"0123456789abcdef\".getBytes(), \"AES\"),\n                new IvParameterSpec(\"fedcba0987654321\".getBytes()));\n    }\n}\n",
        );
        assert!(
            positions.contains(&(4, 35, "SINK-KEY-HARDCODED-SECRET".to_string())),
            "got {positions:?}"
        );
        assert!(
            positions.contains(&(5, 37, "SINK-IV-WEAK-IV".to_string())),
            "got {positions:?}"
        );
    }

    #[test]
    fn multiline_call_positions_are_exact_go() {
        let positions = positions_of(
            Grammar::Go,
            "package main\n\nimport \"crypto/cipher\"\n\nfunc seal(block cipher.Block) {\n    mode := cipher.NewCBCEncrypter(\n        block,\n        []byte(\"0123456789abcdef\"))\n    _ = mode\n}\n",
        );
        assert!(
            positions.contains(&(7, 9, "SINK-IV-WEAK-IV".to_string())),
            "got {positions:?}"
        );
    }

    #[test]
    fn multiline_call_positions_are_exact_c_with_comments() {
        let positions = positions_of(
            Grammar::C,
            "int seal(void) {\n    EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL,\n        /* the key and the IV - don't shift */\n        \"0123456789abcdef\",\n        \"fedcba0987654321\");\n    return 0;\n}\n",
        );
        assert!(
            positions.contains(&(3, 9, "SINK-KEY-HARDCODED-SECRET".to_string())),
            "the comment does not shift the arguments, got {positions:?}"
        );
        assert!(
            positions.contains(&(4, 9, "SINK-IV-WEAK-IV".to_string())),
            "got {positions:?}"
        );
    }

    #[test]
    fn multiline_call_positions_are_exact_python() {
        let positions = positions_of(
            Grammar::Python,
            "master = b\"0123456789abcdef\"\ncipher = DES.new(\n    master,\n    DES.MODE_CBC,\n    iv=master[:8])\n",
        );
        assert!(
            positions.contains(&(4, 7, "SINK-IV-WEAK-IV".to_string())),
            "the keyword value anchors where it is written, got {positions:?}"
        );
    }

    #[test]
    fn multiline_call_positions_are_exact_csharp() {
        let positions = positions_of(
            Grammar::CSharp,
            "class A {\n    byte[] Seal() {\n        var aes = Aes.Create();\n        var enc = aes.CreateEncryptor(\n            Convert.FromBase64String(\"MDEyMzQ1Njc4OWFiY2RlZg==\"),\n            Convert.FromBase64String(\"YWJjZGVmMDEyMzQ1Njc4\"));\n        return enc.TransformFinalBlock(new byte[16], 0, 16);\n    }\n}\n",
        );
        assert!(
            positions.contains(&(4, 13, "SINK-KEY-HARDCODED-SECRET".to_string())),
            "got {positions:?}"
        );
        assert!(
            positions.contains(&(5, 13, "SINK-IV-WEAK-IV".to_string())),
            "got {positions:?}"
        );
    }

    // ---- Second pass over the review fixes. ----

    #[test]
    fn template_literal_with_a_substitution_is_not_constant() {
        let sample = "crypto.createHmac(\"sha256\", `tenant-prefix:${process.env.SECRET}`);\n";
        let rules = rules_of(Grammar::Javascript, sample);
        assert_lacks(&rules, "HARDCODED", sample);
    }

    #[test]
    fn python_f_string_is_not_constant() {
        let sample =
            "secret = f\"tenant-prefix:{os.environ['S']}\"\nhmac.new(secret, b\"m\", \"sha256\")\n";
        let rules = rules_of(Grammar::Python, sample);
        assert_lacks(&rules, "HARDCODED", sample);
    }

    #[test]
    fn ruby_interpolation_is_not_constant() {
        let sample = "OpenSSL::HMAC.digest(\"sha256\", \"tenant-prefix:#{ENV['S']}\", data)\n";
        let rules = rules_of(Grammar::Ruby, sample);
        assert_lacks(&rules, "HARDCODED", sample);
    }

    #[test]
    fn php_interpolation_is_not_constant() {
        let sample = "<?php\nhash_hmac(\"sha256\", $m, \"tenant-prefix:$secret\");\n";
        let rules = rules_of(Grammar::Php, sample);
        assert_lacks(&rules, "HARDCODED", sample);
    }

    #[test]
    fn kotlin_interpolation_is_not_constant() {
        let sample = "fun f(s: String) {\n    val k = SecretKeySpec(\"tenant-prefix:$s\".toByteArray(), \"AES\")\n}\n";
        let rules = rules_of(Grammar::Kotlin, sample);
        assert_lacks(&rules, "HARDCODED", sample);
    }

    #[test]
    fn converted_literal_plus_env_is_not_constant() {
        let sample =
            "hmac.new(\"tenant-prefix:\".encode() + os.environb[b\"S\"], b\"m\", \"sha256\")\n";
        let rules = rules_of(Grammar::Python, sample);
        assert_lacks(&rules, "HARDCODED", sample);
    }

    #[test]
    fn java_converted_literal_plus_env_is_not_constant() {
        let sample = "class A { void f() { new SecretKeySpec((\"tenant-prefix:\".getBytes() + System.getenv(\"S\")), \"AES\"); } }\n";
        let rules = rules_of(Grammar::Java, sample);
        assert_lacks(&rules, "HARDCODED", sample);
    }

    #[test]
    fn text_encoder_getbytes_does_not_neutralize_its_argument() {
        let rules = rules_of(
            Grammar::CSharp,
            "class A {\n    void F() {\n        var iv = \"0123456789abcdef\";\n        var aes = Aes.Create();\n        aes.IV = Encoding.UTF8.GetBytes(iv);\n    }\n}\n",
        );
        assert_has(&rules, "SINK-IV-WEAK-IV");
    }

    #[test]
    fn a_fill_inside_a_closure_reaches_the_outer_buffer() {
        let sample = "package main\nfunc f(block cipher.Block) {\n    iv := make([]byte, 16)\n    func() { rand.Read(iv) }()\n    _ = cipher.NewCBCEncrypter(block, iv)\n}\n";
        let rules = rules_of(Grammar::Go, sample);
        assert_lacks(&rules, "WEAK-IV", sample);
    }

    #[test]
    fn a_fill_in_a_sibling_function_does_not_reach_this_buffer() {
        let rules = rules_of(
            Grammar::Go,
            "package main\nfunc a() {\n    iv := make([]byte, 16)\n    rand.Read(iv)\n}\nfunc b(block cipher.Block) {\n    iv := make([]byte, 16)\n    _ = cipher.NewCBCEncrypter(block, iv)\n}\n",
        );
        assert_has(&rules, "WEAK-IV");
    }

    #[test]
    fn c_parameter_shadows_the_file_constant() {
        let sample = "static const char *material = \"static-salt-123456\";\nvoid f(const unsigned char *material, int n) {\n    PKCS5_PBKDF2_HMAC(pw, n, material, 16, 1000, md, 32, out);\n}\n";
        let rules = rules_of(Grammar::C, sample);
        assert_lacks(&rules, "SINK-SALT", sample);
    }

    #[test]
    fn cpp_parameter_shadows_the_file_constant() {
        let sample = "const char *material = \"static-key-1234567890\";\nvoid f(const unsigned char *material) {\n    EVP_EncryptInit_ex(ctx, c, NULL, material, iv);\n}\n";
        let rules = rules_of(Grammar::Cpp, sample);
        assert_lacks(&rules, "SINK-KEY", sample);
    }

    #[test]
    fn bare_arrow_parameter_shadows_the_file_constant() {
        let sample = "const material = \"static-salt-123456\";\nconst f = material => crypto.createHmac(\"sha256\", material);\n";
        let rules = rules_of(Grammar::Javascript, sample);
        assert_lacks(&rules, "SINK-KEY", sample);
    }

    #[test]
    fn enclosing_function_parameter_shadows_the_file_constant() {
        let sample = "material = \"static-salt-123456\"\n\n\ndef f(material):\n    def g(d):\n        return hmac.new(material, d, \"sha256\")\n    return g\n";
        let rules = rules_of(Grammar::Python, sample);
        assert_lacks(&rules, "SINK-KEY", sample);
    }

    #[test]
    fn angle_bracket_placeholder_is_not_material() {
        let sample = "NONCE = \"<replaced-per-request>\"\n";
        let rules = rules_of(Grammar::Python, sample);
        assert_lacks(&rules, "SINK", sample);
    }

    /// A named value inside an array argument anchors on its own line
    /// and column, however many entries precede it.
    #[test]
    fn multiline_array_entry_positions_are_exact_php() {
        let positions = positions_of(
            Grammar::Php,
            "<?php\n$res = openssl_pkey_new([\n    \"digest_alg\" => \"sha512\",\n    \"private_key_bits\" =>\n        1024,\n]);\n",
        );
        assert!(
            positions.contains(&(4, 9, "SINK-RSA-SHORT-KEY".to_string())),
            "got {positions:?}"
        );
    }

    /// A map element is born on its own entry's line, and blanks of
    /// any width around the separator never split a character.
    #[test]
    fn map_element_positions_are_exact_and_boundary_safe() {
        let positions = positions_of(
            Grammar::Javascript,
            "const CFG = {\n  alpha: \"alpha-value-123456\",\n  beta: \"beta-value-1234567\",\n};\ncrypto.createHmac(\"sha256\", pick(CFG.beta));\n",
        );
        assert!(
            positions.contains(&(2, 9, "SINK-KEY-HARDCODED-SECRET".to_string())),
            "got {positions:?}"
        );
        analyze_safely(
            Grammar::Javascript,
            "const M = {a\u{a0}:\u{3000}\"value-1234567890\", b\u{3000}:\u{3000}\"\u{e9}\u{e9}\u{e9}\u{e9}\"};\ncrypto.createHmac(\"sha256\", pick(M.b));\n",
        );
    }
}
