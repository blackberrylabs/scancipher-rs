//! Sink-driven detection: parameter role x value provenance
//! (docs/arbitration-sink-provenance.md), behind the non-default
//! `sink-proto` feature. The API signature table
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
use crate::tree::{discriminate::Discrimination, Grammar};

/// Analyze one already-parsed file: the tree, the walk facts and the
/// discrimination the scan's tree pass produced. The findings carry
/// the full report field set; the scan collapses them against the
/// engine's own items of the same line and category and builds the
/// report items with the stable-id contract.
pub(crate) fn find(
    grammar: Grammar,
    facts: &crate::token::walk::FileFacts,
    text: &str,
    discrimination: &Discrimination,
    profile: Profile,
) -> Vec<TokenFinding> {
    analyze::analyze(
        grammar,
        facts,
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
        find(grammar, &facts, text, &analysis, Profile::Default)
            .into_iter()
            .map(|finding| format!("{} [{}]", finding.line + 1, finding.rule_id))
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
        assert_has(&rules, "SINK-PRNG-INSECURE-RANDOMNESS");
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
        assert_lacks(&filled, "SINK-IV-WEAK-IV", "io.ReadFull(rand.Reader, nonce)");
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
        assert_lacks(&chained, "SINK-IV-WEAK-IV", "SystemRandom::new().fill(&mut nonce)");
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
        assert_lacks(&rules, "SINK-IV-WEAK-IV", "card_key through EVP_EncryptInit_ex");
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
        assert!(analyze::is_word_chain("session-key"));
        assert!(analyze::is_word_chain("LIBM_SEED"));
        // Material with a digit run is never a label.
        assert!(!analyze::is_word_chain("JBSWY3DPEHPK3PXP"));
        assert!(!analyze::is_word_chain("vector-000000001"));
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
                table.calls.iter().any(|row| {
                    row.ecosystems.iter().any(|e| e == ecosystem)
                }),
                "no call row for ecosystem {ecosystem}"
            );
        }
    }
}
