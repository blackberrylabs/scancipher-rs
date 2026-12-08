//! Algorithm-token semantic layer
//! (docs/arbitration-token-semantics.md): the union engine's second
//! detection basis, behind the `tree` feature, on by default. With
//! `--no-default-features` the layer does not exist and the engine
//! keeps today's regex-only behavior exactly.
//!
//! The regex rule table encodes, in every pattern, the product of an
//! API shape and an algorithm spelling
//! (`MessageDigest.getInstance("SHA-1")` vs `getInstance("SHA1")`,
//! `Mac.getInstance("HmacSHA1")`, `createHmac('sha1')`,
//! `Hmac::<Sha1>`, `SHA1CryptoServiceProvider`, `HMACMD5`), so
//! coverage is APIs x spellings and never closes. This layer reads
//! the spelling as a token - the syntax tree already says which
//! bytes are code, the phase-2 discrimination - and the canonical
//! algorithm alone decides the finding, whatever API carried the
//! token. The union (configuration C of the arbitration) keeps every
//! regex rule: a token finding that lands on a line an engine item
//! of the same category already reports collapses onto it, the
//! engine item standing, exactly as the tree pass collapses its own
//! duplicates (phase 4); the families a token cannot express
//! (arbitration section 5) stay with the regex.
//!
//! The layer has three parts, all data-driven from the sourced
//! reference `crates/core/data/algorithms.toml` (canonical names,
//! aliases, ambiguous tokens, category, PQC state, key sizes,
//! replacement, CWE) and the engine data
//! `crates/core/data/token_semantics.toml` (context signals, guard
//! tokens, stop-lists, fact call shapes):
//!
//! 1. Algorithm tokens: identifiers, type names, member names and
//!    string literals in code position, tokenized and matched whole
//!    against the spelling table; an ambiguous spelling (des, rsa,
//!    ecb) fires only with a crypto-context signal (a crypto token
//!    in the same identifier or call, or a crypto token anywhere in
//!    the file), a string literal fires only as a pure spelling or
//!    with a stricter signal (F1), a guard function naming the
//!    algorithm stays silent (F2), and a receiver use whose
//!    declaration already detected the canonical collapses (F3).
//! 2. Generic semantic facts: PRNG seeding (a seeding call or a
//!    non-crypto generator constructor with a literal or clock
//!    argument, or a name this file binds to one, reported on that
//!    declaration), key size (an integer literal at a key-generation
//!    call for a named algorithm, below or above the profile
//!    threshold), IV binding (an iv/nonce-named target bound to a
//!    literal, a constant, an alloc-like fill or a slice of the
//!    key).
//! 3. The literal prefilter of the layer itself, derived from the
//!    same table, so a file no spelling can reach is dismissed with
//!    one pass, like the rule prefilter.
//!
//! The profiles apply: `strict` drops the ambiguous spellings
//! entirely, `rgs` raises the key-size thresholds, `quantum` raises
//! the quantum-risk severity.

pub(crate) mod analyze;
pub(crate) mod fills;
pub(crate) mod table;
pub(crate) mod walk;

pub(crate) use analyze::{rule_id, title};

use std::ops::Range;

pub use table::TokenTable;
use tree_sitter::Tree;

use crate::models::{AlgorithmReference, PqcState, Severity};
use crate::rules::Profile;
use crate::tree::Grammar;
use crate::tree::discriminate::Discrimination;

/// One finding of the token layer: the location and the full report
/// field set, so the scan builds the same item shape as a rule
/// finding - same stable-id contract, same evidence, same CBOM,
/// JSON and SARIF surfaces.
#[derive(Debug)]
pub struct TokenFinding {
    /// 0-based line index, the scan's own coordinate.
    pub line: usize,
    /// 1-based column, in characters.
    pub column: u32,
    /// The matched span, the evidence excerpt's source.
    pub span: Range<usize>,
    /// `TOK-<CANONICAL>-<CATEGORY>`, stable across spelling and API
    /// variants by construction.
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub category: String,
    pub algorithm: String,
    pub pqc: PqcState,
    pub recommendation: String,
    pub cwe: Option<String>,
    pub referential: Option<String>,
    /// The NIST target for classical asymmetric cryptography.
    pub migration: Option<String>,
    /// True for short keys and weak curves: material breakable today
    /// in the classical sense, the quantum block's at-risk input.
    pub breakable_today: bool,
    /// The reference row's state, quantum assessment and end-of-life
    /// dates when the finding names a reference row; None for the
    /// semantic facts without one.
    pub reference: Option<AlgorithmReference>,
    /// The secret evidence of the finding, when the finding is
    /// hardcoded secret material: the report carries the kind and
    /// the length - never an excerpt - and the stable id hashes a
    /// redacted context. Set by the sink layer's secret findings; a
    /// token finding is never secret material. The kind names the
    /// material's role, the length is its byte count.
    pub secret: Option<SecretMaterial>,
    /// The line that consumes the value, when the finding sits on
    /// another one (the declaration of a value that flows through a
    /// name): the duplicate collapse of the scan reads it, so two
    /// layers naming the same value keep one item.
    pub birth_line: Option<usize>,
}

/// The secret material of a finding: what the report may say about
/// it, and where its bytes sit so no other surface repeats them.
#[derive(Debug, Clone)]
pub struct SecretMaterial {
    /// The role the material plays.
    pub kind: String,
    /// Its byte count.
    pub length: u32,
    /// The byte ranges of the material in the file: the scan blanks
    /// these bytes out of every excerpt and out of the stable-id
    /// context.
    pub ranges: Vec<std::ops::Range<usize>>,
}

/// The rule card of a token entry for the `--explain` surface:
/// the fields the rule card prints, from the table.
pub struct TokenRuleCard<'a> {
    pub id: &'a str,
    /// Generated from the category and the canonical name: the
    /// table carries no titles (see `analyze::title`).
    pub title: String,
    pub category: &'a str,
    pub algorithm: &'a str,
    pub severity: Severity,
    pub pqc: PqcState,
    pub recommendation: &'a str,
    pub replacement: &'a str,
    pub cwe: Option<&'a str>,
    pub referential: Option<&'a str>,
}

/// Analyze one already-parsed file: the tree and the discrimination
/// the scan's tree pass produced (the token layer never parses a
/// file twice - the walk reuses the phase-2 discrimination for the
/// code-position gate of strings). The findings carry the full
/// report field set; the scan collapses them against the engine's
/// own items of the same line and category and builds the report
/// items with the stable-id contract.
pub(crate) fn find(
    grammar: Grammar,
    tree: &Tree,
    text: &str,
    discrimination: &Discrimination,
    profile: Profile,
) -> (Vec<TokenFinding>, walk::FileFacts, fills::Fills) {
    let facts = walk::walk(grammar, tree, text, discrimination);
    let fills = fills::Fills::new(&facts, text);
    let findings = analyze::analyze(&facts, &fills, text, TokenTable::shared(), profile);
    (findings, facts, fills)
}

pub(crate) use analyze::{UseSite, use_sites};

#[cfg(test)]
mod tests {
    use super::table::TokenTable;
    use super::walk::tokenize;
    use super::*;
    use crate::models::Severity;

    /// The findings of one sample text, for fact-level assertions:
    /// the same parse-and-walk the scan runs, on one file.
    fn findings_of(grammar: Grammar, text: &str) -> Vec<TokenFinding> {
        findings_under(grammar, text, Profile::Default)
    }

    /// The findings of one sample text under a profile.
    fn findings_under(grammar: Grammar, text: &str, profile: Profile) -> Vec<TokenFinding> {
        let Some((tree, discrimination)) = crate::tree::analyze_file_full(grammar, text, true)
        else {
            panic!("the sample parses");
        };
        let Some(discrimination) = discrimination else {
            panic!("the discrimination collects");
        };
        find(grammar, &tree, text, &discrimination, profile).0
    }

    /// The tokenizer splits the shapes the reference's aliases and
    /// the code both use: camelCase humps, acronym boundaries,
    /// digit runs attached to their letter run, separators.
    #[test]
    fn tokenizer_splits_the_expected_shapes() {
        assert_eq!(tokenize("HmacSHA1"), ["hmac", "sha1"]);
        assert_eq!(
            tokenize("SHA1CryptoServiceProvider"),
            ["sha1", "crypto", "service", "provider"]
        );
        assert_eq!(
            tokenize("SigningMethodRS256"),
            ["signing", "method", "rs256"]
        );
        assert_eq!(tokenize("seed_from_u64"), ["seed", "from", "u64"]);
        assert_eq!(tokenize("TripleDES"), ["triple", "des"]);
        assert_eq!(tokenize("DESede"), ["de", "sede"]);
        assert_eq!(tokenize("Ed25519"), ["ed25519"]);
        assert_eq!(tokenize("X25519MLKEM768"), ["x25519", "mlkem768"]);
        assert_eq!(
            tokenize("BCryptPasswordEncoder"),
            ["b", "crypt", "password", "encoder"]
        );
        assert_eq!(tokenize("DESCRIPTION"), ["description"]);
        assert_eq!(
            tokenize("mbedtls_rsa_gen_key"),
            ["mbedtls", "rsa", "gen", "key"]
        );
        assert_eq!(tokenize("RS256"), ["rs256"]);
        assert_eq!(tokenize("DiffieHellman"), ["diffie", "hellman"]);
    }

    /// The reference and the semantics load and derive the match
    /// sets; the stop lists hold the noise words and forms silent.
    #[test]
    fn the_table_loads_from_the_reference() {
        let table = TokenTable::load().expect("the embedded tables validate");
        assert!(!table.specs.is_empty());
        assert!(!table.seed_calls.is_empty());
        assert!(!table.key_ops.is_empty());
        // Whole-token keys only: DESCRIPTION is not DES.
        assert!(
            !table
                .match_tokens(&["description".to_string()])
                .iter()
                .any(|(index, _, _)| table.specs[*index].canonical == "DES")
        );
        assert!(table.may_match("x = HmacSHA1(data)"));
        // The stop words never fire as bare spellings.
        for word in ["crypt", "random", "rand", "sha", "seed", "cast"] {
            assert!(
                table.match_tokens(&[word.to_string()]).is_empty(),
                "the bare word {word} never fires"
            );
        }
        // The stop forms never fire as sequences.
        for form in [
            vec!["system".to_string(), "random".to_string()],
            vec!["new".to_string(), "random".to_string()],
            vec!["cast".to_string(), "new".to_string()],
        ] {
            assert!(
                !table
                    .match_tokens(&form)
                    .iter()
                    .any(
                        |(index, _, _)| table.specs[*index].category == "insecure-randomness"
                            || table.specs[*index].category == "deprecated-algorithm"
                    ),
                "the form {form:?} never fires"
            );
        }
        // A spec carries its reference row's lifecycle state.
        let md5 = table
            .specs
            .iter()
            .find(|spec| spec.canonical == "MD5")
            .expect("the MD5 row is a finding");
        assert_eq!(md5.category, "broken-algorithm");
        assert_eq!(md5.reference.state, "broken");
        assert_eq!(md5.replacement, "SHA-256");
    }

    /// The spelling matrix the arbitration is about: the same SHA-1
    /// through APIs the rules never enumerated, the HMAC spelling,
    /// the C# provider class, the JCA string, the rust type.
    #[test]
    fn sha1_spellings_yield_the_broken_algorithm_finding() {
        for sample in [
            "h = createHmac('sha1', k)\n",
            "h = Hmac::<Sha1>::new(k)\n",
            "h = SHA1CryptoServiceProvider.Create()\n",
            "h = MessageDigest.getInstance(\"SHA1\")\n",
            "h = hash(\"sha-1\")\n",
        ] {
            let findings = findings_of(Grammar::Python, sample);
            assert!(
                findings.iter().any(|f| f.category == "broken-algorithm"
                    && f.algorithm == "SHA-1"
                    && f.line == 0),
                "sample {sample:?} must yield the SHA-1 finding: {findings:?}"
            );
        }
        // The HMAC spelling reports both spellings it carries: the
        // HMAC construction (deprecated) and the SHA-1 it is built
        // on (broken).
        let findings = findings_of(
            Grammar::Java,
            "class A { Mac m = Mac.getInstance(\"HmacSHA1\"); }",
        );
        assert!(
            findings
                .iter()
                .any(|f| f.algorithm == "SHA-1" && f.category == "broken-algorithm"),
            "{findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.algorithm == "HMAC-SHA1" && f.category == "deprecated-algorithm"),
            "{findings:?}"
        );
    }

    /// The precision controls of section 4: whole tokens only, prose
    /// stays silent, an ambiguous spelling needs its crypto-context
    /// signal, guard functions and path-shaped compounds stay
    /// silent, and the reference's noise aliases (the bcrypt hump,
    /// the bound-field short name, the second reference-counted
    /// value, the CSPRNG class name) never fire.
    #[test]
    fn precision_controls_hold() {
        // Whole-token only.
        assert!(findings_of(Grammar::Python, "x = DESCRIPTION\n").is_empty());
        // Prose: the phase 2 discrimination gates the token layer.
        assert!(
            findings_of(Grammar::Python, "log.debug(\"legacy md5 removed\")\n").is_empty(),
            "a logged string is not code"
        );
        // An ambiguous token without any crypto context in the file.
        assert!(findings_of(Grammar::Python, "total = des + 1\n").is_empty());
        // The same ambiguous token with a crypto context token.
        let findings = findings_of(Grammar::Python, "cipher = DES.new(key)\n");
        assert!(
            findings.iter().any(|f| f.category == "broken-algorithm"),
            "{findings:?}"
        );
        // F2 - a guard function checks the algorithm, it does not use it.
        assert!(
            findings_of(
                Grammar::Java,
                "class A { void f() { checkRsaStrength(rsa); } }"
            )
            .is_empty()
        );
        // F1 - a path-shaped compound names a location.
        assert!(findings_of(Grammar::C, "static const char md5_index_url[] = \"u\";\n").is_empty());
        // The stop words: bcrypt's crypt hump, ring's SystemRandom.
        assert!(findings_of(Grammar::Rust, "let h = BCrypt::hashpw(pw, salt);\n").is_empty());
        assert!(
            findings_of(
                Grammar::Rust,
                "let rng = ring::rand::SystemRandom::new();\n"
            )
            .is_empty()
        );
        assert!(
            findings_of(
                Grammar::Go,
                "x := NewRandomNameV1CustomResourceDefinition()\n"
            )
            .is_empty()
        );
        // The local-only short names: bf without crypto context, rc2
        // as a second reference-counted value.
        assert!(findings_of(Grammar::Python, "bf = BoundField(form, field, name)\n").is_empty());
        assert!(findings_of(Grammar::Rust, "let rc2 = Rc::new(value);\n").is_empty());
        // A path string is never a pure spelling: the Go import path.
        assert!(
            findings_of(
                Grammar::Go,
                "package main\n\nimport (\n\t\"crypto/sha1\"\n)\n\nfunc f() { g() }\n"
            )
            .iter()
            .all(|f| f.category != "broken-algorithm"),
            "an import path is a location, not a use"
        );
        // The same local-only short name with its crypto context.
        let findings = findings_of(Grammar::Python, "c = Blowfish.new(key, MODE_CBC)\n");
        assert!(
            findings.iter().any(|f| f.algorithm == "Blowfish"),
            "the composed Blowfish shape fires: {findings:?}"
        );
        let findings = findings_of(
            Grammar::CSharp,
            "class A { void F() { R(c, RC2CryptoServiceProvider.Create()); } }",
        );
        assert!(
            findings.iter().any(|f| f.algorithm == "RC2"),
            "the composed RC2 shape fires: {findings:?}"
        );
    }

    /// The PQC hybrid masks its classical half, and the JWT and
    /// 3DES spellings resolve through the table.
    #[test]
    fn pqc_and_jwt_spellings() {
        let findings = findings_of(Grammar::Go, "g := X25519MLKEM768()\n");
        assert!(
            findings
                .iter()
                .any(|f| f.algorithm == "X25519MLKEM768" && f.pqc == PqcState::PqcHybrid),
            "the hybrid reports: {findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.algorithm == "ML-KEM-768" && f.pqc == PqcState::PqcReady),
            "the hybrid's KEM half reports too: {findings:?}"
        );
        assert!(
            !findings.iter().any(|f| f.category == "quantum-risk"),
            "the hybrid's classical half stays masked: {findings:?}"
        );
        let findings = findings_of(Grammar::Python, "algs = [\"RS256\"]\n");
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].category, "quantum-risk");
        let findings = findings_of(Grammar::Python, "t = SigningMethodEdDSA\n");
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].algorithm, "EdDSA");
        for sample in ["x = TripleDES.new(k)\n", "c = Cipher(\"DESede\")\n"] {
            let findings = findings_of(Grammar::Python, sample);
            assert!(
                findings
                    .iter()
                    .any(|f| f.algorithm == "3DES" && f.category == "deprecated-algorithm"),
                "sample {sample:?}: {findings:?}"
            );
        }
    }

    /// The three facts on their canonical shapes: PRNG seeding, key
    /// size, IV binding - with their precision negatives.
    #[test]
    fn the_three_facts_fire() {
        // Seeding.
        for sample in [
            "random.seed(1337)\n",
            "srand(42)\n",
            "rng.seed_from_u64(7)\n",
            "x = Random.new(1234)\n",
            "r = rand.New(rand.NewSource(42))\n",
        ] {
            let findings = findings_of(Grammar::Python, sample);
            assert!(
                findings
                    .iter()
                    .any(|f| f.rule_id == "TOK-PRNG-INSECURE-RANDOMNESS" && f.line == 0),
                "sample {sample:?} must yield a seeding finding: {findings:?}"
            );
        }
        // The clock-seeded form and the Java constructor shape.
        assert!(
            findings_of(Grammar::Python, "random.seed(time(NULL))\n")
                .iter()
                .any(|f| f.rule_id == "TOK-PRNG-INSECURE-RANDOMNESS")
        );
        assert!(
            findings_of(
                Grammar::Java,
                "class A { java.util.Random r = new java.util.Random(1234); }"
            )
            .iter()
            .any(|f| f.rule_id == "TOK-PRNG-INSECURE-RANDOMNESS")
        );
        // A crypto generator is not flagged.
        assert!(findings_of(Grammar::Python, "x = secrets.token_bytes(16)\n").is_empty());
        assert!(findings_of(Grammar::Python, "x = SecureRandom()\n").is_empty());
        // A CSPRNG callback that merely carries the random token.
        assert!(
            findings_of(
                Grammar::C,
                "int main() { return mbedtls_ctr_drbg_random(&drbg, nonce, 12); }"
            )
            .is_empty()
        );
        // Key size: a short key, a sound key, the DSA parameter set.
        let findings = findings_of(Grammar::Python, "k = rsa.generate_private_key(1024)\n");
        assert!(
            findings
                .iter()
                .any(|f| f.category == "short-key" && f.algorithm == "RSA" && f.line == 0),
            "{findings:?}"
        );
        let findings = findings_of(Grammar::Python, "k = rsa.generate_private_key(2048)\n");
        assert!(
            findings
                .iter()
                .any(|f| f.category == "quantum-risk" && f.algorithm == "RSA"),
            "{findings:?}"
        );
        let findings = findings_of(
            Grammar::Go,
            "err = dsa.GenerateParameters(params, rand.Reader, dsa.L1024N160)\n",
        );
        assert!(
            findings.iter().any(|f| f.category == "short-key"),
            "{findings:?}"
        );
        // IV binding: the literal, the alloc fill, the key slice,
        // the constant; and the negatives.
        for sample in [
            "iv = b\"00112233\"\n",
            "nonce = [0x00] * 12\n",
            "iv = Buffer.alloc(16, 0)\n",
            "iv = key[:16]\n",
            "LEGACY_IV = b\"0011\"\nfixed_iv = LEGACY_IV\n",
        ] {
            let findings = findings_of(Grammar::Python, sample);
            assert!(
                findings.iter().any(|f| f.rule_id == "TOK-IV-WEAK-IV"),
                "sample {sample:?} must yield an IV finding: {findings:?}"
            );
        }
        assert!(findings_of(Grammar::Python, "nonce = os.urandom(12)\n").is_empty());
        assert!(findings_of(Grammar::Python, "IV_LENGTH = 16\n").is_empty());
    }

    /// The key-size fact through receiver bindings and named
    /// integers, with the reference row's thresholds.
    #[test]
    fn keygen_facts_through_bindings_and_named_sizes() {
        // The receiver binding: the declaration names the algorithm,
        // the later size-setter call on the same receiver fires.
        let text = "class A { void f() {\nrsaGen = KeyPairGenerator.getInstance(\"RSA\");\nrsaGen.initialize(1024);\n} }";
        let findings = findings_of(Grammar::Java, text);
        assert!(
            findings
                .iter()
                .any(|f| f.category == "short-key" && f.algorithm == "RSA"),
            "{findings:?}"
        );
        // The php named integer: private_key_bits.
        let text = "$key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);\n";
        let findings = findings_of(Grammar::Php, text);
        assert!(
            findings
                .iter()
                .any(|f| f.category == "quantum-risk" && f.algorithm == "RSA"),
            "{findings:?}"
        );
    }

    /// The IV fact through call arguments: the keyword form, the
    /// IV-named call, the cipher-call literal, and the constant.
    #[test]
    fn iv_facts_through_call_arguments() {
        assert!(
            findings_of(
                Grammar::Python,
                "c = DES3.new(key, DES3.MODE_CBC, iv=b\"12345678\")\n"
            )
            .iter()
            .any(|f| f.rule_id == "TOK-IV-WEAK-IV")
        );
        let text = "class A { static final byte[] FIXED_IV = {0, 1};\nvoid f() { c.init(1, spec, IvParameterSpec(FIXED_IV)); } }\n";
        assert!(
            findings_of(Grammar::Java, text)
                .iter()
                .any(|f| f.rule_id == "TOK-IV-WEAK-IV")
        );
        assert!(
            findings_of(
                Grammar::Php,
                "x = openssl_encrypt($data, 'aes-128-cbc', $key, 4, 'fixediv123456')\n"
            )
            .iter()
            .any(|f| f.rule_id == "TOK-IV-WEAK-IV")
        );
        // A secure random IV argument is not flagged.
        assert!(
            !findings_of(
                Grammar::Python,
                "c = AES.new(key, AES.MODE_GCM, nonce=os.urandom(12))\n"
            )
            .iter()
            .any(|f| f.rule_id == "TOK-IV-WEAK-IV")
        );
    }

    /// F3 - a receiver use whose declaration already names the same
    /// canonical through its initializer collapses onto the
    /// declaration's detection.
    #[test]
    fn receiver_use_duplicates_the_declaration() {
        let text = "class A { void f() {\nmlDsa = KeyPairGenerator.getInstance(\"ML-DSA-65\")\nmlDsa.initialize(65)\n} }";
        let findings = findings_of(Grammar::Java, text);
        let declaration = findings
            .iter()
            .filter(|f| f.line == 2)
            .any(|f| f.algorithm == "ML-DSA-65");
        let use_line = findings
            .iter()
            .filter(|f| f.line == 3)
            .any(|f| f.algorithm == "ML-DSA-65");
        assert!(
            declaration,
            "the declaration keeps its finding: {findings:?}"
        );
        assert!(!use_line, "the receiver use stays silent: {findings:?}");
    }

    /// The profiles apply to the token layer: strict drops the
    /// ambiguous spellings, rgs raises the key-size thresholds,
    /// quantum raises the quantum-risk severity.
    #[test]
    fn profiles_shape_the_findings() {
        // Strict drops the ambiguous spellings entirely.
        let sample = "cipher = DES.new(key)\n";
        assert!(
            findings_under(Grammar::Python, sample, Profile::Strict).is_empty(),
            "strict drops the ambiguous des"
        );
        assert!(
            !findings_under(Grammar::Python, sample, Profile::Default).is_empty(),
            "the default profile keeps it"
        );
        // Rgs raises the threshold: a 2048-bit RSA key is sound
        // under the default profile and short under rgs.
        let sample = "k = rsa.generate_private_key(2048)\n";
        let default = findings_under(Grammar::Python, sample, Profile::Default);
        let rgs = findings_under(Grammar::Python, sample, Profile::Rgs);
        assert!(
            default.iter().any(|f| f.category == "quantum-risk"),
            "{default:?}"
        );
        assert!(rgs.iter().any(|f| f.category == "short-key"), "{rgs:?}");
        // Quantum raises the quantum-risk severity: the layer emits
        // the base severity, the scan applies the profile's raise.
        let sample = "algs = [\"RS256\"]\n";
        let quantum = findings_under(Grammar::Python, sample, Profile::Quantum);
        let finding = quantum
            .iter()
            .find(|f| f.category == "quantum-risk")
            .expect("the RS256 finding exists");
        assert_eq!(finding.severity, Severity::Info);
        assert_eq!(
            Profile::Quantum.severity_override_for("quantum-risk", finding.severity),
            Severity::Medium
        );
    }

    /// The rule id is stable across spellings and API variants:
    /// `TOK-<CANONICAL>-<CATEGORY>`, and the `--explain` card
    /// resolves it.
    #[test]
    fn rule_ids_are_stable_and_the_card_resolves() {
        let findings = findings_of(Grammar::Python, "h = hash(\"sha-1\")\n");
        assert_eq!(findings[0].rule_id, "TOK-SHA-1-BROKEN-ALGORITHM");
        let table = TokenTable::shared();
        let card = table
            .card_of("TOK-SHA-1-BROKEN-ALGORITHM")
            .expect("the card resolves");
        assert_eq!(card.algorithm, "SHA-1");
        assert_eq!(card.severity, Severity::High);
        assert!(table.card_of("TOK-NOT-A-RULE").is_none());
    }
}
