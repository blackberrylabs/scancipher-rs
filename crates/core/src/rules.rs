//! Detection rules: versioned data, embedded at compile time.
//!
//! Rules live in `crates/core/rules/*.toml`, are embedded with
//! `include_str!` and deserialized at startup. Adding a rule means
//! editing TOML, not code; the rule table tests in `tests/` freeze the
//! expected behavior.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use aho_corasick::{AhoCorasick, AhoCorasickKind, StartKind};
use regex::Regex;
use regex_syntax::ParserBuilder;
use regex_syntax::hir::{Class, Hir, HirKind};
use serde::Deserialize;

use crate::models::{PqcState, Severity};

/// Version of the embedded rule set, bumped when rules change
/// behavior. The prose-suppression round makes the phase 2
/// discrimination the engine default: a match of an algorithm or
/// API-name rule lying inside a comment or inside a string the
/// discriminator classifies as prose is suppressed, unless the rule
/// opts out (`prose_evidence`) or carries its own `suppress_in`;
/// the CBC-without-MAC hint stops firing on authenticated
/// encrypt-then-MAC compounds; and the per-language prose-call
/// allowlists grow the missing log APIs (Go's `log.Fatalln` and
/// `log.Panicln`, .NET TraceSource, the direct JavaScript and
/// TypeScript loggers). All of them change report content, and the
/// version rides along - the report id derives from it, so a
/// baseline sees the change, not a silent drift.
pub const RULES_VERSION: &str = "2026-12.17";
const RULE_FILES: &[(&str, &str)] = &[
    ("broken.toml", include_str!("../rules/broken.toml")),
    ("deprecated.toml", include_str!("../rules/deprecated.toml")),
    ("keys_weak.toml", include_str!("../rules/keys_weak.toml")),
    ("modes_weak.toml", include_str!("../rules/modes_weak.toml")),
    ("randomness.toml", include_str!("../rules/randomness.toml")),
    (
        "classical_asymmetric.toml",
        include_str!("../rules/classical_asymmetric.toml"),
    ),
    ("pqc.toml", include_str!("../rules/pqc.toml")),
    ("secrets.toml", include_str!("../rules/secrets.toml")),
];

/// A conditional alternative to the primary recommendation.
#[derive(Debug, Clone, Deserialize)]
pub struct AlternativeSpec {
    pub algorithm: String,
    pub condition: String,
    pub cost: String,
}

/// The facts of a finding when the rule's pattern covers several
/// algorithms and the match names another one than the rule's own:
/// the algorithm and the advice that goes with it. The rule id,
/// category and severity stay the rule's, so no finding id changes.
/// The rule's conditional alternatives do not carry over.
#[derive(Debug, Clone, Deserialize)]
pub struct VariantSpec {
    /// Matched against the line up to the end of the rule's match,
    /// so the pattern reads the matched construct and what introduces
    /// it (anchor it with `$`).
    pub pattern: String,
    /// Match the whole line instead, for an algorithm named by an
    /// argument that follows the match.
    #[serde(default)]
    pub whole_line: bool,
    pub algorithm: String,
    pub title: String,
    pub recommendation: String,
    pub replacement: String,
    #[serde(default)]
    pub migration: Option<String>,
    // A variant carries no alternatives: the rule's list targets the
    // rule's own algorithm, so a finding named by a variant reports
    // none rather than the wrong ones.
    #[serde(skip)]
    regex: std::sync::OnceLock<Regex>,
}

impl VariantSpec {
    fn matches(&self, line: &str, end: usize) -> bool {
        let text = if self.whole_line {
            line
        } else {
            line.get(..end).unwrap_or(line)
        };
        self.regex
            .get_or_init(|| Regex::new(&self.pattern).expect("validated at rule load"))
            .is_match(text)
    }
}

/// Optional syntax-tree block of a rule
/// (docs/arbitration-syntax-tree.md, section 5): `analysis` names
/// the tree analysis the rule participates in, `suppress_in` lists
/// the node contexts a finding is suppressed in (the phase 2
/// discrimination behavior, available to every rule that carries a
/// block). Phase 3 adds the analyses of section 5c and 5d and the
/// positional facts: `import_alias` (the rule's `resolved_pattern`
/// runs against the alias-resolved form of a line), `initializer`
/// (the rule's pattern runs against the synthesized single-line
/// form of a multi-line literal initializer), `positional_size` (a
/// regex candidate is kept only when the tree confirms the rule's
/// size argument table) and `range_draw` (a candidate is kept only
/// when the tree confirms the call draws from a range). Phase 3b
/// adds the propagation analyses of section 5b: `receiver_size` (a
/// candidate size-setter call is kept only when the receiver's
/// declaration binds a factory-named algorithm and the size falls
/// in the rule's range), `receiver_factory` (a candidate call on a
/// receiver is kept only when the receiver's declaration comes
/// from one of the rule's factory calls), `param_size` (the rule's
/// pattern runs against a wrapper's generator call reified with
/// the call-site literal) and `getter` (a synthetic-only rule: its
/// pattern runs against the `<name> = <returned literal>` form of
/// an IV/nonce-named getter function, never against real lines).
/// The multi-line-call iteration adds `call_argument` (the rule's
/// pattern runs against a call that spans lines flattened to one,
/// anchored on the argument the match carries) and the confirming
/// `argument_alias` (a candidate call is a finding only when two of
/// its arguments share their leading identifier - the key reused
/// as the IV or nonce). Every rule without a block keeps its
/// regex-only behavior.
#[derive(Debug, Clone, Deserialize)]
pub struct TreeSpec {
    /// Name of the tree analysis the rule opts into, one of
    /// [`KNOWN_TREE_ANALYSES`].
    pub analysis: String,
    /// Node contexts a finding is suppressed in (for instance
    /// `["string", "comment"]`); the discrimination analysis makes
    /// it the default for every rule in phase 2.
    #[serde(default)]
    pub suppress_in: Vec<String>,
    /// Pattern applied to the alias-resolved form of a line
    /// (analysis `import_alias` only): the import table rewrites an
    /// aliased call to its package, and this pattern - written for
    /// the resolved, fully qualified name - decides the finding.
    #[serde(default)]
    pub resolved_pattern: Option<String>,
    /// Positional size fact (analysis `positional_size` only): the
    /// call names, the 1-based argument index holding the key size,
    /// and the range the confirmed size must fall in.
    #[serde(default)]
    pub size_argument: Option<SizeArgument>,
    /// Receiver size fact (analysis `receiver_size` only): the
    /// size-setter calls, the argument that carries the size, the
    /// range it must fall in and the algorithm factories whose
    /// declared receivers the rule attributes.
    #[serde(default)]
    pub receiver_size: Option<ReceiverSize>,
    /// Receiver factory fact (analysis `receiver_factory` only):
    /// the factory calls a receiver's declaration must come from
    /// for the candidate call to be a finding.
    #[serde(default)]
    pub receiver_factory: Option<ReceiverFactory>,
    /// Shared-identifier fact (analysis `argument_alias` only): the
    /// two 1-based argument positions that must carry the same
    /// leading identifier for the candidate call to be a finding -
    /// the key reused as the IV or nonce of a cipher call.
    #[serde(default)]
    pub argument_alias: Option<ArgumentAlias>,
    /// Secret-binding fact (analysis `secret_binding` only): the
    /// name classes, exclusions and value gate a declaration or
    /// assignment binding is decided against. The tree pass finds
    /// the bindings and extracts the literal; this data decides
    /// what the name and the value mean, so the engine names
    /// nothing.
    #[serde(default)]
    pub secret_binding: Option<SecretBinding>,
}

/// A shared-identifier fact (analysis `argument_alias`): the two
/// 1-based argument positions whose leading identifier must agree.
/// Data of the rule file, so the tree pass names no API itself.
#[derive(Debug, Clone, Deserialize)]
pub struct ArgumentAlias {
    /// 1-based index of the first argument (the key).
    pub key_index: usize,
    /// 1-based index of the second argument (the IV or nonce).
    pub iv_index: usize,
}

/// A positional size fact: the allowlist of call names whose
/// argument at `index` (1-based) is a key size, with the range the
/// confirmed size must fall in. Data of the rule file, so the tree
/// pass never names an API itself.
#[derive(Debug, Clone, Deserialize)]
pub struct SizeArgument {
    /// Call names the fact applies to, matched exactly.
    pub functions: Vec<String>,
    /// 1-based index of the size argument.
    pub index: usize,
    /// The size confirms the rule below this bound (a short key),
    /// or between `min` and `max` (a quantum-era size).
    #[serde(default)]
    pub below: Option<u64>,
    #[serde(default)]
    pub min: Option<u64>,
    #[serde(default)]
    pub max: Option<u64>,
}

impl SizeArgument {
    /// True when the confirmed size falls inside the fact's range.
    pub fn matches(&self, size: u64) -> bool {
        if let Some(below) = self.below {
            return size < below;
        }
        self.min
            .is_some_and(|min| size >= min && self.max.is_none_or(|max| size <= max))
    }
}

/// A receiver size fact (analysis `receiver_size`): the size-setter
/// method names, the 1-based argument that carries the size, the
/// range it must fall in, and the algorithm factories - calls whose
/// argument names the algorithm - that bind an algorithm to the
/// declared receiver. All data of the rule file.
#[derive(Debug, Clone, Deserialize)]
pub struct ReceiverSize {
    /// Size-setter method names, matched exactly.
    pub setters: Vec<String>,
    /// 1-based index of the size argument.
    pub size_index: usize,
    /// The size confirms the rule below this bound (a short key),
    /// or between `min` and `max` (a quantum-era size).
    #[serde(default)]
    pub below: Option<u64>,
    #[serde(default)]
    pub min: Option<u64>,
    #[serde(default)]
    pub max: Option<u64>,
    /// The algorithm factories.
    #[serde(default)]
    pub factories: Vec<ReceiverFactoryCall>,
}

impl ReceiverSize {
    /// True when the confirmed size falls inside the fact's range.
    pub fn matches(&self, size: u64) -> bool {
        if let Some(below) = self.below {
            return size < below;
        }
        self.min
            .is_some_and(|min| size >= min && self.max.is_none_or(|max| size <= max))
    }
}

/// One algorithm factory of a `receiver_size` fact: the call that
/// binds an algorithm to a declared receiver, the 1-based argument
/// naming the algorithm, and the algorithm strings the rule covers.
#[derive(Debug, Clone, Deserialize)]
pub struct ReceiverFactoryCall {
    /// The factory call, qualified (`KeyPairGenerator.getInstance`)
    /// or bare (`load_pem_private_key`), matched against both forms.
    pub call: String,
    /// 1-based index of the algorithm argument.
    pub algorithm_index: usize,
    /// Algorithm strings (after unquoting) the rule covers.
    pub algorithms: Vec<String>,
}

/// A receiver factory fact (analysis `receiver_factory`): the
/// factory calls a receiver's declaration initializer must be for
/// the candidate call to be a finding.
#[derive(Debug, Clone, Deserialize)]
pub struct ReceiverFactory {
    /// Factory call names, qualified or bare, matched against both
    /// forms of the declaration's initializer call.
    pub sources: Vec<String>,
}

/// A secret-binding fact (analysis `secret_binding`): the data a
/// declaration or assignment binding is decided against after the
/// tree pass extracted its target name and its literal value. A
/// human-readable secret bound to an unmistakable name is a
/// hardcoded secret whatever its entropy - the entropy gate stays
/// the path for unnamed literals - so the name carries the finding
/// and the value gate rejects what is not a secret: placeholders,
/// lookup keys, URLs, paths and format strings. All data of the
/// rule file; the engine names nothing.
#[derive(Debug, Clone, Deserialize)]
pub struct SecretBinding {
    /// Name tokens that make the target a secret name, matched
    /// against the identifier's tokens (camelCase, snake_case and
    /// kebab-case split the same way), case-insensitively.
    pub names: Vec<String>,
    /// Token sequences that exclude the binding even when a name
    /// token matches: an identifier reference, not a secret slot.
    /// Each entry is a token sequence; a contiguous occurrence in
    /// the target's tokens excludes the binding.
    #[serde(default)]
    pub exclusions: Vec<String>,
    /// Whole names that never name a secret slot: a cache key, a
    /// map key, a sort key hold identifiers, not material. An entry
    /// matches only when it is the target's entire token sequence,
    /// so a qualified name (`local cache key`) keeps its finding.
    #[serde(default)]
    pub weak_names: Vec<String>,
    /// Minimum character count (byte count for a byte array) a
    /// value must carry to be a secret.
    pub min_value_length: usize,
    /// Value tokens that mark a placeholder when every token of the
    /// value is one of them, case-insensitively.
    #[serde(default)]
    pub placeholders: Vec<String>,
    /// Value tokens that name a credential concept - a value whose
    /// every token is a placeholder or one of these is a reference
    /// to a name, not a secret.
    #[serde(default)]
    pub value_words: Vec<String>,
    /// Substrings that mark a getter's returned expression as a
    /// lookup with a fallback: the analysis then reads the
    /// expression's literals (the lookup key and the fallback), and
    /// the value gate decides which one is the secret. A returned
    /// expression without a marker carries material only when it
    /// is the literal itself: an argument of a returned call is a
    /// parameter of the operation (an algorithm or encoding name),
    /// not the returned secret.
    #[serde(default)]
    pub getter_fallbacks: Vec<String>,
    /// Name tokens that may bind a plain word-chain value - a
    /// passphrase reads as words, so a password- or
    /// credential-named slot accepts one; every other name does
    /// not, because a chain of dictionary words is then a label or
    /// a lookup name, not material.
    #[serde(default)]
    pub word_chain_names: Vec<String>,
    /// Maximum number of call argument containers a string literal
    /// may sit in: a conversion or encoding call holds the secret
    /// as its payload, but a literal nested deeper is a parameter
    /// of an inner operation (a widget attribute, an autocomplete
    /// hint) passed through an outer constructor.
    #[serde(default = "default_call_depth")]
    pub max_call_depth: usize,
}

impl SecretBinding {
    /// True when the target name is a secret name: one of its
    /// tokens is a name token, no exclusion sequence occurs in the
    /// tokens, and the whole name is not one of the structural
    /// weak names.
    pub fn is_strong_name(&self, name: &str) -> bool {
        let tokens = identifier_tokens(name);
        if tokens.is_empty()
            || !tokens
                .iter()
                .any(|token| self.names.iter().any(|word| word == token))
        {
            return false;
        }
        if self
            .weak_names
            .iter()
            .any(|weak| identifier_tokens(weak) == tokens)
        {
            return false;
        }
        !self.exclusions.iter().any(|exclusion| {
            let sequence = identifier_tokens(exclusion);
            !sequence.is_empty() && contains_sequence(&tokens, &sequence)
        })
    }

    /// True when the extracted value is secret material and not a
    /// placeholder, a lookup key, a URL, a path, a format string,
    /// prose or a name. The gate is deliberately blind to entropy:
    /// a human-readable secret is a secret, and every rejection
    /// names a shape that is not one. `name` is the bound target,
    /// because two shapes read the name: a plain word-chain value
    /// (a passphrase) and nothing else, and a value that echoes its
    /// own binding (a lookup key that names the slot).
    pub fn accepts_value(&self, value: &str, name: &str) -> bool {
        let chars: Vec<char> = value.chars().collect();
        if chars.len() < self.min_value_length || chars.iter().all(|c| *c == chars[0]) {
            return false;
        }
        // A secret carries a digit or a symbol; a bare word - an
        // API name, a dictionary word - is never one.
        let digit = chars.iter().any(|c| c.is_ascii_digit());
        let symbol = chars
            .iter()
            .any(|c| !c.is_alphanumeric() && !c.is_whitespace());
        if !digit && !symbol {
            return false;
        }
        // An environment-variable or enum-constant shape is a
        // lookup key, not a secret; a long hexadecimal value is a
        // key even when it happens to be uppercase.
        if is_uppercase_identifier(&chars)
            && !(chars.len() >= 16 && chars.iter().all(|c| c.is_ascii_hexdigit() || *c == '_'))
        {
            return false;
        }
        // Templates, URLs, paths, format strings, regex classes,
        // prompts and SQL templates are references, not material.
        if value.contains("://")
            || value.contains('<')
            || value.contains('>')
            || value.contains('{')
            || value.contains('}')
            || value.contains("${")
            || value.contains("%s")
            || value.contains("%d")
            || value.contains('[')
            || value.contains(']')
            || value.contains('(')
            || value.contains(')')
            || value.starts_with('/')
            || value.starts_with("./")
            || value.starts_with('~')
        {
            return false;
        }
        // Prose is not material; a PEM block is, marker first.
        if value.contains(|c: char| c.is_whitespace()) && !value.contains("-----") {
            return false;
        }
        // A value that repeats its slot's own identifier - a lookup
        // key that names the binding - is not material. A secret
        // can restate its slot's words around a real symbol, so
        // only the identifier-like spelling of the name echoes.
        if value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            && normalize(value) == normalize(name)
        {
            return false;
        }
        // A lowercase namespace path - segments of a package, an
        // annotation or an API group joined by dots or slashes - is
        // a name, not material.
        if is_namespace_path(value) {
            return false;
        }
        // A chain of plain dictionary words - a label, a cookie or
        // session slot name - is material only in a password- or
        // credential-named slot: a passphrase reads as words.
        if is_word_chain(value)
            && !identifier_tokens(name)
                .iter()
                .any(|token| self.word_chain_names.iter().any(|word| word == token))
        {
            return false;
        }
        // Every token a placeholder or a credential word: the
        // value names a credential, it is not one. A single token
        // is judged by the shape checks above already - a bare word
        // carries no digit and no symbol - so the token reading only
        // adds its verdict to compound values.
        let tokens: Vec<String> = value
            .split(|c: char| !c.is_alphanumeric())
            .filter(|token| !token.is_empty())
            .map(str::to_lowercase)
            .collect();
        if tokens.len() >= 2
            && tokens.iter().all(|token| {
                self.placeholders.iter().any(|word| word == token)
                    || self.value_words.iter().any(|word| word == token)
            })
        {
            return false;
        }
        true
    }
}

/// The tokens of an identifier: non-alphanumeric characters and
/// camelCase boundaries split it, everything is lowercased. The
/// same split runs on the data of the rule file, so a name token
/// and an exclusion entry always tokenize the same way.
fn identifier_tokens(name: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut previous: Option<char> = None;
    for c in name.chars() {
        if !c.is_alphanumeric() {
            if !current.is_empty() {
                tokens.push(current.clone());
                current.clear();
            }
            previous = None;
            continue;
        }
        let boundary = match previous {
            None => false,
            Some(previous) => {
                // lower→Upper starts a word, digit→letter and
                // letter→digit split a versioned prefix.
                (previous.is_lowercase() && c.is_uppercase())
                    || (previous.is_ascii_digit() && c.is_alphabetic())
                    || (previous.is_alphabetic() && c.is_ascii_digit())
            }
        };
        if boundary && !current.is_empty() {
            tokens.push(current.clone());
            current.clear();
        }
        current.extend(c.to_lowercase());
        previous = Some(c);
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// True when `sequence` occurs in `tokens` as a contiguous run.
fn contains_sequence(tokens: &[String], sequence: &[String]) -> bool {
    tokens
        .windows(sequence.len())
        .any(|window| window == sequence)
}

/// True when the value is all uppercase letters, digits and
/// underscores with at least one letter: an environment-variable
/// or enum-constant shape.
fn is_uppercase_identifier(chars: &[char]) -> bool {
    let mut letters = false;
    for &c in chars {
        if c.is_ascii_uppercase() {
            letters = true;
        } else if !c.is_ascii_digit() && c != '_' {
            return false;
        }
    }
    letters
}

/// Default call-depth bound of a secret literal candidate.
fn default_call_depth() -> usize {
    1
}

/// True when the value is a namespace path: segments of letters
/// and digits joined by dots or slashes, optionally dashed or
/// underscored inside a segment - a package, an annotation, an API
/// group, a dotted config path, a module chain. The separator
/// carries the shape: no secret formats itself as a path.
fn is_namespace_path(value: &str) -> bool {
    let separator = value.contains('.') || value.contains('/');
    let alphabet = value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'/' || b == b'-' || b == b'_');
    let head = value
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '.');
    separator && alphabet && head
}

/// True when the value is a chain of plain lowercase words joined
/// by dashes or underscores, with no digit anywhere: a label, a
/// cookie slot, a lookup name. A passphrase is the one secret that
/// reads this way.
fn is_word_chain(value: &str) -> bool {
    if !value.contains('-') && !value.contains('_') {
        return false;
    }
    value
        .split(['-', '_'])
        .filter(|segment| !segment.is_empty())
        .all(|segment| segment.chars().all(|c| c.is_ascii_lowercase()))
}

/// The value folded to its letters and digits, lowercased: two
/// spellings of one name (a value and the slot it names) compare
/// equal whatever their separators are.
fn normalize(value: &str) -> String {
    value
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

/// Analyses a rule may name in `[rule.tree]`.
pub const KNOWN_TREE_ANALYSES: &[&str] = &[
    "discrimination",
    "import_alias",
    "initializer",
    "positional_size",
    "range_draw",
    "receiver_size",
    "receiver_factory",
    "param_size",
    "getter",
    "call_argument",
    "argument_alias",
    "secret_binding",
];

/// Analyses that confirm or add findings on their own and therefore
/// need the query on every prefiltered candidate file, findings or
/// not (docs/arbitration-syntax-tree.md, sections 5b and 5c).
pub const ACTIVE_TREE_ANALYSES: &[&str] = &[
    "import_alias",
    "initializer",
    "positional_size",
    "range_draw",
    "param_size",
    "getter",
    "call_argument",
    "secret_binding",
];

/// Analyses whose regex candidates are findings only once the tree
/// confirms them: without the pass (feature off, no grammar, parse
/// failure) the candidate is dropped, so the rule never fires on
/// the call name alone.
pub const CONFIRMING_TREE_ANALYSES: &[&str] = &[
    "positional_size",
    "range_draw",
    "receiver_size",
    "receiver_factory",
    "argument_alias",
];

/// Analyses whose rules never match a real line: their pattern runs
/// only against text the tree pass synthesizes, so the engine keeps
/// them out of the line-scan buckets (and out of the prefilter) and
/// runs them only through [`Engine::scan_line_synthetic`].
pub const SYNTHETIC_TREE_ANALYSES: &[&str] = &["getter", "secret_binding"];

/// Node contexts the tree classifies a finding into
/// (docs/arbitration-syntax-tree.md, section 5a); the only values
/// `suppress_in` accepts.
pub const KNOWN_TREE_CONTEXTS: &[&str] = &["string", "comment", "code"];

/// A check a secret rule runs on its captured literal, where the
/// shape alone does not separate a credential from a placeholder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Validator {
    /// The password of a URL.
    UrlPassword,
    /// Base64 of `user:password`.
    Base64Userpass,
}

impl Validator {
    fn accepts(self, literal: &str) -> bool {
        match self {
            Self::UrlPassword => is_password(literal),
            Self::Base64Userpass => base64_decode(literal)
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .is_some_and(|text| {
                    text.split_once(':')
                        .is_some_and(|(user, password)| !user.is_empty() && is_password(password))
                }),
        }
    }
}

/// True when the text reads as a password rather than a placeholder, a
/// variable reference or a format directive.
fn is_password(text: &str) -> bool {
    if text.chars().count() < 6 || text.contains(['$', '{', '}', '<', '>', '*', '[', ']', '\\']) {
        return false;
    }
    if ["%s", "%v", "%d", "%q", "%("]
        .iter()
        .any(|f| text.contains(f))
        || text.starts_with(':')
    {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    // A placeholder word inside a longer password is a weak password,
    // still a password; the word alone, decorated with digits and
    // punctuation, is a placeholder.
    let letters: String = lower.chars().filter(char::is_ascii_alphabetic).collect();
    if matches!(
        letters.as_str(),
        "password" | "passwd" | "pass" | "mypassword" | "secret" | "mysecret" | "test" | ""
    ) || [
        "changeme",
        "change_me",
        "change-me",
        "example",
        "redacted",
        "xxxx",
        "yourpass",
        "your_",
        "your-",
        "placeholder",
        "dummy",
        "replace",
    ]
    .iter()
    .any(|word| lower.contains(word))
    {
        return false;
    }
    // One bare word, or one character repeated, is not a password.
    let varied = text.chars().any(|c| !c.is_alphabetic())
        || (text.chars().any(char::is_lowercase) && text.chars().skip(1).any(char::is_uppercase));
    varied && text.chars().any(|c| !text.starts_with(c))
}

/// Standard base64, padding optional; None for anything else.
fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for byte in text.trim_end_matches('=').bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// One detection rule, deserialized from TOML.
#[derive(Debug, Clone, Deserialize)]
pub struct Rule {
    pub id: String,
    pub category: String,
    pub severity: Severity,
    pub algorithm: String,
    pub pqc: PqcState,
    /// Empty means the rule applies to every scanned language.
    #[serde(default)]
    pub languages: Vec<String>,
    pub pattern: String,
    pub title: String,
    pub recommendation: String,
    pub replacement: String,
    #[serde(default)]
    pub cwe: Option<String>,
    #[serde(default)]
    pub referential: Option<String>,
    #[serde(default)]
    pub migration: Option<String>,
    /// True when the rule flags material breakable today in the
    /// classical sense (short keys, weak curves). Typed, never derived
    /// from the category string.
    #[serde(default)]
    pub breakable_today: bool,
    /// True when the matched text is secret material: the excerpt
    /// never reaches any surface, evidence is redacted to (kind,
    /// length) and the stable id hash excludes the matched bytes.
    #[serde(default)]
    pub secret: bool,
    /// Evidence kind carried by redacted items (pem-private-key,
    /// symmetric-key, certificate...).
    #[serde(default)]
    pub kind: Option<String>,
    /// Minimum Shannon entropy (bits per character) required on the
    /// captured literal; below, the match is discarded.
    #[serde(default)]
    pub min_entropy: Option<f64>,
    /// The check the captured literal of a secret rule must pass; the
    /// capture, not the whole match, is then the secret.
    #[serde(default)]
    pub validate: Option<Validator>,
    /// True when the rule needs nothing but the line: its literals open
    /// the line pass of a file and never the syntax-tree pass.
    #[serde(default)]
    pub line_only: bool,
    /// True when the finding is a cross-file hint that cannot be
    /// established by a pattern engine alone (CBC without MAC,
    /// reused IV): Low by default, raised to Medium by the strict
    /// profile, excluded from recall thresholds.
    #[serde(default)]
    pub to_confirm: bool,
    /// Profiles the rule is active under; empty means every profile.
    #[serde(default)]
    pub profiles: Vec<String>,
    /// At most two conditional alternatives (specification 6.5).
    #[serde(default)]
    pub alternatives: Vec<AlternativeSpec>,
    /// True when the rule's evidence is content that legitimately
    /// appears in prose - a message a logging call prints, a
    /// docstring - so the engine's default prose suppression (a match
    /// inside a comment or inside a string the discriminator
    /// classifies as prose is dropped for every rule whose evidence
    /// is an algorithm or API name) does not apply to it. Each
    /// opt-out documents its reason next to the flag in the rule
    /// file.
    #[serde(default)]
    pub prose_evidence: bool,
    /// Optional syntax-tree block (arbitration section 5). None is
    /// every rule's state today: the tree pass changes no rule's
    /// behavior until the rule opts in.
    #[serde(default)]
    pub tree: Option<TreeSpec>,
    /// Algorithms the pattern matches besides the rule's own, tried
    /// in order: the first that matches names the finding.
    #[serde(default, rename = "variant")]
    pub variants: Vec<VariantSpec>,
}

/// Language buckets a rule may target; any other value fails to
/// load. The `material` and `config` buckets are internal routing for
/// file extensions, never declared by a rule.
pub const KNOWN_LANGUAGES: &[&str] =
    &["py", "js", "java", "go", "rs", "cs", "c", "php", "rb", "kt"];

impl Rule {
    /// The variant naming a match that ends at byte `end` of `line`,
    /// `None` when the rule's own algorithm stands.
    pub fn variant_for(&self, line: &str, end: usize) -> Option<&VariantSpec> {
        self.variants
            .iter()
            .find(|variant| variant.matches(line, end))
    }

    /// The tree contexts this rule's findings are suppressed in:
    /// (comment, prose string). A rule that declares a non-empty
    /// `suppress_in` keeps its explicit per-context control. Every
    /// other rule whose evidence is an algorithm or API name
    /// suppresses both by default: a name mentioned in a comment or
    /// a log message is prose, not a use, while a string argument of
    /// any other call stays a finding (a crypto factory string names
    /// the algorithm it selects). Rules whose evidence is content
    /// rather than a name - hardcoded secrets and versioned
    /// material, matched for their bytes - and rules that opt out
    /// through `prose_evidence` keep everything.
    pub fn prose_suppression(&self) -> (bool, bool) {
        if let Some(spec) = &self.tree
            && !spec.suppress_in.is_empty()
        {
            return (
                spec.suppress_in.iter().any(|context| context == "comment"),
                spec.suppress_in.iter().any(|context| context == "string"),
            );
        }
        if self.prose_evidence
            || self.category == "hardcoded-secret"
            || self.category == "versioned-material"
        {
            return (false, false);
        }
        (true, true)
    }
}

/// Compliance profile: selects profile-scoped rules and severity
/// overrides (specification 6.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Profile {
    /// NIST thresholds.
    #[default]
    Default,
    /// French RGS annex B1: higher RSA/DH sizes through profile-scoped
    /// rules.
    Rgs,
    /// Raises the to-confirm hints.
    Strict,
    /// Raises classical asymmetric cryptography to medium.
    Quantum,
}

impl Profile {
    pub fn as_str(self) -> &'static str {
        match self {
            Profile::Default => "default",
            Profile::Rgs => "rgs",
            Profile::Strict => "strict",
            Profile::Quantum => "quantum",
        }
    }

    /// Parse a profile name from the configuration file.
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "default" => Ok(Profile::Default),
            "rgs" => Ok(Profile::Rgs),
            "strict" => Ok(Profile::Strict),
            "quantum" => Ok(Profile::Quantum),
            other => Err(format!(
                "unknown profile {other:?} (known: default, rgs, strict, quantum)"
            )),
        }
    }

    /// Severity override for a rule under this profile. Overrides
    /// only ever ELEVATE: a stricter profile must never lower a
    /// detection, so the CI gate cannot become more permissive by
    /// asking for more strictness. The strict profile raises the
    /// to-confirm hints; the quantum profile raises classical
    /// asymmetric cryptography.
    pub fn severity_override(self, rule: &Rule) -> Option<Severity> {
        match self {
            Profile::Strict if rule.to_confirm && rule.severity < Severity::Medium => {
                Some(Severity::Medium)
            }
            Profile::Quantum
                if rule.category == "quantum-risk" && rule.severity < Severity::Medium =>
            {
                Some(Severity::Medium)
            }
            _ => None,
        }
    }

    /// The same override for a finding without a rule object: the
    /// token layer's findings carry a category and a severity of
    /// their own (they are never to-confirm hints), and the quantum
    /// profile raises their classical asymmetric cryptography the
    /// same way it raises the rules'.
    pub fn severity_override_for(self, category: &str, severity: Severity) -> Severity {
        if self == Profile::Quantum && category == "quantum-risk" && severity < Severity::Medium {
            Severity::Medium
        } else {
            severity
        }
    }

    /// True when a rule scoped to `rule_profiles` is active under this
    /// profile. Unscoped rules are active everywhere.
    pub fn includes(self, rule_profiles: &[String]) -> bool {
        rule_profiles.is_empty() || rule_profiles.iter().any(|p| p == self.as_str())
    }
}

/// Wrapper matching the `[[rule]]` array-of-tables layout of a rule file.
#[derive(Debug, Deserialize)]
struct RuleFile {
    rule: Vec<Rule>,
}

/// Load every embedded rule file, validating ids and patterns.
pub fn load_rules() -> Result<Vec<Rule>, RuleError> {
    let mut rules = Vec::new();
    for (name, raw) in RULE_FILES {
        let parsed: RuleFile = toml::from_str(raw).map_err(|e| RuleError::Parse {
            file: (*name).into(),
            source: e,
        })?;
        rules.extend(parsed.rule);
    }
    let mut seen = std::collections::HashSet::new();
    for rule in &rules {
        if !seen.insert(rule.id.as_str()) {
            return Err(RuleError::DuplicateId(rule.id.clone()));
        }
        if rule.alternatives.len() > 2 {
            return Err(RuleError::TooManyAlternatives(rule.id.clone()));
        }
        for language in &rule.languages {
            if !KNOWN_LANGUAGES.contains(&language.as_str()) {
                return Err(RuleError::UnknownLanguage {
                    id: rule.id.clone(),
                    language: language.clone(),
                });
            }
        }
        // Compilation here doubles as validation: a broken pattern must
        // fail at startup, never at scan time.
        Regex::new(&rule.pattern).map_err(|e| RuleError::BadPattern {
            id: rule.id.clone(),
            source: e,
        })?;
        for variant in &rule.variants {
            Regex::new(&variant.pattern).map_err(|e| RuleError::BadPattern {
                id: rule.id.clone(),
                source: e,
            })?;
        }
        validate_tree(rule)?;
    }
    Ok(rules)
}

/// Validate a rule's optional syntax-tree block (arbitration
/// section 5): the analysis name is one the tree pass knows, every
/// suppressed context is one the tree actually classifies into, and
/// the analysis-specific data is present and well formed - an
/// `import_alias` rule declares a compilable `resolved_pattern`, a
/// `positional_size` or `receiver_size` rule declares a call
/// allowlist, a 1-based argument index and a size range, and a
/// `receiver_factory` rule declares its factory sources. A block a
/// later phase would silently misread must fail at startup, never at
/// scan time.
fn validate_tree(rule: &Rule) -> Result<(), RuleError> {
    let Some(spec) = &rule.tree else {
        return Ok(());
    };
    if !KNOWN_TREE_ANALYSES.contains(&spec.analysis.as_str()) {
        return Err(RuleError::BadTreeAnalysis {
            id: rule.id.clone(),
            analysis: spec.analysis.clone(),
        });
    }
    for context in &spec.suppress_in {
        if !KNOWN_TREE_CONTEXTS.contains(&context.as_str()) {
            return Err(RuleError::UnknownTreeContext {
                id: rule.id.clone(),
                context: context.clone(),
            });
        }
    }
    match spec.analysis.as_str() {
        "import_alias" => {
            let Some(resolved) = &spec.resolved_pattern else {
                return Err(RuleError::MissingTreeData {
                    id: rule.id.clone(),
                    analysis: spec.analysis.clone(),
                });
            };
            Regex::new(resolved).map_err(|e| RuleError::BadResolvedPattern {
                id: rule.id.clone(),
                source: e,
            })?;
        }
        "positional_size" => {
            let Some(size) = &spec.size_argument else {
                return Err(RuleError::MissingTreeData {
                    id: rule.id.clone(),
                    analysis: spec.analysis.clone(),
                });
            };
            if size.functions.is_empty()
                || size.index == 0
                || size.below.is_none() == size.min.is_none()
                || (size.below.is_some() && size.max.is_some())
            {
                return Err(RuleError::MissingTreeData {
                    id: rule.id.clone(),
                    analysis: spec.analysis.clone(),
                });
            }
        }
        "receiver_size" => {
            let Some(size) = &spec.receiver_size else {
                return Err(RuleError::MissingTreeData {
                    id: rule.id.clone(),
                    analysis: spec.analysis.clone(),
                });
            };
            if size.setters.is_empty()
                || size.size_index == 0
                || size.below.is_none() == size.min.is_none()
                || (size.below.is_some() && size.max.is_some())
                || size.factories.is_empty()
                || size.factories.iter().any(|factory| {
                    factory.call.is_empty()
                        || factory.algorithm_index == 0
                        || factory.algorithms.is_empty()
                })
            {
                return Err(RuleError::MissingTreeData {
                    id: rule.id.clone(),
                    analysis: spec.analysis.clone(),
                });
            }
        }
        "receiver_factory" => {
            let Some(factory) = &spec.receiver_factory else {
                return Err(RuleError::MissingTreeData {
                    id: rule.id.clone(),
                    analysis: spec.analysis.clone(),
                });
            };
            if factory.sources.is_empty() {
                return Err(RuleError::MissingTreeData {
                    id: rule.id.clone(),
                    analysis: spec.analysis.clone(),
                });
            }
        }
        "argument_alias" => {
            let Some(alias) = &spec.argument_alias else {
                return Err(RuleError::MissingTreeData {
                    id: rule.id.clone(),
                    analysis: spec.analysis.clone(),
                });
            };
            if alias.key_index == 0 || alias.iv_index == 0 || alias.key_index == alias.iv_index {
                return Err(RuleError::MissingTreeData {
                    id: rule.id.clone(),
                    analysis: spec.analysis.clone(),
                });
            }
        }
        "secret_binding" => {
            let Some(binding) = &spec.secret_binding else {
                return Err(RuleError::MissingTreeData {
                    id: rule.id.clone(),
                    analysis: spec.analysis.clone(),
                });
            };
            if binding.names.is_empty()
                || binding.min_value_length == 0
                || binding
                    .exclusions
                    .iter()
                    .any(|exclusion| exclusion.chars().all(|c| !c.is_alphanumeric()))
            {
                return Err(RuleError::MissingTreeData {
                    id: rule.id.clone(),
                    analysis: spec.analysis.clone(),
                });
            }
        }
        _ => {}
    }
    Ok(())
}

/// Error while loading the rule set.
#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    #[error("failed to parse rule file {file}: {source}")]
    Parse {
        file: String,
        #[source]
        source: toml::de::Error,
    },
    #[error("duplicate rule id {0}")]
    DuplicateId(String),
    #[error("rule {0} declares more than two alternatives")]
    TooManyAlternatives(String),
    #[error("rule {id} targets unknown language {language:?}")]
    UnknownLanguage { id: String, language: String },
    #[error("rule {id} has an invalid pattern")]
    BadPattern {
        id: String,
        #[source]
        source: regex::Error,
    },
    #[error("rule {id} has an invalid tree analysis name {analysis:?}")]
    BadTreeAnalysis { id: String, analysis: String },
    #[error("rule {id} suppresses in unknown tree context {context:?}")]
    UnknownTreeContext { id: String, context: String },
    #[error("rule {id} analysis {analysis:?} misses its required tree data")]
    MissingTreeData { id: String, analysis: String },
    #[error("rule {id} has an invalid resolved pattern")]
    BadResolvedPattern {
        id: String,
        #[source]
        source: regex::Error,
    },
}

/// One compiled rule. The regex is compiled lazily, on the first
/// prefilter hit of the rule: the rule table holds patterns whose
/// Unicode NFA can reach megabytes, and most rules never fire in a
/// given repository, so the lazy build keeps the resident engine
/// proportional to the rules a scan actually exercises. The pattern
/// itself was validated at engine build, so the lazy compile cannot
/// fail.
pub struct CompiledRule {
    pub rule: Rule,
    regex: OnceLock<Regex>,
    /// The alias-resolved pattern of `[rule.tree]`, compiled on
    /// first use exactly like the main one.
    resolved_regex: OnceLock<Regex>,
    /// The mandatory-literal branches of the pattern (see
    /// [`required_clauses`]): every match satisfies every clause of
    /// one of them. Empty when the pattern has no usable clause, in
    /// which case the rule always passes the prefilter.
    branches: Vec<Branch>,
}

impl CompiledRule {
    /// The rule's regex, compiled on first use. The pattern was
    /// compiled once at engine build for validation, so this cannot
    /// fail; the panic is unreachable and named for the reader.
    fn regex(&self) -> &Regex {
        self.regex.get_or_init(|| {
            Regex::new(&self.rule.pattern).expect("the pattern was validated at engine build")
        })
    }

    /// The rule's alias-resolved regex, compiled on first use; the
    /// pattern was validated at engine build. An `import_alias`
    /// rule always declares one.
    fn resolved_regex(&self) -> &Regex {
        self.resolved_regex.get_or_init(|| {
            let pattern = self
                .rule
                .tree
                .as_ref()
                .and_then(|spec| spec.resolved_pattern.as_deref())
                .unwrap_or_default();
            Regex::new(pattern).expect("the resolved pattern was validated at engine build")
        })
    }
}

/// One match on a line: the rule, the 1-based column, and either the
/// excerpt or, for secret rules, the redacted (kind, length) pair.
/// The excerpt of a secret rule never leaves the matching loop.
/// `secret_bytes` is the one deliberate exception: the captured
/// literal, held in memory for the caller to fingerprint (salted id),
/// then dropped. It is never serialized, never printed: the struct
/// carries no Debug impl on purpose, so no panic message can leak it.
pub struct LineMatch<'a> {
    pub rule: &'a CompiledRule,
    pub column: usize,
    /// Byte offsets (start, end) of the match in the line. The id of
    /// a secret finding replaces this span with a fixed placeholder
    /// before hashing, so the matched bytes never enter the digest.
    pub span: (usize, usize),
    /// Byte offsets of the secret itself, inside the span: what the
    /// ids of the other findings of the line must not hash.
    pub value: (usize, usize),
    pub excerpt: String,
    /// Redacted evidence for secret rules.
    pub secret: Option<(String, u32)>,
    /// Transient captured literal of a gated or token-format secret
    /// rule, dropped by the caller after fingerprinting.
    pub secret_bytes: Option<String>,
    /// A rule of another algorithm that read more than the line
    /// before it collapsed into this match: the declared generator
    /// behind a size setter. It names the finding.
    pub named_by: Option<&'a CompiledRule>,
}

/// Where a line stops yielding further matches of a secret rule that
/// already has one there: each item hashes the whole line, so a
/// generated line of a million tokens would cost the square of its
/// length.
const MAX_LINE_MATCHES: usize = 100;

/// The named group that delimits the token of a rule whose pattern
/// also consumes what ends it: the `regex` crate has no lookahead.
const TOKEN_GROUP: &str = "token";

/// The first match of a rule at or after byte `from`: the finding, or
/// None when the entropy gate or the validator rejects the match, and
/// the offset the next search starts at.
///
/// Entropy-gated rule: the candidate is the captured literal when the
/// pattern captures one, the whole match otherwise. The threshold
/// adapts to the observed alphabet: a hex alphabet tops out at
/// log2(16) = 4 bits per character, so a fixed 4.5 would make every
/// hex key (an AES-256 key in hex, the textbook case) undetectable.
fn match_from<'a>(
    compiled: &'a CompiledRule,
    line: &str,
    from: usize,
) -> Option<(Option<LineMatch<'a>>, usize)> {
    let rule = &compiled.rule;
    let regex = compiled.regex();
    let delimited = regex.capture_names().flatten().any(|n| n == TOKEN_GROUP);
    // The whole match, the token group, and the captured literal.
    let (whole, token, captured) =
        if delimited || rule.min_entropy.is_some() || rule.validate.is_some() {
            let captures = regex.captures_at(line, from)?;
            let captured = if rule.validate.is_some() {
                captures.get(1)
            } else {
                captures.iter().skip(1).flatten().last()
            };
            (captures.get(0)?, captures.name(TOKEN_GROUP), captured)
        } else {
            (regex.find_at(line, from)?, None, None)
        };
    // What follows a token is not part of the match: it may start the
    // next one.
    let resume = token.map_or(whole.end(), |t| t.end());
    let span = token.unwrap_or(whole);
    let value = token.or(captured).unwrap_or(whole);
    let literal = value.as_str();
    if let Some(min_entropy) = rule.min_entropy {
        let threshold = if literal.bytes().all(|b| b.is_ascii_hexdigit()) {
            min_entropy.min(3.2)
        } else {
            min_entropy
        };
        if literal.chars().count() < 16 || shannon_entropy(literal) < threshold {
            return Some((None, resume));
        }
    } else if let Some(validator) = rule.validate
        && (captured.is_none() || !validator.accepts(literal))
    {
        return Some((None, resume));
    }
    let gated = rule.min_entropy.is_some() || rule.validate.is_some();
    let secret = rule.secret.then(|| {
        (
            rule.kind.clone().unwrap_or_else(|| "secret".to_string()),
            literal.chars().count() as u32,
        )
    });
    // The gated rules and the token formats hand their bytes over for
    // the salted fingerprint.
    let secret_bytes =
        (gated || delimited || (rule.secret && rule.line_only)).then(|| literal.to_string());
    let line_match = LineMatch {
        rule: compiled,
        column: line[..span.start()].chars().count() + 1,
        span: (span.start(), span.end()),
        value: (value.start(), value.end()),
        excerpt: if gated {
            String::new()
        } else {
            span.as_str().chars().take(80).collect()
        },
        secret,
        secret_bytes,
        named_by: None,
    };
    Some((Some(line_match), resume))
}

/// The matching engine: rules are bucketed by language, and every
/// scan is prefiltered by mandatory literals before any regex runs.
/// The prefilter is the load-bearing choice for memory.
///
/// A scan of a large tree used to peak at 80 MB on a 32-core
/// machine: the engine held one `Regex` per rule (eagerly compiled,
/// and duplicated per language bucket), one line `RegexSet` and one
/// whole-file `RegexSet` per bucket, and every walker thread grows
/// its own lazy-DFA cache per `Regex` and per `RegexSet` - so peak
/// memory scaled with rules x threads. `unicode(false)` is not a way
/// out: most patterns contain negated classes that then can match
/// invalid UTF-8, which the `&str` API rejects at compile time.
///
/// Instead, the engine exploits a structural property of the
/// rule table: every pattern provably contains mandatory literals -
/// every possible match of every rule satisfies every clause of one
/// of its mandatory-literal branches.
/// [`required_clauses`] extracts those branches conservatively with
/// `regex-syntax` - the same parser the `regex` crate itself compiles
/// with, so the extraction cannot drift from the matching semantics -
/// and every language filter matches the literals in one pass with a
/// single `aho-corasick` automaton over all the literals of its
/// rules. A file, then a line, that satisfies no branch of a rule
/// cannot match that rule, so no regex is ever run on it. A pattern
/// with no usable branch always passes: the prefilter only ever
/// over-approximates. Per-rule `Regex` objects compile lazily on
/// first prefilter hit. The result: a clean file never touches a
/// single regex object, so no walker thread ever grows a regex
/// cache, and peak memory no longer scales with threads. Measured
/// on the 100,000 file performance corpus: 80 MB down to about
/// 11 MB at default threads, with the same report and the same wall
/// time.
///
/// Case-insensitive patterns arrive from the parser with their case
/// variants already expanded to the exact byte strings the regex
/// engine matches (`(?i)s` yields `s`, `S` and U+017F); extraction
/// folds the ASCII variants into one literal and keeps the
/// non-ASCII ones, so the automaton matches the raw scanned text
/// as-is: no folding of the input, no fold table whose bugs would
/// become false negatives.
pub struct Engine {
    /// Rules by language bucket; "" is the language-agnostic bucket.
    /// Each rule is compiled once and shared by every bucket it
    /// targets. Rules of a synthetic analysis
    /// ([`SYNTHETIC_TREE_ANALYSES`]) stay out: their pattern never
    /// matches a real line, so the line scan and the prefilter must
    /// never see them.
    buckets: HashMap<String, Vec<Arc<CompiledRule>>>,
    /// The synthetic-analysis rules by language bucket, run only
    /// through [`Engine::scan_line_synthetic`].
    synthetic: HashMap<String, Vec<Arc<CompiledRule>>>,
    /// One merged filter per language key, built lazily on the first
    /// file of that language: the rules of the language bucket plus
    /// the generic bucket, with their literal clauses indexed.
    filters: HashMap<String, OnceLock<Arc<BucketFilter>>>,
    profile: Profile,
}

impl Engine {
    /// Build the engine from a rule set under a compliance profile:
    /// rules scoped to other profiles are left out.
    pub fn new(rules: Vec<Rule>, profile: Profile) -> Result<Self, RuleError> {
        let mut buckets: HashMap<String, Vec<Arc<CompiledRule>>> = HashMap::new();
        let mut synthetic: HashMap<String, Vec<Arc<CompiledRule>>> = HashMap::new();
        for rule in rules {
            if !profile.includes(&rule.profiles) {
                continue;
            }
            // Compilation here doubles as validation: a broken
            // pattern must fail at startup, never at scan time. The
            // built regex is dropped right away - the engine keeps
            // the lazy one - so this pass costs no resident memory.
            Regex::new(&rule.pattern).map_err(|e| RuleError::BadPattern {
                id: rule.id.clone(),
                source: e,
            })?;
            let branches = required_clauses(&rule.pattern);
            let synthetic_only = rule
                .tree
                .as_ref()
                .is_some_and(|spec| SYNTHETIC_TREE_ANALYSES.contains(&spec.analysis.as_str()));
            let compiled = Arc::new(CompiledRule {
                rule,
                regex: OnceLock::new(),
                resolved_regex: OnceLock::new(),
                branches,
            });
            let keys: Vec<String> = if compiled.rule.languages.is_empty() {
                vec![String::new()]
            } else {
                compiled.rule.languages.clone()
            };
            for key in keys {
                if synthetic_only {
                    synthetic
                        .entry(key)
                        .or_default()
                        .push(Arc::clone(&compiled));
                } else {
                    buckets.entry(key).or_default().push(Arc::clone(&compiled));
                }
            }
        }
        let mut filters = HashMap::new();
        for key in buckets.keys() {
            filters.insert(key.clone(), OnceLock::new());
        }
        // The generic bucket also prefilters files whose language has
        // no rules of its own (config and material files, unknown
        // languages): one more filter for the generic bucket alone.
        filters.entry(String::new()).or_insert_with(OnceLock::new);
        Ok(Self {
            buckets,
            synthetic,
            filters,
            profile,
        })
    }

    /// Build the engine from the embedded rule set.
    pub fn from_embedded() -> Result<Self, RuleError> {
        Self::new(load_rules()?, Profile::Default)
    }

    /// The compliance profile this engine was built under.
    pub fn profile(&self) -> Profile {
        self.profile
    }

    /// Total number of compiled rules across all buckets.
    pub fn rule_count(&self) -> usize {
        self.buckets.values().map(Vec::len).sum()
    }

    /// The merged filter of a language: the rules of its bucket plus
    /// the generic bucket, with the literal index over all of them.
    /// Unknown languages fall back to the generic filter - a rule can
    /// only target a known language, so no rule is ever missed.
    fn filter_for(&self, language: &str) -> &Arc<BucketFilter> {
        let lock = self
            .filters
            .get(language)
            .or_else(|| self.filters.get(""))
            .expect("the engine always has a generic filter");
        lock.get_or_init(|| Arc::new(self.build_filter(language)))
    }

    /// Build the merged filter for one language key.
    fn build_filter(&self, language: &str) -> BucketFilter {
        let mut rules: Vec<Arc<CompiledRule>> = Vec::new();
        for key in [language, ""] {
            if let Some(bucket) = self.buckets.get(key) {
                rules.extend(bucket.iter().cloned());
            }
        }
        BucketFilter::new(&rules)
    }

    /// The union's whole-file gates from ONE literal scan: whether
    /// any rule of the bucket might match (the line engine's own
    /// gate, the `may_match` verdict), whether one of those rules
    /// reads more than the line (the parser's gate), and whether any
    /// token-layer spelling is present (the token gate). The bucket automaton
    /// carries both literal sets, so a file is read once whatever
    /// asks for it (docs/arbitration-token-semantics.md).
    #[cfg(feature = "tree")]
    pub fn gates(&self, language: &str, text: &str) -> (bool, bool, bool) {
        let filter = self.filter_for(language);
        let present = filter.scan(text);
        (
            filter.any_candidate(&present),
            filter.parse_candidate(&present),
            filter.token_hit(&present),
        )
    }

    /// Whole-file prefilter: true when any rule of the language
    /// bucket or of the language-agnostic bucket might match
    /// somewhere in the text - a file no rule can match is dismissed
    /// with one literal pass instead of one regex pass per line.
    /// The check is a superset of the per-line matches, so it can
    /// only produce false positives, which the per-line pass then
    /// dismisses, never false negatives.
    pub fn may_match(&self, language: &str, text: &str) -> bool {
        let filter = self.filter_for(language);
        let present = filter.scan(text);
        filter.any_candidate(&present)
    }

    /// Match one line of `language` code. Returns one `LineMatch` per
    /// matching rule id, one per match for a secret rule (up to
    /// [`MAX_LINE_MATCHES`] on a line); the column is 1-based and
    /// counted in characters. Comment lines are filtered by the caller. Secret
    /// rules yield redacted evidence and no excerpt; entropy-gated
    /// rules yield only when the captured literal is random enough.
    pub fn scan_line(&self, language: &str, line: &str) -> Vec<LineMatch<'_>> {
        let mut out: Vec<LineMatch> = Vec::new();
        let filter = self.filter_for(language);
        let present = filter.scan(line);
        for (index, compiled) in filter.rules.iter().enumerate() {
            if !filter.is_candidate(index, &present) {
                continue;
            }
            // A secret rule reports every non-overlapping match: two
            // credentials on one line are two secrets. Any other rule
            // states one fact per line, and only a validated one
            // looks past a rejected match.
            let mut from = 0;
            while let Some((line_match, resume)) = match_from(compiled, line, from) {
                let reads_on = compiled.rule.secret
                    || (line_match.is_none() && compiled.rule.validate.is_some());
                // The cap counts the secrets of the whole line, and is
                // tested before the insertion: never more than the cap.
                let secrets = out.iter().filter(|m| m.secret.is_some()).count();
                if compiled.rule.secret && line_match.is_some() && secrets >= MAX_LINE_MATCHES {
                    break;
                }
                out.extend(line_match);
                let full = compiled.rule.secret && secrets + 1 >= MAX_LINE_MATCHES;
                if !reads_on || full || resume <= from {
                    break;
                }
                from = resume;
            }
        }
        out
    }

    /// True when any rule active for the language opts into a tree
    /// analysis that confirms or adds findings on its own
    /// ([`ACTIVE_TREE_ANALYSES`]): the tree pass then needs its
    /// query on every prefiltered candidate file of the bucket,
    /// findings or not, because an aliased call, a multi-line
    /// initializer, a wrapper call site or an IV-getter produces a
    /// finding on a line the regex never matched
    /// (docs/arbitration-syntax-tree.md, section 5). The synthetic
    /// rules live outside the buckets and are read here directly.
    pub fn has_tree_analyses(&self, language: &str) -> bool {
        let active = |compiled: &Arc<CompiledRule>| {
            compiled
                .rule
                .tree
                .as_ref()
                .is_some_and(|spec| ACTIVE_TREE_ANALYSES.contains(&spec.analysis.as_str()))
        };
        for key in [language, ""] {
            if let Some(bucket) = self.buckets.get(key)
                && bucket.iter().any(active)
            {
                return true;
            }
            if let Some(bucket) = self.synthetic.get(key)
                && bucket.iter().any(active)
            {
                return true;
            }
        }
        false
    }

    /// Match one line with only the rules that opted into the named
    /// tree analysis, bypassing the literal prefilter: the scanned
    /// text is a synthesized form (the single-line flattening of a
    /// multi-line initializer), whose literals the main pattern's
    /// prefilter was never built for. Only the few opted-in rules
    /// run, so the pass stays cheap.
    pub fn scan_line_for_analysis(
        &self,
        language: &str,
        line: &str,
        analysis: &str,
    ) -> Vec<LineMatch<'_>> {
        let mut out = Vec::new();
        for bucket in [self.buckets.get(language), self.buckets.get("")] {
            let Some(bucket) = bucket else {
                continue;
            };
            for compiled in bucket {
                if compiled
                    .rule
                    .tree
                    .as_ref()
                    .is_none_or(|spec| spec.analysis != analysis)
                {
                    continue;
                }
                if let Some(m) = compiled.regex().find(line) {
                    let column = line[..m.start()].chars().count() + 1;
                    let excerpt: String = m.as_str().chars().take(80).collect();
                    out.push(LineMatch {
                        rule: compiled,
                        column,
                        span: (m.start(), m.end()),
                        value: (m.start(), m.end()),
                        excerpt,
                        secret: None,
                        secret_bytes: None,
                        named_by: None,
                    });
                }
            }
        }
        out
    }

    /// Match the alias-resolved form of a line with the rules that
    /// opted into `import_alias`, using each rule's
    /// `resolved_pattern` - written for the fully qualified name the
    /// import table rewrites the alias to, so a `crypto/rand`
    /// binding can never satisfy a `math/rand` rule. The main
    /// prefilter is bypassed for the same reason as
    /// [`Engine::scan_line_for_analysis`]: only the few opted-in
    /// rules run.
    pub fn scan_line_resolved(&self, language: &str, line: &str) -> Vec<LineMatch<'_>> {
        let mut out = Vec::new();
        for bucket in [self.buckets.get(language), self.buckets.get("")] {
            let Some(bucket) = bucket else {
                continue;
            };
            for compiled in bucket {
                if compiled
                    .rule
                    .tree
                    .as_ref()
                    .is_none_or(|spec| spec.analysis != "import_alias")
                {
                    continue;
                }
                if let Some(m) = compiled.resolved_regex().find(line) {
                    let column = line[..m.start()].chars().count() + 1;
                    let excerpt: String = m.as_str().chars().take(80).collect();
                    out.push(LineMatch {
                        rule: compiled,
                        column,
                        span: (m.start(), m.end()),
                        value: (m.start(), m.end()),
                        excerpt,
                        secret: None,
                        secret_bytes: None,
                        named_by: None,
                    });
                }
            }
        }
        out
    }

    /// Match a line the tree pass synthesized - never a real source
    /// line - with the synthetic-analysis rules that opted into the
    /// named analysis, using each rule's main pattern: the getter
    /// rules never sit in the line-scan buckets, so this is the only
    /// path their pattern runs on. Like
    /// [`Engine::scan_line_for_analysis`], the prefilter is bypassed
    /// because the synthesized text was never part of any real line.
    pub fn scan_line_synthetic(
        &self,
        language: &str,
        line: &str,
        analysis: &str,
    ) -> Vec<LineMatch<'_>> {
        let mut out: Vec<LineMatch> = Vec::new();
        for bucket in [self.synthetic.get(language), self.synthetic.get("")] {
            let Some(bucket) = bucket else {
                continue;
            };
            for compiled in bucket {
                if compiled
                    .rule
                    .tree
                    .as_ref()
                    .is_none_or(|spec| spec.analysis != analysis)
                {
                    continue;
                }
                if let Some(m) = compiled.regex().find(line) {
                    let column = line[..m.start()].chars().count() + 1;
                    let excerpt: String = m.as_str().chars().take(80).collect();
                    out.push(LineMatch {
                        rule: compiled,
                        column,
                        span: (m.start(), m.end()),
                        value: (m.start(), m.end()),
                        excerpt,
                        secret: None,
                        secret_bytes: None,
                        named_by: None,
                    });
                }
            }
        }
        out
    }
}

// One clause: a disjunction of folded byte strings. A match of the
// analyzed expression contains at least one of them as a substring.
type Clause = Vec<Vec<u8>>;
// One branch: a conjunction of clauses. A match of the analyzed
// expression satisfies every clause of the branch, each by at least
// one of its literals. An empty branch holds vacuously: a path the
// expression can take without any usable literal.
type Branch = Vec<Clause>;

/// Upper bound on the literals of one clause, the point where a
/// clause costs more to match than the regexes it saves. Same order
/// as the extractor defaults of `regex-syntax`.
const MAX_LITERALS: usize = 250;
/// Upper bound on the members of a character class listed as
/// literals. Larger classes match too much of ordinary text to be
/// worth a literal each, and would blow up any run they enter.
const MAX_CLASS: usize = 32;
/// Upper bound on the branches kept for one pattern. A branch set
/// past the cap keeps its first branches and merges the tail into
/// one position-wise union, which weakens the prefilter but keeps
/// it sound. The current rule table tops out at 153 branches, well
/// under the cap: the merge only guards a pathological pattern.
const MAX_BRANCHES: usize = 256;

/// The mandatory-literal branches of a rule pattern: each a
/// conjunction of disjunctions such that every match of the pattern
/// satisfies every clause of at least one of them, each clause by at
/// least one of its literals. A file - then a line - that satisfies
/// no branch of a rule cannot match it, so the engine never runs the
/// rule's regex.
///
/// The branches are extracted by a conservative walk of the
/// `regex-syntax` HIR - the parser the `regex` crate itself uses,
/// with the same flags, so extraction and matching cannot disagree
/// on semantics:
///
/// - a literal contributes itself; a class small enough to list
///   contributes its members (a match of a class is exactly one of
///   them);
/// - a concatenation crosses the branch sets of its elements: every
///   element must match, so the clauses of one branch of each
///   element hold at once. Adjacent single-character elements are
///   first cross-multiplied into one longer clause (a match contains
///   one full element of the cross product), stopping where the
///   product would exceed [`MAX_LITERALS`];
/// - an alternation keeps the branch sets of all its alternatives
///   (a match takes exactly one of them, so it satisfies one of
///   those branches) - the literals of one alternative never weaken
///   the gate of another, however the parser has factored or
///   reordered the pattern;
/// - a repetition with a minimum of at least one contains a match of
///   its sub-expression, so it keeps its branches; one with a
///   minimum of zero can be empty and demands nothing;
/// - a branch-set product or union that would exceed
///   [`MAX_BRANCHES`] is merged into the branch every merged branch
///   implies: the position-wise union of their clauses (a match
///   satisfying a merged branch satisfies its clause at each
///   position, and every literal of that clause sits in the union
///   at the same position), cut to the length of the shortest.
///
/// Literals fold to ASCII lowercase as soon as they are extracted,
/// and so do their count against the caps: the case variants the
/// parser expanded for a case-insensitive pattern collapse into one
/// literal, which keeps whole words as literals instead of flooding
/// the caps until the literals truncate to two-byte prefixes that
/// ordinary text satisfies by accident. The non-ASCII variants of a
/// fold (U+017F LONG S for `s`, U+212A KELVIN SIGN for `k`) stay
/// distinct literals: the automaton matches raw text, and a
/// case-insensitive pattern matches them all. A clause holding a
/// literal shorter than two bytes is dropped: such a literal is
/// satisfied by nearly every line, so it never carries a rejection,
/// while every occurrence of its byte costs the automaton a hit.
///
/// A pattern whose walk yields no clause always passes the
/// prefilter: the empty branch holds vacuously, which can only cost
/// time, never a detection.
fn required_clauses(pattern: &str) -> Vec<Branch> {
    let hir = match ParserBuilder::new().build().parse(pattern) {
        Ok(hir) => hir,
        // Unreachable: the pattern was compiled for validation
        // before extraction. A rule with no clause - always pass -
        // is the safe default.
        Err(_) => return vec![Branch::new()],
    };
    let kept: Vec<Branch> = hir_branches(&hir)
        .into_iter()
        .map(|mut branch| {
            branch.retain(|clause| clause.iter().all(|literal| literal.len() >= 2));
            // One canonical clause order per branch: the same
            // conjunction can be walked in different orders around
            // an alternation, and the subsumption below must see
            // equal sets as equal branches.
            branch.sort();
            branch.dedup();
            branch
        })
        .collect();
    // A branch whose clause list contains another's is redundant: a
    // match satisfying the stricter branch satisfies the weaker one,
    // so the weaker subsumes it. Exact duplicates and supersets go.
    let mut pruned: Vec<Branch> = Vec::with_capacity(kept.len());
    for candidate in &kept {
        let subsumed = pruned.iter().any(|kept_branch| kept_branch == candidate)
            || kept.iter().any(|other| {
                other != candidate
                    && other
                        .iter()
                        .all(|clause| candidate.iter().any(|same| same == clause))
            });
        if !subsumed {
            pruned.push(candidate.clone());
        }
    }
    // A branch set past the cap keeps its first branches and merges
    // the tail into one: sound either way, and the rule keeps the
    // selectivity of the branches that stay. An empty merged branch
    // means the tail can match without any literal - it stays, and
    // with it the rule always passes the prefilter.
    if pruned.len() > MAX_BRANCHES {
        let tail = pruned.split_off(MAX_BRANCHES - 1);
        pruned.push(merge_branches(&tail));
    }
    pruned
}

/// The branch sets of the analyzed expression: every match of the
/// expression satisfies every clause of at least one returned branch.
/// See [`required_clauses`] for the soundness rules of each shape.
fn hir_branches(hir: &Hir) -> Vec<Branch> {
    match hir.kind() {
        // The empty expression and look-around anchors match without
        // consuming anything, so they demand no literal.
        HirKind::Empty | HirKind::Look(_) => vec![Branch::new()],
        HirKind::Literal(literal) => {
            if literal.0.is_empty() {
                vec![Branch::new()]
            } else {
                vec![vec![vec![fold_literal(&literal.0)]]]
            }
        }
        HirKind::Class(class) => match class_literals(class) {
            Some(members) => vec![vec![members]],
            None => vec![Branch::new()],
        },
        HirKind::Repetition(repetition) => {
            if repetition.min == 0 {
                vec![Branch::new()]
            } else {
                hir_branches(&repetition.sub)
            }
        }
        HirKind::Capture(capture) => hir_branches(&capture.sub),
        HirKind::Concat(children) => concat_branches(children),
        HirKind::Alternation(children) => alternation_branches(children),
    }
}

/// The members of a class, each as its own folded literal: a match
/// of the class is exactly one member, so it contains it. `None`
/// when the class is empty or holds more than [`MAX_CLASS`] members
/// after folding.
fn class_literals(class: &Class) -> Option<Clause> {
    let mut literals = Clause::new();
    match class {
        Class::Unicode(cls) => {
            let mut count = 0usize;
            for range in cls.iter() {
                count += (range.end() as u32 - range.start() as u32 + 1) as usize;
                if count > MAX_CLASS * 2 {
                    return None;
                }
            }
            for range in cls.iter() {
                for ch in range.start()..=range.end() {
                    let mut bytes = [0u8; 4];
                    let raw = ch.encode_utf8(&mut bytes).as_bytes();
                    let folded = fold_literal(raw);
                    if !literals.contains(&folded) {
                        literals.push(folded);
                    }
                }
            }
        }
        Class::Bytes(cls) => {
            let mut count = 0usize;
            for range in cls.iter() {
                count += range.end() as usize - range.start() as usize + 1;
                if count > MAX_CLASS * 2 {
                    return None;
                }
            }
            for range in cls.iter() {
                for byte in range.start()..=range.end() {
                    let folded = fold_literal(&[byte]);
                    if !literals.contains(&folded) {
                        literals.push(folded);
                    }
                }
            }
        }
    }
    if literals.len() > MAX_CLASS {
        None
    } else {
        Some(literals)
    }
}

/// Fold a literal to the comparison alphabet: ASCII lowercase, every
/// other byte kept as is. The automaton matches ASCII
/// case-insensitively, so the case variants of one literal collapse
/// into it, while the non-ASCII fold variants the regex itself
/// matches (U+017F, U+212A) keep their own bytes and their own
/// literals.
fn fold_literal(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|b| b.to_ascii_lowercase()).collect()
}

/// The single-character elements of a concatenation that can join a
/// literal run: a literal (any length) or a class small enough to
/// list, both folded. Everything else breaks the run.
fn run_members(hir: &Hir) -> Option<Clause> {
    match hir.kind() {
        HirKind::Literal(literal) if !literal.0.is_empty() => Some(vec![fold_literal(&literal.0)]),
        HirKind::Class(class) => class_literals(class),
        _ => None,
    }
}

/// The branch sets of a concatenation: the adjacent run members
/// first, each maximal run cross-multiplied into one clause, then
/// the cross product of every element's branch sets - every element
/// must match, so a match satisfies one whole branch of each.
fn concat_branches(children: &[Hir]) -> Vec<Branch> {
    let mut elements: Vec<Vec<Branch>> = Vec::new();
    let mut run: Clause = Vec::new();
    for child in children {
        match run_members(child) {
            Some(members) => {
                if run.is_empty() {
                    run = members;
                } else if run.len().saturating_mul(members.len()) <= MAX_LITERALS {
                    cross_into(&mut run, &members);
                } else {
                    // Extending would exceed the cap. The run so far
                    // is already a mandatory clause, and so is the
                    // rest of the word: a match must contain both.
                    elements.push(vec![vec![std::mem::take(&mut run)]]);
                    run = members;
                }
            }
            None => {
                if !run.is_empty() {
                    elements.push(vec![vec![std::mem::take(&mut run)]]);
                }
                elements.push(hir_branches(child));
            }
        }
    }
    if !run.is_empty() {
        elements.push(vec![vec![run]]);
    }
    // Cross the branch sets of the elements, keeping the product
    // under the cap: an element whose branch set would overflow the
    // product is merged down to the clauses its branches share.
    let mut acc: Vec<Branch> = vec![Branch::new()];
    for branches in &elements {
        if acc.len().saturating_mul(branches.len()) > MAX_BRANCHES {
            // A match satisfies one of the element's branches, so it
            // satisfies the clauses they all share: sound, bounded.
            let merged = merge_branches(branches);
            for branch in &mut acc {
                branch.extend(merged.iter().cloned());
            }
            continue;
        }
        let mut next: Vec<Branch> = Vec::with_capacity(acc.len().saturating_mul(branches.len()));
        for branch in &acc {
            for element_branch in branches {
                let mut combined = branch.clone();
                combined.extend(element_branch.iter().cloned());
                next.push(combined);
            }
        }
        acc = next;
    }
    acc
}

/// Extend every literal of the run clause with every member: a match
/// of the concatenation contains one full element of the cross
/// product.
fn cross_into(run: &mut Clause, members: &Clause) {
    let mut crossed = Vec::with_capacity(run.len() * members.len());
    for prefix in run.iter() {
        for suffix in members {
            let mut literal = prefix.clone();
            literal.extend_from_slice(suffix);
            if !crossed.contains(&literal) {
                crossed.push(literal);
            }
        }
    }
    *run = crossed;
}

/// The branch sets of an alternation: the union of its alternatives'
/// branch sets - a match takes exactly one alternative, so it
/// satisfies one of those branches. The cap is applied by the caller
/// ([`required_clauses`]) with a tail merge, once the whole pattern
/// has been walked.
fn alternation_branches(children: &[Hir]) -> Vec<Branch> {
    children.iter().flat_map(hir_branches).collect()
}

/// Merge branches into the one branch every merged branch implies:
/// the position-wise union of their clauses, cut to the length of
/// the shortest. A match satisfying a merged branch satisfies its
/// clause at each position, and every literal of that clause is in
/// the union at the same position - while the merged branch demands
/// nothing beyond the clauses of the shortest branch. An empty
/// branch in the set can match without any literal, so the merged
/// branch demands nothing at all. A union that would exceed the
/// literal cap drops its clause, which only weakens the merge.
fn merge_branches(branches: &[Branch]) -> Branch {
    if branches.iter().any(Branch::is_empty) {
        return Branch::new();
    }
    let shortest = branches.iter().map(Branch::len).min().unwrap_or(0);
    let mut merged = Vec::with_capacity(shortest);
    for position in 0..shortest {
        let mut clause: Clause = branches
            .iter()
            .flat_map(|branch| branch[position].iter().cloned())
            .collect();
        clause.sort_unstable();
        clause.dedup();
        if clause.len() <= MAX_LITERALS {
            merged.push(clause);
        }
    }
    merged
}

/// The merged prefilter of one language: its rules (the language
/// bucket plus the language-agnostic bucket), one `aho-corasick`
/// automaton over the literals of every clause of every rule, and the
/// clause index that maps hits back to candidate rules.
///
/// The automaton reports every occurrence of every literal -
/// overlapping ones included, so a longer literal of one clause can
/// never shadow a shorter literal of another - and each hit marks
/// the literal present. It matches ASCII case-insensitively over
/// ASCII-lowercase patterns, which collapses the case variants of
/// one literal into a single pattern without losing a hit. A rule is
/// a candidate when one of its branches has every clause satisfied; a
/// rule whose extraction yielded no clause always passes, its empty
/// conjunction holding vacuously. The prefilter only ever over-approximates, so it can
/// produce false positives, which the regex pass then dismisses,
/// never false negatives.
struct BucketFilter {
    /// The rules of the merged bucket, in evaluation order.
    rules: Vec<Arc<CompiledRule>>,
    /// Per rule: branch -> clause -> literal ids in the automaton.
    clause_ids: Vec<Vec<Vec<Vec<u32>>>>,
    /// The literal automaton of the bucket.
    ac: AhoCorasick,
    /// Number of distinct literals in the automaton.
    literals: usize,
    /// The token-layer literals ride in the same automaton (the
    /// union reads a file once): their pattern ids, none of which
    /// any rule references, so the candidate semantics of the rule
    /// prefilter are unchanged. None without the `tree` feature.
    #[cfg(feature = "tree")]
    token_ids: (u32, u32),
}

impl BucketFilter {
    fn new(rules: &[Arc<CompiledRule>]) -> Self {
        // One automaton pattern per distinct literal, shared across
        // the rules, branches and clauses that carry it. Extraction
        // already folded each literal to ASCII lowercase and the
        // automaton matches ASCII case-insensitively, so the two
        // sides meet on raw text; the non-ASCII fold variants the
        // regex itself matches (U+017F for `s`) kept their own
        // bytes and their own patterns. Every variant of every
        // literal is found, so the prefilter stays sound.
        let mut literal_ids: HashMap<Vec<u8>, u32> = HashMap::new();
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut clause_ids = Vec::with_capacity(rules.len());
        for compiled in rules {
            let mut rule_branches = Vec::new();
            for branch in &compiled.branches {
                let mut branch_clauses = Vec::new();
                for clause in branch {
                    let mut ids = Vec::with_capacity(clause.len());
                    for literal in clause {
                        let key: Vec<u8> = literal
                            .iter()
                            .map(|byte| byte.to_ascii_lowercase())
                            .collect();
                        let next = patterns.len() as u32;
                        let id = *literal_ids.entry(key.clone()).or_insert(next);
                        if id == next {
                            patterns.push(key);
                        }
                        ids.push(id);
                    }
                    branch_clauses.push(ids);
                }
                rule_branches.push(branch_clauses);
            }
            clause_ids.push(rule_branches);
        }
        // The token layer's own literals ride in the same
        // automaton under the `tree` feature: the union gates a
        // file on one scan, the rule literals and the token
        // spellings together. No rule references their ids, so the
        // candidate logic never sees them.
        #[cfg(feature = "tree")]
        let token_start = patterns.len() as u32;
        #[cfg(feature = "tree")]
        for literal in crate::token::TokenTable::shared().prefilter_literals() {
            let key: Vec<u8> = literal.bytes().collect();
            let next = patterns.len() as u32;
            let id = *literal_ids.entry(key.clone()).or_insert(next);
            if id == next {
                patterns.push(key);
            }
        }
        // The sink-provenance prototype's own gate literals ride in
        // the same range: with the feature on, a file carrying a
        // crypto API callee of the sink table reaches the parser
        // even when no rule and no spelling does.
        #[cfg(all(feature = "tree", feature = "sink"))]
        for literal in &crate::sink::ApiTable::shared().gate_literals {
            // A one-word callee names too much to gate on
            // (`random` gates half of every corpus): the regex and
            // token gates keep those files, the sink layer only
            // misses the files nothing else reaches.
            if literal.len() < 6
                || matches!(
                    literal.to_ascii_lowercase().as_str(),
                    "random"
                        | "seal"
                        | "open"
                        | "start"
                        | "init"
                        | "make"
                        | "fill"
                        | "digest"
                        | "sign"
                        | "rand"
                        | "from"
                        | "nextint"
                        | "nextlong"
                        | "nextfloat"
                        | "nextdouble"
                        | "nextgaussian"
                        | "nextboolean"
                )
            {
                continue;
            }
            let key: Vec<u8> = literal.bytes().collect();
            let next = patterns.len() as u32;
            let id = *literal_ids.entry(key.clone()).or_insert(next);
            if id == next {
                patterns.push(key);
            }
        }
        #[cfg(feature = "tree")]
        let token_ids = (token_start, patterns.len() as u32);
        // Extraction bounds every clause far below the automaton
        // builder's limits, so the build cannot fail; the panic is
        // unreachable and named for the reader. A flat DFA is the
        // fastest shape for the walk-heavy gate, and the folded
        // pattern set keeps it small; only unanchored searches
        // happen, so the anchored half of the table is not built.
        let mut builder = AhoCorasick::builder();
        builder.ascii_case_insensitive(true);
        builder.kind(Some(AhoCorasickKind::DFA));
        builder.start_kind(StartKind::Unanchored);
        let ac = builder
            .build(&patterns)
            .expect("the literal sets are bounded by extraction");
        let literals = patterns.len();
        Self {
            rules: rules.to_vec(),
            clause_ids,
            ac,
            literals,
            #[cfg(feature = "tree")]
            token_ids,
        }
    }

    /// The set of literals present in the text, as a bitset indexed
    /// by automaton pattern id.
    fn scan(&self, text: &str) -> Vec<u64> {
        let mut present = vec![0u64; self.literals / 64 + 1];
        for hit in self.ac.find_overlapping_iter(text) {
            let id = hit.pattern().as_u32();
            present[(id / 64) as usize] |= 1 << (id % 64);
        }
        present
    }

    /// True when rule `index` is a candidate: one of its branches has
    /// every clause satisfied, each by at least one present literal -
    /// or the rule has no clause at all and always passes.
    fn is_candidate(&self, index: usize, present: &[u64]) -> bool {
        self.clause_ids[index].iter().any(|branch| {
            branch.iter().all(|clause| {
                clause
                    .iter()
                    .any(|&id| present[(id / 64) as usize] & (1 << (id % 64)) != 0)
            })
        })
    }

    /// True when any token-layer literal matched the scan. No rule
    /// references these ids, so the candidate logic above never
    /// sees them.
    #[cfg(feature = "tree")]
    fn token_hit(&self, present: &[u64]) -> bool {
        (self.token_ids.0..self.token_ids.1)
            .any(|id| present[(id / 64) as usize] & (1 << (id % 64)) != 0)
    }

    /// The same, among the rules that read more than the line.
    #[cfg(feature = "tree")]
    fn parse_candidate(&self, present: &[u64]) -> bool {
        self.rules
            .iter()
            .enumerate()
            .any(|(index, rule)| !rule.rule.line_only && self.is_candidate(index, present))
    }

    /// True when any rule of the filter is a candidate.
    fn any_candidate(&self, present: &[u64]) -> bool {
        self.clause_ids
            .iter()
            .enumerate()
            .any(|(index, _)| self.is_candidate(index, present))
    }
}

/// Shannon entropy of a literal, in bits per character.
fn shannon_entropy(text: &str) -> f64 {
    let mut counts = [0u32; 256];
    for byte in text.as_bytes() {
        counts[*byte as usize] += 1;
    }
    let len = text.len() as f64;
    if len == 0.0 {
        return 0.0;
    }
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anchored_rule(pattern: &str, languages: &[&str]) -> Rule {
        Rule {
            id: "TEST-ANCHORED".into(),
            category: "test".into(),
            severity: Severity::High,
            algorithm: "Test".into(),
            pqc: PqcState::Na,
            languages: languages.iter().map(|l| (*l).into()).collect(),
            pattern: pattern.into(),
            title: "test".into(),
            recommendation: "test".into(),
            replacement: "test".into(),
            cwe: None,
            referential: None,
            migration: None,
            breakable_today: false,
            secret: false,
            kind: None,
            min_entropy: None,
            validate: None,
            line_only: false,
            to_confirm: false,
            profiles: Vec::new(),
            alternatives: Vec::new(),
            prose_evidence: false,
            tree: None,
            variants: Vec::new(),
        }
    }

    /// A minimal valid rule body, with `extra` appended before the
    /// optional tree block: the raw TOML of one `[[rule]]` element.
    fn rule_toml(extra: &str) -> String {
        format!(
            r#"id = "TEST-001"
category = "test"
severity = "high"
algorithm = "Test"
pqc = "n/a"
pattern = "test"
title = "test"
recommendation = "test"
replacement = "test"
{extra}"#
        )
    }

    /// The optional `[rule.tree]` block parses and validates
    /// (arbitration section 5): the analysis name and the
    /// suppressed contexts are checked at load time. A rule whose
    /// evidence is the matched literal itself - a secret or entropy
    /// rule - must never carry one, and the rules opted into each
    /// analysis are frozen here so a stray opt-in fails a test, not
    /// a scan.
    #[test]
    fn tree_block_parses_and_validates() {
        let spec: Rule = toml::from_str(&rule_toml(
            "[tree]\nanalysis = \"import_alias\"\nsuppress_in = [\"string\", \"comment\"]\nresolved_pattern = \"test\"\n",
        ))
        .expect("a well-formed tree block parses");
        assert!(validate_tree(&spec).is_ok(), "a valid block validates");
        let tree = spec.tree.expect("the tree block deserializes");
        assert_eq!(tree.analysis, "import_alias");
        assert_eq!(tree.suppress_in, ["string", "comment"]);
        // The rules opted into the phase 2 discrimination analysis
        // (plus its suppress_in-only users of other analyses).
        let discrimination = [
            "RSA-JWT",
            "ECC-GENERIC",
            "ECDH-GENERIC",
            "X25519-GENERIC",
            "PQC-KEM",
            "PQC-DSA",
            "PQC-SLH",
            "PQC-KYBER",
            "PQC-DILITHIUM",
            "PQC-SPHINCS",
            "PQC-FALCON",
            "PQC-LIBOQS",
            "RC4-CALL",
            "RC4-JS",
            "RC4-JAVA",
            "EDDSA-GENERIC",
            "QUANTUM-EVP-ECKEY",
            "QUANTUM-JCA-SIGNATURE-ED",
            "WEAK-IV-CONST",
            "RND-KT-RANGE",
            "QUANTUM-MBEDTLS-RSA",
            "SHORTKEY-DH-NODE",
            "RSA-JWT-NET",
            "QUANTUM-JWT-ES-NET",
            "WEAK-IV-KEY",
        ];
        let import_alias = ["RND-GO", "RND-PY", "RC4-JS", "RND-JAVA"];
        // The secret-binding analysis: one synthetic-only rule
        // whose pattern runs on the tree-synthesized binding form.
        let secret_binding = ["SECRET-NAME-BINDING"];
        // The phase 3b propagation rules: the receiver, wrapper and
        // getter analyses of section 5b, plus the widened positional
        // size rules (section 4 of the task: ranges instead of
        // exact size lists, and the mbed TLS short-key rules).
        let propagation = [
            "SHORTKEY-JCA-RECEIVER",
            "SHORTKEY-JCA-RECEIVER-DSA",
            "SHORTKEY-JCA-RECEIVER-DH",
            "SHORTKEY-JCA-EC-RECEIVER",
            "QUANTUM-JCA-KEYSIZE",
            "QUANTUM-JCA-KEYSIZE-DSA",
            "QUANTUM-JCA-KEYSIZE-DH",
            "QUANTUM-PY-RSA-SIGN",
            "SHORTKEY-ASYM",
            "SHORTKEY-MBEDTLS-RSA",
            "SHORTKEY-MBEDTLS-RSA-RGS",
            "WEAK-IV-GETTER",
        ];
        // The multi-line-call iteration: rules that read a call
        // flattened to one line (`call_argument`) and the
        // key-as-IV confirmation (`argument_alias`).
        let call_argument = [
            "WEAK-IV-ARG",
            "DES-CALL",
            "RC4-OPENSSL",
            "MD5-JAVA",
            "SHA1-JAVA",
            "DES-JAVA",
            "ECB-JAVA",
        ];
        let argument_alias = ["WEAK-IV-ALIAS"];
        // A multi-line initializer rule of its own: the SHA-1 pin
        // constant, flattened to its declaration line.
        let initializer = ["SHA1-PIN-CONST"];
        let mut seen = std::collections::BTreeMap::new();
        for rule in load_rules().expect("embedded rules load") {
            let Some(tree) = &rule.tree else {
                continue;
            };
            seen.insert(rule.id.clone(), tree.analysis.clone());
            // A rule whose evidence is the literal itself must never
            // be suppressed by context: the finding IS the string.
            // The synthetic-only analyses are exempt: their patterns
            // never run on a real line, so the arbitration that
            // suppresses by context never sees them - a synthetic
            // secret rule (the name-bound literal of the
            // secret-binding analysis) carries its redacted evidence
            // with no suppression path to avoid.
            let synthetic_only = SYNTHETIC_TREE_ANALYSES.contains(&tree.analysis.as_str());
            assert!(
                synthetic_only || (!rule.secret && rule.min_entropy.is_none()),
                "rule {} carries secret or entropy evidence",
                rule.id
            );
            // An import_alias rule declares its resolved pattern; a
            // positional_size rule declares its size range.
            if tree.analysis == "import_alias" {
                assert!(
                    tree.resolved_pattern.is_some(),
                    "rule {} resolves no pattern",
                    rule.id
                );
            }
            if tree.analysis == "argument_alias" {
                let alias = tree
                    .argument_alias
                    .as_ref()
                    .unwrap_or_else(|| panic!("rule {} declares no argument alias", rule.id));
                assert!(
                    alias.key_index >= 1
                        && alias.iv_index >= 1
                        && alias.key_index != alias.iv_index,
                    "rule {} declares an invalid argument alias",
                    rule.id
                );
            }
            if tree.analysis == "positional_size" {
                let size = tree
                    .size_argument
                    .as_ref()
                    .unwrap_or_else(|| panic!("rule {} declares no size argument", rule.id));
                assert!(
                    !size.functions.is_empty()
                        && size.index >= 1
                        && (size.below.is_some() ^ size.min.is_some()),
                    "rule {} declares an empty size argument",
                    rule.id
                );
            }
        }
        for (id, analysis) in &seen {
            let expected = if discrimination.contains(&id.as_str()) {
                if id == "RC4-JS" {
                    // Opted into alias resolution and prose
                    // suppression at once: the analysis names the
                    // richer capability.
                    "import_alias"
                } else {
                    match id.as_str() {
                        "RND-KT-RANGE" => "range_draw",
                        "QUANTUM-MBEDTLS-RSA" | "SHORTKEY-DH-NODE" => "positional_size",
                        "WEAK-IV-CONST" => "initializer",
                        _ => "discrimination",
                    }
                }
            } else if import_alias.contains(&id.as_str()) {
                "import_alias"
            } else if call_argument.contains(&id.as_str()) {
                "call_argument"
            } else if argument_alias.contains(&id.as_str()) {
                "argument_alias"
            } else if initializer.contains(&id.as_str()) {
                "initializer"
            } else if secret_binding.contains(&id.as_str()) {
                "secret_binding"
            } else if propagation.contains(&id.as_str()) {
                match id.as_str() {
                    "SHORTKEY-JCA-RECEIVER"
                    | "SHORTKEY-JCA-RECEIVER-DSA"
                    | "SHORTKEY-JCA-RECEIVER-DH"
                    | "SHORTKEY-JCA-EC-RECEIVER"
                    | "QUANTUM-JCA-KEYSIZE"
                    | "QUANTUM-JCA-KEYSIZE-DSA"
                    | "QUANTUM-JCA-KEYSIZE-DH" => "receiver_size",
                    "QUANTUM-PY-RSA-SIGN" => "receiver_factory",
                    "SHORTKEY-ASYM" => "param_size",
                    "SHORTKEY-MBEDTLS-RSA" | "SHORTKEY-MBEDTLS-RSA-RGS" => "positional_size",
                    _ => "getter",
                }
            } else {
                panic!("rule {id} opted into the tree unexpectedly ({analysis})");
            };
            assert_eq!(*analysis, expected, "rule {id} opts into {expected}");
        }
        for id in discrimination
            .iter()
            .chain(import_alias.iter())
            .chain(call_argument.iter())
            .chain(argument_alias.iter())
            .chain(initializer.iter())
            .chain(propagation.iter())
        {
            assert!(seen.contains_key(*id), "rule {id} lost its tree block");
        }
    }

    /// A malformed analysis name or an unknown suppressed context
    /// fails at load time, never at scan time.
    #[test]
    fn a_bad_tree_block_fails_to_load() {
        let bad_name: Rule = toml::from_str(&rule_toml("[tree]\nanalysis = \"telepathy\"\n"))
            .expect("the TOML itself parses; the name is rejected by validation");
        assert!(matches!(
            validate_tree(&bad_name),
            Err(RuleError::BadTreeAnalysis { .. })
        ));
        let bad_context: Rule = toml::from_str(&rule_toml(
            "[tree]\nanalysis = \"discrimination\"\nsuppress_in = [\"prose\"]\n",
        ))
        .expect("the TOML itself parses; the context is rejected by validation");
        assert!(matches!(
            validate_tree(&bad_context),
            Err(RuleError::UnknownTreeContext { .. })
        ));
        // An import_alias rule without its resolved pattern and a
        // positional_size rule without its size table never load.
        let no_pattern: Rule = toml::from_str(&rule_toml("[tree]\nanalysis = \"import_alias\"\n"))
            .expect("the TOML itself parses; the missing data is rejected");
        assert!(matches!(
            validate_tree(&no_pattern),
            Err(RuleError::MissingTreeData { .. })
        ));
        let no_size: Rule = toml::from_str(&rule_toml(
            "[tree]\nanalysis = \"positional_size\"\n\n[tree.size_argument]\nfunctions = [\"f\"]\nindex = 2\nsizes = []\n",
        ))
        .expect("the TOML itself parses; the empty size list is rejected");
        assert!(matches!(
            validate_tree(&no_size),
            Err(RuleError::MissingTreeData { .. })
        ));
        let bad_pattern: Rule = toml::from_str(&rule_toml(
            "[tree]\nanalysis = \"import_alias\"\nresolved_pattern = \"(unclosed\"\n",
        ))
        .expect("the TOML itself parses; the pattern is rejected");
        assert!(matches!(
            validate_tree(&bad_pattern),
            Err(RuleError::BadResolvedPattern { .. })
        ));
    }

    /// Clauses of every branch of a pattern, for comparison: one
    /// (branch, clause) entry, literals sorted and printable.
    fn branches_of(pattern: &str) -> Vec<Vec<Vec<String>>> {
        required_clauses(pattern)
            .into_iter()
            .map(|branch| {
                branch
                    .into_iter()
                    .map(|mut clause| {
                        clause.sort();
                        clause
                            .iter()
                            .map(|literal| String::from_utf8_lossy(literal).into_owned())
                            .collect()
                    })
                    .collect()
            })
            .collect()
    }

    /// Clauses of a pattern that walks to a single branch.
    fn clauses_of(pattern: &str) -> Vec<Vec<String>> {
        let branches = branches_of(pattern);
        assert_eq!(branches.len(), 1, "the pattern walks to one branch");
        branches.into_iter().next().unwrap()
    }

    /// A URL or the word `key` opens the line pass of a file for the
    /// token rules, never the parser.
    #[cfg(feature = "tree")]
    #[test]
    fn line_only_rules_never_open_the_parser() {
        let engine = Engine::from_embedded().expect("the engine builds");
        for text in ["u = \"https://docs.invalid/a\"\n", "c = {\"auth\": mode}\n"] {
            let (line_gate, parse_gate, _) = engine.gates("py", text);
            assert!(line_gate && !parse_gate, "{text}");
        }
    }

    /// The extractor keeps only mandatory clauses: optional groups
    /// and quantifiers with a zero minimum demand nothing, and the
    /// clauses of a concatenation all hold at once. Literals fold to
    /// ASCII lowercase, so the case variants of one literal collapse
    /// into it while its non-ASCII fold variants stay.
    #[test]
    fn extractor_keeps_only_mandatory_literals() {
        // `md` and `5` are mandatory; `(?:\b|_)`, `(?:hex)?` and
        // `\s*` are not. The single-byte clauses (`_`, `5`, `(`) are
        // pruned, and the `\b` alternative of the leading group
        // subsumes its `_` alternative.
        assert_eq!(
            clauses_of(r"(?i)(?:\b|_)md[-_]?5(?:hex)?\s*\("),
            vec![vec!["md"]]
        );
        // Every element of the concatenation is mandatory, so the
        // clauses of the runs all hold at once.
        assert_eq!(clauses_of(r"ab(?:bc|cd)?de"), vec![vec!["ab"], vec!["de"]]);
        // A class too large to list and nothing else mandatory: no
        // usable clause, the rule always passes the prefilter.
        let branches = required_clauses(r"[A-Za-z0-9+/=._-]{16,}");
        assert!(branches.iter().all(Branch::is_empty));
    }

    /// The branches of a mandatory alternation multiply: a match
    /// takes one alternative of each group, so every combination of
    /// one branch per group is a necessary conjunction. This is the
    /// property that keeps a filler file out: a file must satisfy a
    /// whole branch, not one literal of any.
    #[test]
    fn mandatory_alternatives_conjoin_across_groups() {
        let branches = branches_of(r"(?i)\b(?:512|768)\s*-?\s*bits?\b[^\n]{0,40}\b(?:rsa|dsa)\b");
        assert_eq!(
            branches,
            vec![
                vec![vec!["512"], vec!["bit"], vec!["rsa", "r\u{17f}a"]],
                vec![vec!["512"], vec!["bit"], vec!["dsa", "d\u{17f}a"]],
                vec![vec!["768"], vec!["bit"], vec!["rsa", "r\u{17f}a"]],
                vec![vec!["768"], vec!["bit"], vec!["dsa", "d\u{17f}a"]],
            ]
        );
    }

    /// A top-level alternation keeps one branch per alternative: a
    /// match takes exactly one of them, so the literals of one
    /// alternative never open the gate of another - even when the
    /// parser has factored a common prefix and the top level of the
    /// HIR is no longer an alternation.
    #[test]
    fn alternation_keeps_one_branch_per_alternative() {
        let branches = branches_of(r"\bmd5::|\bmd5sum");
        assert_eq!(branches.len(), 2);
        assert!(branches[0].iter().any(|c| c == &vec!["md5::".to_string()]));
        assert!(branches[1].iter().any(|c| c == &vec!["md5sum".to_string()]));
        // Nine case-insensitive alternatives stay nine whole-word
        // branches: folding the case variants keeps them under the
        // literal cap, so nothing truncates to a common prefix.
        let branches =
            branches_of(r"(?i)\b(?:alpha|bravo|charlie|delta|echo|foxtrot|golf|hotel|india)\b");
        assert_eq!(branches.len(), 9);
        assert!(
            branches[2]
                .iter()
                .any(|c| c == &vec!["charlie".to_string()])
        );
        assert!(
            branches[5]
                .iter()
                .any(|c| c == &vec!["foxtrot".to_string()])
        );
    }

    /// Case-insensitive classes arrive expanded to every byte string
    /// the regex matches, including the Unicode simple-fold variants
    /// that reach outside ASCII (`(?i)s` also matches U+017F).
    /// Folding to ASCII lowercase collapses the ASCII variants of
    /// one literal and keeps the non-ASCII ones, so the automaton
    /// matches raw text without any folding of its own.
    #[test]
    fn extractor_folds_case_variants() {
        let clauses = clauses_of(r"(?i)\bsecrets?\b");
        assert_eq!(clauses, vec![vec!["secret", "\u{17f}ecret"]]);
    }

    /// A concatenation cross-multiplies adjacent single-character
    /// elements into one longer clause, and crosses the branch sets
    /// of its other elements. The parser factors the common prefix
    /// of the alternation, so the group contributes the `rand` run
    /// clause crossed with the `(?:om|int)` branches, on top of the
    /// `random.` run; the single-byte `(` clause is pruned. Every
    /// branch carries its clauses in one canonical order.
    #[test]
    fn concatenation_crosses_runs_and_branches() {
        let branches = branches_of(r"(?i)\brandom\.(random|randint)\s*\(");
        assert_eq!(
            branches,
            vec![
                vec![vec!["om"], vec!["rand"], vec!["random."]],
                vec![vec!["int"], vec!["rand"], vec!["random."]],
            ]
        );
    }

    /// The secret-binding gate: the strong names a human-readable
    /// secret may hang on, the structural names it may not, and the
    /// value shapes that are material and the ones that are
    /// references, placeholders or prose. Every case names a shape
    /// the corpora measured, not a line of them.
    #[test]
    fn the_secret_binding_gate_decides_names_and_values() {
        let rule = load_rules()
            .expect("embedded rules load")
            .into_iter()
            .find(|rule| rule.id == "SECRET-NAME-BINDING")
            .expect("the secret-binding rule is embedded");
        let spec = rule
            .tree
            .as_ref()
            .and_then(|tree| tree.secret_binding.as_ref())
            .expect("the rule declares its secret-binding fact");
        // A strong name: the token split carries the decision.
        for name in [
            "SESSION_SECRET",
            "VaultApiKey",
            "hmacKey",
            "http_token",
            "SIGNER_KEY_BYTES",
            "gateway_pem",
            "signingSalt",
            "MASTER_LICENSE_KEY",
        ] {
            assert!(spec.is_strong_name(name), "{name} is a secret name");
        }
        // An identifier reference, a lookup or a structural name.
        for name in [
            "API_KEY_ID",
            "public_key_path",
            "token_url",
            "password_field",
            "SECRET_KEY_ENV",
            "hotkey",
            "session_key",
            "KEY_NAME",
            "SECRET_TYPE",
            "ANNOTATION_KEY",
            "CACHE_KEY",
        ] {
            assert!(!spec.is_strong_name(name), "{name} is not a secret name");
        }
        // A qualified name keeps its finding where the whole name
        // would not: the weak list matches the full token sequence.
        assert!(spec.is_strong_name("LOCAL_CACHE_KEY"));
        // A human-readable secret is material: the gate is blind to
        // entropy by design.
        for value in [
            "portal-session-secret-2018",
            "deskey!!",
            "V4ultK3y",
            "vault_live_83ba1f7d",
            "salt-string-v1",
        ] {
            assert!(
                spec.accepts_value(value, "signing_key"),
                "{value} is secret material"
            );
        }
        // A placeholder, a lookup key, a reference or prose is not.
        for value in [
            "changeme",
            "your-key-here",
            "SESSION_ENC_KEY",
            "ANALYTICS_API_TOKEN",
            "https://api.internal.example/v1",
            "./keys/server.key",
            "Bearer ${token}",
            "controller-revision-hash",
            "account.api.key",
            "django.contrib.auth.tokens",
            "The quick brown fox jumps over the lazy dog.",
            "[A-Za-z0-9]",
            "ALTER USER %(user)s",
            "X-Api-Key",
        ] {
            assert!(
                !spec.accepts_value(value, "session_key"),
                "{value} is not secret material"
            );
        }
        // A word chain is material only in a password-named slot,
        // and a value that echoes its own binding is a lookup key.
        // (A versioned word chain in a structural whole name - the
        // cache slot - is rejected by the weak-name list, asserted
        // above.)
        assert!(spec.accepts_value("pdf-signer-vault-passphrase", "SIGNING_PASSWORD"));
        assert!(!spec.accepts_value("set-password", "reset_url_token"));
        assert!(!spec.accepts_value("password_changed", "password_changed"));
        assert!(spec.accepts_value("local-cache-key!", "LOCAL_CACHE_KEY"));
    }

    /// Every embedded rule must be prefilterable: at least one of
    /// its branches must hold a mandatory-literal clause, so the
    /// prefilter can reject a text no rule can match. A rule whose
    /// extraction came out empty would silently disable the
    /// prefilter for its whole bucket - this pins that it cannot
    /// regress unnoticed.
    #[test]
    fn every_embedded_rule_holds_a_mandatory_literal() {
        let rules = load_rules().expect("embedded rules load");
        for rule in &rules {
            // The synthetic-only analyses never sit in a scan bucket:
            // the prefilter cannot dismiss their text (the tree pass
            // synthesizes it), so the mandatory-literal invariant
            // does not apply to them.
            let synthetic_only = rule
                .tree
                .as_ref()
                .is_some_and(|tree| SYNTHETIC_TREE_ANALYSES.contains(&tree.analysis.as_str()));
            if synthetic_only {
                continue;
            }
            let prefilterable = required_clauses(&rule.pattern)
                .iter()
                .any(|branch| !branch.is_empty());
            assert!(
                prefilterable,
                "rule {} extracts no mandatory literal: {}",
                rule.id, rule.pattern
            );
        }
    }

    /// The whole-file prefilter must stay a superset of the per-line
    /// pass for the two shapes that could break it: a CRLF file,
    /// where a per-line scan sees lines without their `\r`, and a
    /// pattern anchored with `^`, which only matches at a line start
    /// when the file set runs in multi-line CRLF mode.
    #[test]
    fn crlf_files_with_anchored_patterns_pass_the_prefilter() {
        let engine = Engine::new(
            vec![anchored_rule(r"^import hashlib", &["py"])],
            Profile::Default,
        )
        .expect("the engine builds");
        // The anchored pattern matches line 2 of a CRLF file: the
        // prefilter must keep the file, and the per-line pass must
        // still detect on the standalone line.
        let crlf = "print(1)\r\nimport hashlib\r\nprint(2)\r\n";
        assert!(
            engine.may_match("py", crlf),
            "a CRLF file with a matching line passes the prefilter"
        );
        assert_eq!(
            engine.scan_line("py", "import hashlib").len(),
            1,
            "the per-line pass detects the anchored pattern"
        );
        // Same file in LF: the prefilter still keeps it.
        let lf = "print(1)\nimport hashlib\nprint(2)\n";
        assert!(engine.may_match("py", lf));
        // A file with no matching line is filtered out.
        let clean = "print(1)\r\nprint(2)\r\n";
        assert!(
            !engine.may_match("py", clean),
            "a file no rule can match is filtered out"
        );
        // A matching file in another language bucket does not pass:
        // the rule is scoped to py.
        assert!(
            !engine.may_match("js", "import hashlib\n"),
            "a py-scoped rule does not pass the js prefilter"
        );
    }
}
