//! Algorithm-token semantic layer, prototype
//! (docs/arbitration-token-semantics.md). Behind the non-default
//! `token-proto` feature: nothing here runs in a default build.
//!
//! The regex rule table encodes, in every pattern, the product of an
//! API shape and an algorithm spelling (`MessageDigest.getInstance("SHA-1")`,
//! `getInstance("SHA1")`, `Mac.getInstance("HmacSHA1")`,
//! `createHmac('sha1')`, `Hmac::<Sha1>`), so coverage is APIs x
//! spellings and never closes. This module tests the other basis:
//! the syntax tree already says which bytes are code (the phase 2
//! discrimination), so the spelling can be read as a token - split on
//! camelCase and separators, normalized through one data table of
//! algorithm names - and the canonical algorithm alone decides the
//! finding, whatever API carried the token.
//!
//! The layer has three parts, all data-driven from
//! `crates/core/token_proto/algorithms.toml`:
//!
//! 1. Algorithm tokens: identifiers, type names, member names and
//!    string literals in code position, tokenized and matched whole
//!    against the spelling table; an ambiguous spelling (des, rsa, ecb)
//!    fires only with a crypto-context signal (a crypto token in the
//!    same identifier or call, or a crypto token anywhere in the file).
//! 2. Generic semantic facts: PRNG seeding (a seeding call or a
//!    non-crypto generator constructor with a literal or clock
//!    argument), key size (an integer literal at a key-generation
//!    call for a named algorithm, below or above the profile
//!    threshold), IV binding (an iv/nonce-named target bound to a
//!    literal, a constant, an alloc-like fill or a slice of a key).
//! 3. The literal prefilter of the layer itself, derived from the
//!    same table, so a file no spelling can reach is dismissed with
//!    one pass, like the rule prefilter.
//!
//! Configuration B of the arbitration is [`scan_root_b`]: the token
//! layer and the three facts over a whole root, plus the regex
//! engine restricted to its unstructured formats (provider-prefixed
//! tokens, PEM blocks, key literals - the `secret` rules), with the
//! same buckets, caps and walker the default scan uses.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

use aho_corasick::{AhoCorasick, AhoCorasickKind, StartKind};
use serde::Deserialize;
use tree_sitter::{Tree, TreeCursor};

use crate::rules::{Engine, LineMatch, Profile};
use crate::tree::{Grammar, discriminate};

/// The data table, embedded like the rule files and loaded once per
/// process.
const ALGORITHMS_TOML: &str = include_str!("../token_proto/algorithms.toml");

/// Parse timeout of the prototype walk, same order as the tree pass.
const PARSE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(2000);

/// Maximum share of `ERROR` nodes before the walk gives up, same
/// bound as the tree pass.
const MAX_ERROR_RATIO: f64 = 0.1;

/// Scanned file size cap, per the specification (section 6.3); the
/// prototype walk applies the same cap.
const MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;

/// Hidden directories the walk prunes, same list as the scan.
const SKIPPED_HIDDEN_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".bzr",
    ".venv",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".cache",
    ".gradle",
    ".idea",
    ".vscode",
    ".next",
    ".nuxt",
    ".terraform",
    ".direnv",
    ".yarn",
    ".pnpm-store",
    ".cargo",
];

/// One canonical algorithm of the table.
#[derive(Debug, Clone, Deserialize)]
pub struct AlgorithmSpec {
    /// The canonical name reported in the `algorithm` field.
    pub canonical: String,
    /// Prototype rule id: `TOK-<NAME>`.
    pub rule_id: String,
    /// The finding category the canonical algorithm yields.
    pub category: String,
    /// The finding severity.
    pub severity: String,
    /// Normalized single-token spellings (whole-token match only).
    pub spellings: Vec<String>,
    /// Normalized two-token spellings, space-joined ("sha 1").
    #[serde(default)]
    pub sequences: Vec<String>,
    /// Ambiguous spellings among `spellings`: they fire only with a
    /// crypto-context signal.
    #[serde(default)]
    pub ambiguous: Vec<String>,
    /// Crypto-context tokens: an ambiguous spelling occurring in the
    /// same identifier, the same call, or the same file as one of
    /// these fires.
    #[serde(default)]
    pub context_tokens: Vec<String>,
    /// The recommendation, replacement, CWE and referential carried by
    /// the finding, like a rule.
    pub recommendation: String,
    pub replacement: String,
    #[serde(default)]
    pub cwe: Option<String>,
    #[serde(default)]
    pub referential: Option<String>,
    /// The migration target for classical asymmetric algorithms.
    #[serde(default)]
    pub migration: Option<String>,
    /// The PQC state carried by the finding.
    #[serde(default)]
    pub pqc: Option<String>,
    /// Canonical algorithms this one masks on the same line: the
    /// hybrid entry absorbs its classical half.
    #[serde(default)]
    pub masks: Vec<String>,
    /// Token prefixes: crate names concatenate the parameter set
    /// (`sphincsshake256128ssimple`), so a whole prefix names the
    /// algorithm where no whole token does.
    #[serde(default)]
    pub prefixes: Vec<String>,
}

/// One seeding operation of the fact table: a call whose token set
/// names a seeding operation, with its excluded tokens.
#[derive(Debug, Clone, Deserialize)]
pub struct SeedCallSpec {
    /// Normalized tokens the call's token set must contain.
    pub all_of: Vec<String>,
    /// Tokens that disqualify the call.
    #[serde(default)]
    pub none_of: Vec<String>,
    /// True when the shape is a constructor (`new Random(n)`,
    /// `Random.new(n)`), where the integer argument is the seed.
    #[serde(default)]
    pub constructor: bool,
}

/// One key-generation marker set of the key-size fact.
#[derive(Debug, Clone, Deserialize)]
pub struct KeyOpSpec {
    /// Marker tokens: alongside a classical asymmetric algorithm
    /// token in the same call, a call is a key-generation site.
    pub markers: Vec<String>,
}

impl AlgorithmSpec {
    /// True when the spelling is one of the entry's ambiguous ones.
    fn is_ambiguous(&self, spelling: &str) -> bool {
        self.ambiguous.iter().any(|a| fold(a) == fold(spelling))
    }
}

/// The loaded table.
pub struct TokenTable {
    /// Single-token spellings -> spec index.
    words: HashMap<String, usize>,
    /// Two-token sequences ("sha 1") -> spec index.
    bigrams: HashMap<String, usize>,
    /// Token prefixes ("sphincs") -> spec index.
    prefixes: HashMap<String, usize>,
    /// The specs, indexed by the two maps.
    pub specs: Vec<AlgorithmSpec>,
    /// Seeding operations of the PRNG fact.
    pub seed_calls: Vec<SeedCallSpec>,
    /// Key-generation markers of the key-size fact.
    pub key_ops: Vec<String>,
    /// The folded prefilter literals.
    prefilter: OnceLock<AhoCorasick>,
}

impl TokenTable {
    /// Load and validate the embedded table. Validation doubles as
    /// error reporting for the data file, like the rule loader.
    pub fn load() -> Result<Self, String> {
        #[derive(Deserialize)]
        struct File {
            algorithm: Vec<AlgorithmSpec>,
            #[serde(default)]
            seed_call: Vec<SeedCallSpec>,
            #[serde(default)]
            key_op: Vec<KeyOpSpec>,
        }
        let parsed: File =
            toml::from_str(ALGORITHMS_TOML).map_err(|e| format!("token table: {e}"))?;
        let mut words: HashMap<String, usize> = HashMap::new();
        let mut bigrams: HashMap<String, usize> = HashMap::new();
        let mut prefixes: HashMap<String, usize> = HashMap::new();
        for (index, spec) in parsed.algorithm.iter().enumerate() {
            for spelling in &spec.spellings {
                let folded = fold(spelling);
                if folded.is_empty() || folded.contains(' ') {
                    return Err(format!(
                        "token table: {} holds invalid spelling {spelling:?}",
                        spec.canonical
                    ));
                }
                if words.insert(folded, index).is_some() {
                    return Err(format!(
                        "token table: spelling {spelling} is declared twice"
                    ));
                }
            }
            for sequence in &spec.sequences {
                let folded = fold(sequence);
                if folded.split(' ').count() != 2 {
                    return Err(format!(
                        "token table: sequence {sequence:?} is not two tokens"
                    ));
                }
                if bigrams.insert(folded, index).is_some() {
                    return Err(format!(
                        "token table: sequence {sequence} is declared twice"
                    ));
                }
            }
            for ambiguous in &spec.ambiguous {
                if !spec.spellings.iter().any(|s| fold(s) == fold(ambiguous)) {
                    return Err(format!(
                        "token table: {} declares ambiguous spelling {ambiguous} it does not spell",
                        spec.canonical
                    ));
                }
            }
            for prefix in &spec.prefixes {
                let folded = fold(prefix);
                if folded.is_empty() || prefixes.insert(folded, index).is_some() {
                    return Err(format!(
                        "token table: prefix {prefix} is empty or declared twice"
                    ));
                }
            }
            for masked in &spec.masks {
                if !parsed
                    .algorithm
                    .iter()
                    .any(|other| &other.canonical == masked)
                {
                    return Err(format!(
                        "token table: {} masks unknown canonical {masked}",
                        spec.canonical
                    ));
                }
            }
        }
        if parsed.seed_call.is_empty() {
            return Err("token table: no seeding operation declared".to_string());
        }
        let key_ops: Vec<String> = parsed
            .key_op
            .first()
            .map(|spec| spec.markers.clone())
            .ok_or_else(|| "token table: no key operation marker declared".to_string())?;
        Ok(Self {
            words,
            bigrams,
            prefixes,
            specs: parsed.algorithm,
            seed_calls: parsed.seed_call,
            key_ops: key_ops.iter().map(|t| fold(t)).collect(),
            prefilter: OnceLock::new(),
        })
    }

    /// The table's process-wide instance.
    pub fn shared() -> &'static Self {
        static TABLE: OnceLock<TokenTable> = OnceLock::new();
        TABLE.get_or_init(|| Self::load().expect("the embedded token table validates"))
    }

    /// The prefilter automaton over the table's own tokens, folded to
    /// lowercase, built once. A file containing none of the tokens as
    /// a substring cannot hold a token-layer finding: part 1 and the
    /// seeding fact read the same tokens. The literal set stays
    /// sound but lean: the exclusion tokens of a seeding entry gate
    /// nothing (their presence is the negative signal), the
    /// key-operation markers only matter beside an algorithm token
    /// (already gated), and the two-token sequences contribute their
    /// alphabetic token only (`de sede` gates on `sede`, not on the
    /// two-byte `de` that would match every `def`, and `kyber 768`
    /// gates on `kyber`, not on the random-number `768`).
    pub fn prefilter(&self) -> &AhoCorasick {
        self.prefilter.get_or_init(|| {
            let mut literals: Vec<String> = Vec::new();
            for key in self.words.keys() {
                literals.push(key.clone());
            }
            for key in self.bigrams.keys() {
                for token in key.split(' ') {
                    // A short pure-digit token (`768`, `160`) matches
                    // random numbers in ordinary code; the alphabetic
                    // token of the sequence gates, and a digit run
                    // gates only when it is long enough to be rare
                    // (`25519`).
                    let alphabetic = token.chars().any(|c| c.is_ascii_alphabetic());
                    if token.len() >= 3 && alphabetic || token.len() >= 5 {
                        literals.push(token.to_string());
                    }
                }
            }
            for key in self.prefixes.keys() {
                literals.push(key.clone());
            }
            for spec in &self.seed_calls {
                literals.extend(
                    spec.all_of
                        .iter()
                        .map(|t| fold(t))
                        .filter(|t| t != "new" && t.len() >= 3),
                );
            }
            // The IV fact reads its own tokens (an iv/nonce-named
            // target, the mode names of the cipher-call form), which
            // no algorithm spelling gates.
            literals.extend(["iv", "nonce", "gcm", "cfb", "ofb"].map(String::from));
            literals.retain(|literal| literal.len() >= 2);
            let mut builder = AhoCorasick::builder();
            builder.ascii_case_insensitive(true);
            builder.kind(Some(AhoCorasickKind::DFA));
            builder.start_kind(StartKind::Unanchored);
            builder
                .build(&literals)
                .expect("the token table's literal set is bounded")
        })
    }

    /// True when the text contains one of the table's prefilter
    /// literals: an over-approximating gate, like the rule prefilter.
    pub fn may_match(&self, text: &str) -> bool {
        self.prefilter().is_match(text)
    }

    /// The specs a token stream matches, with the spans consumed.
    /// Single tokens match whole; a two-token sequence consumes both
    /// tokens and wins over the single-token match of either. The
    /// result holds (spec index, matched spelling) per match.
    fn match_tokens(&self, tokens: &[String]) -> Vec<(usize, String)> {
        let mut out = Vec::new();
        let mut index = 0;
        while index < tokens.len() {
            if index + 1 < tokens.len() {
                let joined = format!("{} {}", tokens[index], tokens[index + 1]);
                if let Some(&spec) = self.bigrams.get(&joined) {
                    out.push((spec, joined));
                    index += 2;
                    continue;
                }
            }
            if let Some(&spec) = self.words.get(tokens[index].as_str()) {
                out.push((spec, tokens[index].clone()));
                index += 1;
                continue;
            }
            if let Some((_, &spec)) = self
                .prefixes
                .iter()
                .find(|(prefix, _)| tokens[index].starts_with(prefix.as_str()))
            {
                out.push((spec, tokens[index].clone()));
                index += 1;
                continue;
            }
            index += 1;
        }
        out
    }
}

/// Fold a spelling or token: ASCII lowercase, trimmed.
fn fold(text: &str) -> String {
    text.trim().to_ascii_lowercase()
}

/// Split a raw identifier or string into normalized tokens: camelCase
/// humps, digit runs stay attached to their letter run (`sha1`,
/// `sha256`, `rs256`), and `_`, `::`, `.`, `-`, `/`, `:` and spaces
/// separate. `HmacSHA1` -> [hmac, sha1]; `SHA1CryptoServiceProvider`
/// -> [sha1, crypto, service, provider]; `SigningMethodRS256` ->
/// [signing, method, rs256]; `seed_from_u64` -> [seed, from, u64].
pub fn tokenize(raw: &str) -> Vec<String> {
    let chars: Vec<char> = raw.chars().collect();
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    for (index, ch) in chars.iter().copied().enumerate() {
        if ch.is_ascii_alphabetic() {
            if ch.is_ascii_uppercase() && !current.is_empty() {
                let last = current.chars().last().expect("checked non-empty");
                let next = chars.get(index + 1).copied().unwrap_or(' ');
                // A hump boundary (lowercase or digit before an
                // uppercase), or an acronym boundary (uppercase
                // before an uppercase that continues in lowercase:
                // DESede, RSASign).
                if last.is_ascii_lowercase()
                    || last.is_ascii_digit()
                    || (last.is_ascii_uppercase() && next.is_ascii_lowercase())
                {
                    tokens.push(fold(&current));
                    current.clear();
                }
            }
            current.push(ch);
        } else if ch.is_ascii_digit() {
            current.push(ch);
        } else if !current.is_empty() {
            tokens.push(fold(&current));
            current.clear();
        }
    }
    if !current.is_empty() {
        tokens.push(fold(&current));
    }
    tokens
}

// -------------------------------------------------------------------
// Per-grammar node kinds of the walk.

/// The per-grammar node-kind sets of the walk: which node kinds are
/// identifiers, strings, calls and assignments in each grammar. The
/// kinds are frozen by the pinned grammar versions; the tests walk
/// samples of every grammar and pin the shapes, so a grammar bump
/// that renames a kind fails a test, not a silent miss.
struct KindSets {
    identifiers: &'static [&'static str],
    strings: &'static [&'static str],
    calls: &'static [&'static str],
    assignments: &'static [&'static str],
}

fn kind_sets(grammar: Grammar) -> KindSets {
    match grammar {
        Grammar::Python => KindSets {
            identifiers: &["identifier", "type_identifier"],
            strings: &["string"],
            calls: &["call"],
            assignments: &["assignment"],
        },
        Grammar::Javascript | Grammar::Typescript => KindSets {
            identifiers: &[
                "identifier",
                "property_identifier",
                "shorthand_property_identifier",
                "type_identifier",
            ],
            strings: &["string", "template_string", "raw_string_literal"],
            calls: &["call_expression", "new_expression"],
            assignments: &[
                "variable_declarator",
                "assignment_expression",
                "public_field_definition",
            ],
        },
        Grammar::Java => KindSets {
            identifiers: &["identifier", "type_identifier"],
            strings: &["string_literal"],
            calls: &[
                "method_invocation",
                "object_creation_expression",
                "explicit_constructor_invocation",
            ],
            assignments: &[
                "assignment_expression",
                "variable_declarator",
                "field_declaration",
                "local_variable_declaration",
                "const_declaration",
            ],
        },
        Grammar::Kotlin => KindSets {
            identifiers: &["identifier"],
            strings: &["string_literal"],
            calls: &["call_expression", "constructor_invocation"],
            assignments: &["property_declaration", "assignment"],
        },
        Grammar::Go => KindSets {
            identifiers: &["identifier", "field_identifier", "type_identifier"],
            strings: &["interpreted_string_literal", "raw_string_literal"],
            calls: &["call_expression"],
            assignments: &[
                "assignment_statement",
                "short_var_declaration",
                "var_spec",
                "const_spec",
            ],
        },
        Grammar::Rust => KindSets {
            identifiers: &["identifier", "field_identifier", "type_identifier"],
            strings: &["string_literal", "raw_string_literal"],
            calls: &["call_expression"],
            assignments: &[
                "let_declaration",
                "assignment_expression",
                "const_item",
                "static_item",
            ],
        },
        Grammar::CSharp => KindSets {
            identifiers: &["identifier", "identifier_token", "name_token"],
            strings: &[
                "string_literal",
                "raw_string_literal",
                "interpolated_string_literal_expression",
                "interpolated_string_literal_token",
            ],
            calls: &["invocation_expression", "object_creation_expression"],
            assignments: &[
                "assignment_expression",
                "variable_declarator",
                "local_declaration_statement",
                "field_declaration",
                "event_field_declaration",
            ],
        },
        Grammar::C | Grammar::Cpp => KindSets {
            identifiers: &["identifier", "field_identifier", "type_identifier"],
            strings: &["string_literal", "raw_string_literal"],
            calls: &["call_expression"],
            assignments: &["init_declarator", "assignment_expression", "declaration"],
        },
        Grammar::Php => KindSets {
            identifiers: &["name"],
            strings: &["string", "encapsed_string"],
            calls: &[
                "function_call_expression",
                "object_creation_expression",
                "member_call_expression",
                "scoped_call_expression",
            ],
            assignments: &["assignment_expression", "const_declaration"],
        },
        Grammar::Ruby => KindSets {
            identifiers: &["identifier", "constant", "method", "field_identifier"],
            strings: &["string", "string_content"],
            calls: &["call", "method_call"],
            assignments: &["assignment"],
        },
    }
}

// -------------------------------------------------------------------
// The walk: facts collected from one parse.

/// One call fact: the node's span, the callee text (from the node
/// start to the first parenthesis) and the arguments text (from the
/// first parenthesis to the node end).
struct CallFact {
    span: Range<usize>,
    callee: String,
    /// The offset of the first parenthesis within the call's text.
    open: usize,
    args: String,
    /// The callee's tokens plus the tokens of the code-position
    /// identifiers and strings inside the call: what the seeding and
    /// key-size facts and the ambiguous-spelling signal read.
    tokens: Vec<String>,
}

/// One assignment fact: the node's span and its whole text.
struct AssignFact {
    span: Range<usize>,
    text: String,
}

/// One token occurrence: the span, its tokens, and the index of the
/// enclosing call fact (None at file scope).
struct TokenSpan {
    span: Range<usize>,
    tokens: Vec<String>,
    call: Option<usize>,
}

impl FileFacts {
    /// The empty fact set, for value predicates that resolve
    /// constants through the caller's map instead.
    fn empty() -> Self {
        Self {
            calls: Vec::new(),
            assigns: Vec::new(),
            tokens: Vec::new(),
            all_tokens: HashSet::new(),
        }
    }
}

/// The raw facts of one parse.
struct FileFacts {
    calls: Vec<CallFact>,
    assigns: Vec<AssignFact>,
    tokens: Vec<TokenSpan>,
    /// Every code-position token of the file, for the file-level
    /// crypto-context signal.
    all_tokens: HashSet<String>,
}

/// Walk the parse tree and collect the facts. The call context
/// tracks the innermost enclosing call of every token: the
/// ambiguous-spelling signal and the string contribution to call
/// token sets read it.
fn walk(
    grammar: Grammar,
    tree: &Tree,
    text: &str,
    discrimination: &discriminate::Discrimination,
) -> FileFacts {
    let kinds = kind_sets(grammar);
    let mut cursor = tree.root_node().walk();
    let mut facts = FileFacts {
        calls: Vec::new(),
        assigns: Vec::new(),
        tokens: Vec::new(),
        all_tokens: HashSet::new(),
    };
    // The stack of enclosing call facts: (span of the call, index).
    let mut call_stack: Vec<(Range<usize>, usize)> = Vec::new();
    loop {
        let node = cursor.node();
        let span = Range {
            start: node.start_byte(),
            end: node.end_byte(),
        };
        let raw = text.get(span.start..span.end).unwrap_or("");
        let enclosing = call_stack.last().map(|(_, index)| *index);
        if kinds.calls.contains(&node.kind()) {
            // The callee is the node text up to the first parenthesis;
            // the arguments are the rest, without the outer parens.
            if let Some(open) = raw.find('(') {
                let args_raw = raw[open + 1..].trim();
                let args = args_raw.strip_suffix(')').unwrap_or(args_raw);
                let callee = raw[..open].trim().to_string();
                let fact = CallFact {
                    span: span.clone(),
                    tokens: tokenize(&callee),
                    open,
                    callee,
                    args: args.to_string(),
                };
                facts.calls.push(fact);
                call_stack.push((span, facts.calls.len() - 1));
            }
        } else if kinds.assignments.contains(&node.kind()) {
            facts.assigns.push(AssignFact {
                span: span.clone(),
                text: raw.to_string(),
            });
        } else if kinds.identifiers.contains(&node.kind()) {
            let tokens = tokenize(raw);
            if !tokens.is_empty() {
                facts.all_tokens.extend(tokens.iter().cloned());
                if let Some(index) = enclosing {
                    facts.calls[index].tokens.extend(tokens.iter().cloned());
                }
                facts.tokens.push(TokenSpan {
                    span,
                    tokens,
                    call: enclosing,
                });
            }
        } else if kinds.strings.contains(&node.kind()) {
            // Only code-position strings count: a prose string (a log
            // or print argument, a standalone message) is the phase 2
            // discrimination's business, reused here.
            let context = discrimination.context(span.clone());
            if matches!(
                context,
                discriminate::Context::Code | discriminate::Context::KeptString
            ) {
                let stripped = strip_quotes(raw);
                let tokens = tokenize(&stripped);
                if !tokens.is_empty() {
                    facts.all_tokens.extend(tokens.iter().cloned());
                    if let Some(index) = enclosing {
                        facts.calls[index].tokens.extend(tokens.iter().cloned());
                    }
                    facts.tokens.push(TokenSpan {
                        span,
                        tokens,
                        call: enclosing,
                    });
                }
            }
        }
        // Descend, then move right, unwinding the call stack.
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return facts;
            }
            // The cursor now sits on the parent: every call on the
            // stack that does not contain the parent is done (the
            // parent is the call itself, or outside it). Containment
            // is inclusive: a call and its callee share the start
            // byte, so a strict test would pop the call before its
            // arguments are walked.
            let parent = cursor.node();
            while let Some((top, _)) = call_stack.last() {
                let contains = top.start <= parent.start_byte() && parent.end_byte() <= top.end;
                let is_self = top.start == parent.start_byte() && parent.end_byte() == top.end;
                if contains && !is_self {
                    break;
                }
                call_stack.pop();
            }
        }
    }
}

/// Strip the quotes of a string literal's raw text: single or double
/// quotes, backticks, and Python's `b"..."`-style prefixes.
fn strip_quotes(raw: &str) -> String {
    let trimmed = raw.trim();
    let mut body = trimmed;
    // A byte or raw prefix (b, r, f, u, rb...) before the quote.
    while body.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && body
            .chars()
            .nth(1)
            .is_some_and(|c| c == '"' || c == '\'' || c == '`')
    {
        body = &body[1..];
    }
    let open = ['"', '\'', '`'];
    if body.starts_with(open) {
        let quote = body.chars().next().expect("checked non-empty");
        let inner = &body[1..];
        if let Some(end) = inner.rfind(quote) {
            return inner[..end].to_string();
        }
        return inner.to_string();
    }
    body.to_string()
}

/// The 0-based line index of a byte offset.
fn line_index(starts: &[usize], offset: usize) -> usize {
    starts
        .binary_search_by(|start| start.cmp(&offset))
        .unwrap_or_else(|index| index.saturating_sub(1))
}

/// The byte offset of every line of the text.
fn line_starts(text: &str) -> Vec<usize> {
    let mut starts = Vec::with_capacity(64);
    let mut position = 0;
    for line in text.split('\n') {
        starts.push(position);
        position += line.len() + 1;
    }
    starts
}

/// One finding of the token layer.
#[derive(Debug, Clone)]
pub struct TokenFinding {
    pub file: String,
    pub line: u32,
    pub column: u32,
    pub rule_id: String,
    pub category: String,
    pub algorithm: String,
    pub severity: String,
    pub recommendation: String,
    pub replacement: String,
    pub cwe: Option<String>,
    pub referential: Option<String>,
    pub migration: Option<String>,
    pub pqc: String,
    pub excerpt: String,
}

impl TokenFinding {
    /// The field shape of the prototype: (line, category) is what the
    /// arbitration's recall measurement matches on.
    pub fn slot(&self) -> (String, u32, String) {
        (self.file.clone(), self.line, self.category.clone())
    }
}

/// The finding anchor: the excerpt is the matched span's text, like
/// the engine's evidence excerpt.
fn excerpt_of(text: &str, span: Range<usize>) -> String {
    text.get(span.start..span.end)
        .unwrap_or("")
        .chars()
        .take(80)
        .collect()
}

/// Analyze one parsed file: the token layer and the three facts,
/// over the file's facts. Findings deduplicate to one per line per
/// canonical algorithm (part 1) and one per line per fact rule; a
/// fact finding takes precedence over a token finding of the same
/// category on the same line, and a PQC entry masks the canonicals
/// it names on the lines it fires on.
fn analyze_findings(
    facts: &FileFacts,
    text: &str,
    starts: &[usize],
    table: &TokenTable,
    relative: &str,
) -> Vec<TokenFinding> {
    let mut out: Vec<TokenFinding> = Vec::new();
    let mut seen: HashSet<(u32, String)> = HashSet::new();
    let mut masked: Vec<(u32, String)> = Vec::new();
    let push = |out: &mut Vec<TokenFinding>,
                seen: &mut HashSet<(u32, String)>,
                line: u32,
                key: &str,
                spec_index: Option<usize>,
                rule_id: &str,
                category: &str,
                algorithm: &str,
                severity: &str,
                span: Range<usize>| {
        let key_pair = (line, key.to_string());
        if !seen.insert(key_pair) {
            return;
        }
        let spec = spec_index.map(|index| &table.specs[index]);
        let recommendation = spec.map(|s| s.recommendation.clone()).unwrap_or_default();
        let replacement = spec.map(|s| s.replacement.clone()).unwrap_or_default();
        let cwe = spec.and_then(|s| s.cwe.clone());
        let referential = spec.and_then(|s| s.referential.clone());
        let migration = spec.and_then(|s| s.migration.clone());
        let pqc = spec
            .and_then(|s| s.pqc.clone())
            .unwrap_or_else(|| "n/a".to_string());
        out.push(TokenFinding {
            file: relative.to_string(),
            line,
            column: column_of(text, starts, span.start),
            rule_id: rule_id.to_string(),
            category: category.to_string(),
            algorithm: algorithm.to_string(),
            severity: severity.to_string(),
            recommendation,
            replacement,
            cwe,
            referential,
            migration,
            pqc,
            excerpt: excerpt_of(text, span),
        });
    };

    // ---- Part 1: the algorithm tokens.
    for token_span in &facts.tokens {
        for (spec_index, spelling) in table.match_tokens(&token_span.tokens) {
            let spec = &table.specs[spec_index];
            let line = line_index(starts, token_span.span.start) as u32 + 1;
            // The mask: a hybrid entry absorbs its classical half.
            if masked.contains(&(line, spec.canonical.clone())) {
                continue;
            }
            // Ambiguous spellings need a crypto-context signal: a
            // context token in the same identifier, in the enclosing
            // call's token set, or anywhere in the file.
            if spec.is_ambiguous(&spelling) {
                let context: Vec<String> = spec.context_tokens.iter().map(|t| fold(t)).collect();
                let node_signal = token_span.tokens.iter().any(|t| context.contains(t));
                let call_signal = token_span
                    .call
                    .and_then(|index| facts.calls.get(index))
                    .map(|call| call.tokens.iter().any(|t| context.contains(t)))
                    .unwrap_or(false);
                if !node_signal && !call_signal {
                    continue;
                }
            }
            push(
                &mut out,
                &mut seen,
                line,
                &spec.canonical,
                Some(spec_index),
                &spec.rule_id,
                &spec.category,
                &spec.canonical,
                &spec.severity,
                token_span.span.clone(),
            );
            // Register the masks this entry carries.
            for masked_name in &spec.masks {
                masked.push((line, masked_name.clone()));
            }
        }
    }

    // ---- The facts.
    let mut fact_slots: Vec<(u32, String)> = Vec::new();
    let mut fact_findings: Vec<TokenFinding> = Vec::new();

    // (a) PRNG seeding.
    for call in &facts.calls {
        if let Some(kind) = seed_kind(call, table)
            && seed_argument(&call.args)
        {
            {
                let key = format!("TOK-SEED:{kind}");
                let line_number = line_index(starts, call.span.start) as u32 + 1;
                if seen.insert((line_number, key.clone())) {
                    fact_slots.push((line_number, "insecure-randomness".to_string()));
                    fact_findings.push(TokenFinding {
                        file: relative.to_string(),
                        line: line_number,
                        column: column_of(text, starts, call.span.start),
                        rule_id: "TOK-SEED".to_string(),
                        category: "insecure-randomness".to_string(),
                        algorithm: kind.to_string(),
                        severity: "medium".to_string(),
                        recommendation: "A PRNG seeded with a fixed or clock-derived value is predictable; use the platform's cryptographic generator.".to_string(),
                        replacement: "CSPRNG".to_string(),
                        cwe: Some("CWE-338".to_string()),
                        referential: Some("NIST".to_string()),
                        migration: None,
                        pqc: "n/a".to_string(),
                        excerpt: excerpt_of(text, call.span.clone()),
                    });
                }
            }
        }
    }

    // (b) Key size.
    let bindings = declaration_bindings(facts);
    for call in &facts.calls {
        if let Some((algorithm, size, size_span)) =
            keygen_size(call, &call.tokens, table, &bindings)
        {
            let line = line_index(
                starts,
                size_span.map(|s| s.start).unwrap_or(call.span.start),
            ) as u32
                + 1;
            let short = key_short(&algorithm, size);
            let (category, severity, rule) = if short {
                ("short-key", "high", "TOK-KEYSIZE")
            } else {
                ("quantum-risk", "info", "TOK-KEYSIZE")
            };
            let key = format!("{rule}:{algorithm}:{size}");
            if seen.insert((line, key)) {
                fact_slots.push((line, category.to_string()));
                let spec = table
                    .specs
                    .iter()
                    .find(|spec| spec.canonical == algorithm && spec.category == "quantum-risk");
                fact_findings.push(TokenFinding {
                    file: relative.to_string(),
                    line,
                    column: column_of(text, starts, call.span.start),
                    rule_id: rule.to_string(),
                    category: category.to_string(),
                    algorithm: if short {
                        format!("{algorithm} short key")
                    } else {
                        algorithm.clone()
                    },
                    severity: severity.to_string(),
                    recommendation: if short {
                        format!("The key is {size} bits, below the security threshold; use at least the standard size for {algorithm}.")
                    } else {
                        spec.map(|s| s.recommendation.clone())
                            .unwrap_or_else(|| format!("{algorithm} is breakable by a quantum computer; plan the migration."))
                    },
                    replacement: spec
                        .map(|s| s.replacement.clone())
                        .unwrap_or_else(|| "ML-KEM / ML-DSA".to_string()),
                    cwe: Some("CWE-326".to_string()),
                    referential: Some("NIST".to_string()),
                    migration: spec.and_then(|s| s.migration.clone()),
                    pqc: if short {
                        "n/a".to_string()
                    } else {
                        "vulnerable".to_string()
                    },
                    excerpt: excerpt_of(text, call.span.clone()),
                });
            }
        }
    }

    // (c) IV binding: the assignment targets (an iv/nonce-named
    // variable bound to a fixed value), then the call arguments (an
    // iv/nonce keyword argument bound to a literal, an IV-named call
    // receiving a fixed value, and a literal or constant argument in
    // a mode-named cipher call).
    let mut iv_lines: Vec<(u32, Range<usize>)> = Vec::new();
    for assign in &facts.assigns {
        if iv_binding(assign, facts).is_some() {
            iv_lines.push((
                line_index(starts, assign.span.start) as u32 + 1,
                assign.span.clone(),
            ));
        }
    }
    let weak_consts = weak_constants(facts);
    for call in &facts.calls {
        if let Some(span) = iv_call_binding(call, &weak_consts) {
            iv_lines.push((
                line_index(starts, call.span.start) as u32 + 1,
                call.span.clone(),
            ));
            let _ = span;
        }
    }
    iv_lines.sort_by_key(|(line, _)| *line);
    iv_lines.dedup_by(|a, b| a.0 == b.0);
    for (line_number, span) in iv_lines {
        let key = "TOK-IV".to_string();
        if seen.insert((line_number, key)) {
            fact_slots.push((line_number, "weak-iv".to_string()));
            fact_findings.push(TokenFinding {
                file: relative.to_string(),
                line: line_number,
                column: column_of(text, starts, span.start),
                rule_id: "TOK-IV".to_string(),
                category: "weak-iv".to_string(),
                algorithm: "IV".to_string(),
                severity: "high".to_string(),
                recommendation: "The IV or nonce is fixed or derived from the key; use a fresh random nonce per encryption.".to_string(),
                replacement: "random nonce".to_string(),
                cwe: Some("CWE-1204".to_string()),
                referential: Some("NIST".to_string()),
                migration: None,
                pqc: "n/a".to_string(),
                excerpt: excerpt_of(text, span),
            });
        }
    }

    // A fact finding takes precedence over a token finding of the
    // same category on the same line: the fact names the mechanism.
    out.retain(|finding| !fact_slots.contains(&(finding.line, finding.category.clone())));
    out.extend(fact_findings);
    out.sort_by(|a, b| {
        (a.line, a.column, a.rule_id.as_str()).cmp(&(b.line, b.column, b.rule_id.as_str()))
    });
    out
}

/// The 1-based column of a byte offset, in characters.
fn column_of(text: &str, starts: &[usize], offset: usize) -> u32 {
    let line = line_index(starts, offset);
    let start = starts.get(line).copied().unwrap_or(0);
    text.get(start..offset.min(text.len()))
        .map(|prefix| prefix.chars().count() as u32 + 1)
        .unwrap_or(1)
}

/// The kind of seeding a call names, if any: the table's `all_of`
/// token sets with their `none_of` exclusions. A constructor entry
/// (`new Random(n)`, `Random.new(n)`, `Random(n)`) fires only in a
/// constructor shape: the `new` token in the set, or a callee whose
/// last segment is exactly one of the entry's tokens - so
/// `mbedtls_ctr_drbg_random(...)`, a CSPRNG callback that merely
/// carries the token, stays silent.
fn seed_kind(call: &CallFact, table: &TokenTable) -> Option<&'static str> {
    // The callee names the operation: an argument merely carrying
    // the token (`randombytes_buf(seed, 32)`) is not seeding.
    let callee_tokens = tokenize(&call.callee);
    let set: HashSet<&str> = callee_tokens
        .iter()
        .map(|t| t.as_str())
        .collect::<HashSet<_>>();
    for spec in &table.seed_calls {
        if spec.all_of.iter().all(|token| set.contains(token.as_str()))
            && spec
                .none_of
                .iter()
                .all(|token| !set.contains(token.as_str()))
        {
            if spec.constructor {
                let callee_last = fold(call.callee.rsplit('.').next().unwrap_or(""));
                if !set.contains("new")
                    && !spec.all_of.iter().any(|token| fold(token) == callee_last)
                {
                    continue;
                }
            }
            // The table's seed entries are unordered; the kind is the
            // entry's first marker token, stable for the excerpt.
            return Some(match spec.all_of.first().map(|t| fold(t)).as_deref() {
                Some("seed") => "seeded PRNG",
                Some("srand") => "seeded rand()",
                Some("random") => "seeded Random",
                Some("mt19937") => "mt19937",
                Some("new") => "seeded source",
                _ => "seeded PRNG",
            });
        }
    }
    None
}

/// True when the call's argument list holds a seeding argument: an
/// integer literal, or a clock-derived expression.
fn seed_argument(args: &str) -> bool {
    split_args(args)
        .iter()
        .any(|(arg, _)| int_literal(arg.trim()).is_some() || is_clock(arg.trim()))
}

/// Split an argument list on top-level commas, respecting quotes,
/// braces and nesting. Each argument comes with its byte offset
/// within the list, so a fact can anchor on the argument's line.
fn split_args(args: &str) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut start = args.len();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    for (index, ch) in args.char_indices() {
        if current.trim().is_empty() {
            start = index;
        }
        if let Some(q) = quote {
            current.push(ch);
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' | '`' => {
                quote = Some(ch);
                current.push(ch);
            }
            '(' | '[' | '{' => {
                depth += 1;
                current.push(ch);
            }
            ')' | ']' | '}' => {
                depth -= 1;
                current.push(ch);
            }
            ',' if depth == 0 => {
                out.push((current.clone(), start));
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        out.push((current, start));
    }
    out
}

/// The file-absolute span of an argument, from its offset within the
/// call's argument list.
fn arg_span(call: &CallFact, offset: usize, length: usize) -> Range<usize> {
    let start = call.span.start + call.open + 1 + offset;
    start..start + length
}

/// An integer literal, decimal or 0x-prefixed.
fn int_literal(raw: &str) -> Option<u64> {
    let raw = raw.trim().replace('_', "");
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok();
    }
    raw.parse::<u64>().ok()
}

/// A clock-derived expression: the clock names of the ten buckets.
fn is_clock(raw: &str) -> bool {
    let folded = fold(raw);
    [
        "currenttimemillis",
        "nanotime",
        "systemtime",
        "instant",
        "time(null)",
        "time(0)",
        "gettickcount",
        "clock()",
        "monotonic",
        "time.now",
        "datetime.now",
        "date.now",
    ]
    .iter()
    .any(|needle| folded.contains(needle))
        || (folded.contains("now()") && !folded.starts_with("known"))
}

/// True when the algorithm/size pair is below the classical security
/// threshold (the default profile's).
fn key_short(algorithm: &str, size: u64) -> bool {
    match algorithm {
        "RSA" | "DH" | "DSA" => size < 2048,
        "ECC" => size < 224,
        _ => false,
    }
}

/// The asymmetric algorithms the key-generation fact binds, by the
/// token that names them.
const KEYGEN_ALGORITHMS: &[(&str, &str)] = &[
    ("rsa", "RSA"),
    ("ecdsa", "ECC"),
    ("ecdh", "ECC"),
    ("ecc", "ECC"),
    ("ec", "ECC"),
    ("dh", "DH"),
    ("diffie", "DH"),
    ("dsa", "DSA"),
];

/// The binding table of receiver declarations: a variable declared
/// from an initializer naming an asymmetric algorithm
/// (`generator = KeyPairGenerator.getInstance("RSA")`) binds the
/// variable's name to that algorithm, so a later size-setter call on
/// the same receiver (`generator.initialize(1024)`) is a key
/// generation for it.
fn declaration_bindings(facts: &FileFacts) -> HashMap<String, &'static str> {
    let mut bindings: HashMap<String, &'static str> = HashMap::new();
    let mut order: Vec<(usize, String, &'static str)> = Vec::new();
    for assign in &facts.assigns {
        let Some((left, right)) = split_assignment(&assign.text) else {
            continue;
        };
        let name = target_name(&left);
        if name.is_empty() {
            continue;
        }
        let right_tokens = tokenize(&right);
        for (token, algorithm) in KEYGEN_ALGORITHMS {
            if right_tokens.iter().any(|t| t == token) {
                order.push((assign.span.start, name.to_string(), algorithm));
                break;
            }
        }
    }
    // The last declaration before a use wins (shadowing); the map is
    // built in source order so a later entry overwrites an earlier.
    order.sort_by_key(|(start, _, _)| *start);
    for (_, name, algorithm) in order {
        bindings.insert(name, algorithm);
    }
    bindings
}

/// The last dot-segment of a name, folded.
fn last_segment(left: &str) -> String {
    fold(left.rsplit('.').next().unwrap_or("").trim())
}

/// The declared name of an assignment target: the last
/// identifier-shaped word of the left side, after its last dot
/// segment - `KeyPairGenerator generator` names `generator`,
/// `generator :` names `generator`, `des.IV` names `IV`.
fn target_name(left: &str) -> String {
    let dotted = last_segment(left);
    dotted
        .split_whitespace()
        .filter(|word| {
            word.chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        })
        .map(fold)
        .next_back()
        .unwrap_or_default()
}

/// The key-generation fact of a call: the token set (or the
/// receiver's declaration binding) names a classical asymmetric
/// algorithm AND a key-generation marker (or the call is a
/// constructor naming the algorithm), and an integer argument sits
/// in the key-size range - as a plain argument or as a named one
/// (`modulusLength: 1024`, `'private_key_bits' => 2048`,
/// `key_size=1024`). The DSA parameter names (`L1024N160`) carry
/// their size in the tokens themselves.
fn keygen_size(
    call: &CallFact,
    call_token_set: &[String],
    table: &TokenTable,
    bindings: &HashMap<String, &'static str>,
) -> Option<(String, u64, Option<Range<usize>>)> {
    let set: HashSet<&str> = call_token_set
        .iter()
        .map(|t| t.as_str())
        .collect::<HashSet<_>>();
    let mut algorithm: Option<&'static str> = None;
    for (token, name) in KEYGEN_ALGORITHMS {
        if set.contains(token) {
            algorithm = Some(name);
            break;
        }
    }
    // No algorithm token in the call: the receiver's declaration may
    // bind one (`generator.initialize(1024)` after
    // `generator = KeyPairGenerator.getInstance("RSA")`). The
    // receiver is the callee's part before the last dot.
    let algorithm = algorithm.or_else(|| {
        let receiver = fold(
            call.callee
                .rsplit_once('.')
                .map(|(before, _)| before)
                .unwrap_or(""),
        );
        bindings.get(&receiver).copied()
    })?;
    let marker = table.key_ops.iter().any(|m| set.contains(m.as_str()));
    let is_constructor = set.contains("new") || call.callee.contains("New(");
    if !marker && !is_constructor {
        return None;
    }
    // The DSA parameter-set tokens (L1024N160) carry the size.
    for window in call_token_set.windows(2) {
        let (l, n) = (window[0].as_str(), window[1].as_str());
        if let Some(digits) = l.strip_prefix('l')
            && l.len() > 1
            && digits.bytes().all(|b| b.is_ascii_digit())
            && let Some(rest) = n.strip_prefix('n')
            && n.len() > 1
            && rest.bytes().all(|b| b.is_ascii_digit())
            && let Ok(size) = digits.parse::<u64>() {
                return Some((algorithm.to_string(), size, None));
            }
    }
    // The size: a plain integer argument, then a named one. The
    // finding anchors on the size's own line, where the label sits
    // for a multi-line call.
    for (arg, offset) in split_args(&call.args) {
        let trimmed = arg.trim();
        if let Some(size) = int_literal(trimmed)
            && (384..=16384).contains(&size)
        {
            let lead = trimmed.len() - trimmed.trim_start().len();
            let span = Some(arg_span(call, offset + lead, trimmed.len()));
            return Some((algorithm.to_string(), size, span));
        }
    }
    for (arg, offset) in split_args(&call.args) {
        if let Some((name, value, value_offset)) = named_int(&arg)
            && (384..=16384).contains(&value)
        {
            let name_tokens = tokenize(&name);
            let size_name = ["modulus", "bits", "size", "keysize", "length"]
                .iter()
                .any(|needle| name_tokens.iter().any(|t| t == needle));
            if size_name {
                let span = Some(arg_span(
                    call,
                    offset + value_offset,
                    value.to_string().len(),
                ));
                return Some((algorithm.to_string(), value, span));
            }
        }
    }
    None
}

/// A named integer of an argument: `modulusLength: 1024`,
/// `'private_key_bits' => 2048`, `key_size=1024`. Returns the name,
/// the value, and the value's offset within the argument.
fn named_int(arg: &str) -> Option<(String, u64, usize)> {
    let trimmed = arg.trim();
    for (index, _) in trimmed.match_indices([':', '=']) {
        let next = trimmed.as_bytes().get(index + 1).copied();
        let prev = if index > 0 {
            trimmed.as_bytes()[index - 1]
        } else {
            b' '
        };
        // Skip `=>` (php arrays are `=>`, handled), `==`, `>=`.
        if next == Some(b'=') || prev == b'>' || prev == b'=' || prev == b'<' {
            continue;
        }
        let name = trimmed[..index]
            .trim()
            .trim_matches(['\'', '"'])
            .to_string();
        // The value may carry trailing context (`1024 }`); the first
        // digit run is the number.
        let value = trimmed[index + 1..].trim();
        let skipped = value.len() - value.trim_start_matches([' ', '{']).len();
        let digits: String = value
            .chars()
            .skip_while(|c| !c.is_ascii_digit())
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if let Some(size) = int_literal(&digits) {
            return Some((
                name,
                size,
                index + 1 + skipped + (value.len() - digits.len() - skipped),
            ));
        }
    }
    None
}

/// True when an assignment binds an iv/nonce-named target to a fixed
/// value: a literal, an array initializer, an alloc-like fill, a
/// slice of a key, or an identifier that resolves to a constant
/// literal in the file.
fn iv_binding(assign: &AssignFact, facts: &FileFacts) -> Option<(usize, String)> {
    let (left, right) = split_assignment(&assign.text)?;
    let left_tokens = tokenize(&left);
    if !left_tokens.iter().any(|t| t == "iv" || t == "nonce") {
        return None;
    }
    // `IV_LENGTH`, `nonce_size`...: the target names a property of
    // the IV, not an IV.
    if left_tokens
        .iter()
        .any(|t| matches!(t.as_str(), "length" | "size" | "len" | "count" | "num"))
    {
        return None;
    }
    let right = right.trim();
    if right.is_empty() {
        return None;
    }
    if is_weak_iv_value(right, facts) {
        return Some((assign.span.start, left.trim().to_string()));
    }
    None
}

/// The map of constant names bound to fixed values: what an
/// iv/nonce-named argument resolves through. A constant is weak by
/// the same value rule as a direct binding.
fn weak_constants(facts: &FileFacts) -> HashMap<String, bool> {
    let mut map: HashMap<String, bool> = HashMap::new();
    for assign in &facts.assigns {
        let Some((left, right)) = split_assignment(&assign.text) else {
            continue;
        };
        let name = target_name(&left);
        if name.is_empty() || right.trim().is_empty() {
            continue;
        }
        let weak = is_weak_iv_value(right.trim(), facts);
        // A length or size property is not an IV even when weak.
        let left_tokens = tokenize(&left);
        let property = left_tokens
            .iter()
            .any(|t| matches!(t.as_str(), "length" | "size" | "len" | "count" | "num"));
        if !property {
            map.insert(name, weak);
        }
    }
    map
}

/// The IV fact of a call: an iv/nonce-named keyword argument bound
/// to a literal (`iv=b"0011"`), an IV-named call receiving a fixed
/// value (`IvParameterSpec(FIXED_IV)`, `createCipheriv(..., key,
/// Buffer.alloc(12, 0x42))`), or a literal or constant argument in a
/// call that names a cipher and a mode (`DES.new(key, MODE_CBC,
/// b"0011")`, `openssl_encrypt($data, 'aes-128-cbc', $key, 0,
/// 'fixediv123')`). Returns the span the finding anchors on.
fn iv_call_binding(call: &CallFact, weak_consts: &HashMap<String, bool>) -> Option<Range<usize>> {
    let args = split_args(&call.args);
    if args.is_empty() {
        return None;
    }
    // An iv/nonce keyword argument bound to a literal.
    for (arg, offset) in &args {
        let trimmed = arg.trim();
        let name_end = trimmed.find(['=', ':']).filter(|&index| {
            let prefix = trimmed[..index].trim();
            let folded = fold(prefix);
            folded == "iv" || folded == "nonce"
        });
        if let Some(index) = name_end {
            let value = trimmed[index + 1..].trim();
            if is_weak_iv_value(value, &FileFacts::empty()) {
                let lead = trimmed.len() - trimmed.trim_start().len();
                return Some(arg_span(call, offset + lead, trimmed.len()));
            }
        }
    }
    // The iv/nonce name is the callee's (createCipheriv,
    // IvParameterSpec); an argument merely carrying the token is not
    // an IV-named call.
    let callee_iv = tokenize(&call.callee)
        .iter()
        .any(|t| t == "iv" || t == "nonce");
    let arg_fixed = |arg: &str| -> bool {
        let trimmed = arg.trim();
        // A string naming a mode is the algorithm name argument
        // (`'aes-256-gcm'`), not a fixed IV.
        let arg_tokens = tokenize(trimmed);
        if ["cbc", "gcm", "ecb", "cfb", "ofb"]
            .iter()
            .any(|m| arg_tokens.iter().any(|t| t == m))
        {
            return false;
        }
        // A bare integer is a size (the AesGcm tag length), not a
        // fixed IV: the value must be literal bytes or a constant.
        if int_literal(trimmed).is_some() {
            return false;
        }
        if is_weak_iv_value(trimmed, &FileFacts::empty()) {
            return true;
        }
        // An identifier resolving to a weak constant.
        let name = last_segment(trimmed);
        !name.is_empty()
            && trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
            && weak_consts.get(&name).copied().unwrap_or(false)
    };
    // An IV-named call receiving a fixed value.
    if callee_iv {
        for (arg, offset) in args.iter() {
            if arg_fixed(arg) {
                let trimmed = arg.trim();
                let lead = trimmed.len() - trimmed.trim_start().len();
                return Some(arg_span(call, offset + lead, trimmed.len()));
            }
        }
    }
    // A mode-named cipher call with a fixed argument beyond the
    // first (the first argument names the algorithm or the key).
    let mode = ["cbc", "ecb", "cfb", "ofb", "gcm"]
        .iter()
        .any(|m| call.tokens.iter().any(|t| t == m));
    let cipher = [
        "des", "des3", "3des", "blowfish", "aes", "rc4", "cast5", "bf", "bfish",
    ]
    .iter()
    .any(|m| call.tokens.iter().any(|t| t == m));
    if mode && cipher && args.len() >= 2 {
        for (arg, offset) in args.iter().skip(1) {
            if arg_fixed(arg) {
                let trimmed = arg.trim();
                let lead = trimmed.len() - trimmed.trim_start().len();
                return Some(arg_span(call, offset + lead, trimmed.len()));
            }
        }
    }
    None
}

/// Split an assignment's text on the first top-level `=`: the left
/// side and the right side. `:=` counts (Go), comparison operators do
/// not exist at this node kind.
fn split_assignment(raw: &str) -> Option<(String, String)> {
    let bytes: Vec<char> = raw.chars().collect();
    let mut quote: Option<char> = None;
    let mut depth = 0i32;
    for (index, ch) in bytes.iter().enumerate() {
        if let Some(q) = quote {
            if *ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' | '`' => quote = Some(*ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            '=' if depth == 0 => {
                let prev = if index > 0 { bytes[index - 1] } else { ' ' };
                let next = bytes.get(index + 1).copied().unwrap_or(' ');
                // `==`, `<=`, `>=`, `!=`, `+=`, `=>` are not assignments.
                if next == '='
                    || matches!(
                        prev,
                        '=' | '<' | '>' | '!' | '+' | '-' | '*' | '/' | '%' | '&' | '|' | '.'
                    )
                {
                    continue;
                }
                let left: String = bytes[..index].iter().collect();
                let right: String = bytes[index + 1..].iter().collect();
                return Some((left, right));
            }
            _ => {}
        }
    }
    None
}

/// True when the right side of an IV-named assignment is fixed: a
/// literal, an array initializer, an alloc-like fill, a slice of a
/// key, or a constant identifier resolving to a literal.
fn is_weak_iv_value(right: &str, facts: &FileFacts) -> bool {
    let trimmed = right.trim();
    // A direct literal: "abc", b"abc", 16.
    if is_literal_value(trimmed) {
        return true;
    }
    // An array or struct initializer with contents.
    let inner = trimmed
        .trim_start_matches(['[', '{'])
        .trim_end_matches([']', '}'])
        .trim();
    if (trimmed.starts_with('[') || trimmed.starts_with('{')) && !inner.is_empty() {
        return true;
    }
    // A `new Type[...] { literals }` initializer (C#): the literals
    // inside the braces are the fixed bytes.
    if trimmed.starts_with("new ") {
        if let Some(open) = trimmed.find('{').or_else(|| trimmed.find('[')) {
            let inner = trimmed[open..]
                .trim_start_matches(['{', '['])
                .trim_end_matches(['}', ']'])
                .trim();
            if !inner.is_empty()
                && inner.chars().all(|c| {
                    c.is_ascii_hexdigit() || matches!(c, ',' | ' ' | 'x' | 'X' | 'u' | '_')
                })
            {
                return true;
            }
        }
        return false;
    }
    // A call: alloc-like fills with an integer argument
    // (Buffer.alloc(16, 0), ByteArray(16), bytes(16), zeros(16)), the
    // Kotlin byte array constructor (byteArrayOf(0x00, ...)), or a
    // buffer conversion from a literal (Buffer.from('...')).
    if let Some(open) = trimmed.find('(') {
        let callee = tokenize(&trimmed[..open]);
        let args = split_args(trimmed[open + 1..].trim_end_matches(')'));
        let has_literal = args
            .iter()
            .any(|(arg, _)| int_literal(arg.trim()).is_some() || is_literal_value(arg.trim()));
        let alloc_marker = ["alloc", "fill", "zeros", "repeat"]
            .iter()
            .any(|m| callee.iter().any(|t| t == m));
        let exact_callee = matches!(
            callee.as_slice(),
            [t, ..] if t == "bytes" || t == "bytearray"
        ) || matches!(callee.as_slice(), [a, b] if a == "byte" && b == "array")
            || matches!(callee.as_slice(), [a, b, c] if a == "byte" && b == "array" && c == "of");
        let buffer_from = callee.iter().any(|t| t == "from")
            && callee.iter().any(|t| t == "buffer" || t == "bytes");
        if (alloc_marker || exact_callee || buffer_from) && has_literal {
            return true;
        }
        return false;
    }
    // A slice of a key: the value indexes into a key-named
    // identifier (`key[:16]`, `key.slice(0, 16)`); the bare key is
    // the key argument of a cipher call, not an IV.
    let right_tokens = tokenize(trimmed);
    if right_tokens.iter().any(|t| t == "key")
        && (trimmed.contains('[') || trimmed.contains("slice"))
    {
        return true;
    }
    // A constant identifier resolving to a literal in the file.
    if let Some(identifier) = trimmed.split(['[', '(', '.', ':']).next() {
        let identifier = identifier.trim();
        if !identifier.is_empty()
            && identifier
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            let folded = fold(identifier);
            for assign in &facts.assigns {
                if let Some((left, right)) = split_assignment(&assign.text)
                    && fold(left.trim()) == folded
                    && is_literal_value(right.trim())
                {
                    return true;
                }
            }
        }
    }
    false
}

/// True when the text is a string or integer literal.
fn is_literal_value(raw: &str) -> bool {
    let trimmed = raw.trim().trim_end_matches(';');
    let body = trimmed
        .strip_prefix('b')
        .or_else(|| trimmed.strip_prefix('r'))
        .or_else(|| trimmed.strip_prefix('f'))
        .or_else(|| trimmed.strip_prefix('B'))
        .unwrap_or(trimmed);
    if body.starts_with('"') || body.starts_with('\'') || body.starts_with('`') {
        return body.len() >= 2;
    }
    if int_literal(body).is_some() {
        return true;
    }
    // A byte-array literal: {0x00, ...} without spaces issues.
    trimmed.starts_with('{') || trimmed.starts_with('[')
}

// -------------------------------------------------------------------
// The B scanner: the token layer plus the secret regex rules.

/// The B scanner of one root: the token layer and the three facts
/// over every code file, plus the regex engine restricted to the
/// unstructured formats (the `secret` and versioned-material rules),
/// with the same buckets, caps and walker the default scan uses.
/// `jobs` 0 lets the walker decide.
pub fn scan_root_b(root: &Path, jobs: usize) -> Vec<TokenFinding> {
    let engine = Arc::new(secret_engine().expect("the secret rule subset loads"));
    let out = Mutex::new(Vec::new());
    let mut walker = ignore::WalkBuilder::new(root);
    if jobs > 0 {
        walker.threads(jobs);
    }
    walker.hidden(false);
    let walker_root = root.to_path_buf();
    walker.filter_entry(move |entry: &ignore::DirEntry| {
        if entry.depth() == 0 {
            return true;
        }
        if entry.file_type().is_some_and(|t| t.is_dir())
            && entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with('.') && SKIPPED_HIDDEN_DIRS.contains(&name))
        {
            return false;
        }
        entry
            .path()
            .strip_prefix(&walker_root)
            .map(|relative| !is_excluded_path(relative))
            .unwrap_or(true)
    });
    walker.build_parallel().run(|| {
        let engine = Arc::clone(&engine);
        let table = TokenTable::shared();
        let out = &out;
        Box::new(move |entry| {
            let Ok(entry) = entry else {
                return ignore::WalkState::Continue;
            };
            if !entry.file_type().is_some_and(|t| t.is_file()) {
                return ignore::WalkState::Continue;
            }
            let relative = entry
                .path()
                .strip_prefix(root)
                .map(display_relative)
                .unwrap_or_default();
            if is_excluded_path(entry.path().strip_prefix(root).unwrap_or(entry.path())) {
                return ignore::WalkState::Continue;
            }
            let findings = scan_file_b(entry.path(), &relative, &engine, table);
            out.lock().unwrap().extend(findings);
            ignore::WalkState::Continue
        })
    });
    let mut out = out.into_inner().unwrap();
    out.sort_by(|a, b| {
        (&a.file, a.line, a.rule_id.as_str()).cmp(&(&b.file, b.line, b.rule_id.as_str()))
    });
    out
}

/// Display a walk-relative path with forward slashes, like the scan.
fn display_relative(relative: &Path) -> String {
    relative.to_string_lossy().replace('\\', "/")
}

/// The exclusions the prototype walk applies: none, beyond the
/// hidden-directory deny list. The corpora carry no configuration.
fn is_excluded_path(_relative: &Path) -> bool {
    false
}

/// The regex engine of B: the embedded rules restricted to the
/// unstructured formats (`secret` rules and versioned material).
fn secret_engine() -> Result<Engine, crate::rules::RuleError> {
    let rules = crate::rules::load_rules()?;
    let subset: Vec<_> = rules
        .into_iter()
        .filter(|rule| rule.secret || rule.category == "versioned-material")
        .collect();
    Engine::new(subset, Profile::Default)
}

/// Map a file extension to a language bucket, like the scan's
/// `language_of`: None skips the file.
fn bucket_of(path: &Path) -> Option<&'static str> {
    let bucket = match path.extension().and_then(|e| e.to_str()) {
        Some("py") => "py",
        Some("js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx") => "js",
        Some("java") => "java",
        Some("go") => "go",
        Some("rs") => "rs",
        Some("cs") => "cs",
        Some("c" | "h" | "cpp" | "hpp" | "cc") => "c",
        Some("php") => "php",
        Some("rb") => "rb",
        Some("kt") => "kt",
        Some("pem" | "key" | "crt" | "cer" | "pub") => "material",
        Some("yml" | "yaml" | "json" | "properties" | "ini" | "toml" | "sh" | "env" | "conf") => {
            "config"
        }
        Some(_) => return config_file_name(path),
        None => return config_file_name(path),
    };
    Some(bucket)
}

/// Extensionless configuration files, like the scan's.
fn config_file_name(path: &Path) -> Option<&'static str> {
    let name = path.file_name()?.to_str()?;
    if name.starts_with(".env")
        || name.starts_with("Dockerfile")
        || name.starts_with("id_rsa")
        || name.starts_with(".npmrc")
        || name.starts_with(".netrc")
    {
        Some("config")
    } else {
        None
    }
}

/// Decode file bytes like the scan's `decode`: UTF-8 by default,
/// UTF-16 and UTF-32 by their byte order mark, None for binary.
fn decode(bytes: Vec<u8>) -> Option<String> {
    if bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        return Some(
            bytes[4..]
                .chunks_exact(4)
                .map(|chunk| u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
                .filter_map(char::from_u32)
                .collect(),
        );
    }
    if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
        return Some(
            bytes[4..]
                .chunks_exact(4)
                .map(|chunk| u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
                .filter_map(char::from_u32)
                .collect(),
        );
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return Some(encoding_rs::UTF_16LE.decode(&bytes[2..]).0.into_owned());
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        return Some(encoding_rs::UTF_16BE.decode(&bytes[2..]).0.into_owned());
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Some(String::from_utf8_lossy(&bytes[3..]).into_owned());
    }
    if bytes.contains(&0) {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// True when the line is comment-only for the given language, like
/// the scan's `is_comment`.
fn is_comment(language: &str, line: &str) -> bool {
    let trimmed = line.trim_start();
    let slash = matches!(
        language,
        "js" | "java" | "go" | "rs" | "cs" | "c" | "php" | "kt"
    );
    if slash && (trimmed.starts_with("//") || trimmed.starts_with("/*")) {
        return true;
    }
    if language == "js" && trimmed.starts_with("<!--") {
        return true;
    }
    matches!(language, "py" | "rb" | "php") && trimmed.starts_with('#')
}

/// Scan one file in configuration B: the token layer and the three
/// facts (code buckets with a grammar), plus the secret regex rules
/// (every bucket, with the scan's config/material routing).
fn scan_file_b(
    path: &Path,
    relative: &str,
    engine: &Engine,
    table: &TokenTable,
) -> Vec<TokenFinding> {
    let Some(bucket) = bucket_of(path) else {
        return Vec::new();
    };
    let Ok(metadata) = std::fs::metadata(path) else {
        return Vec::new();
    };
    if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES {
        return Vec::new();
    }
    let Ok(bytes) = std::fs::read(path) else {
        return Vec::new();
    };
    let Some(text) = decode(bytes) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    // The gates: the token table's prefilter or the secret rules'.
    let token_gate = table.may_match(&text);
    let regex_gate = engine.may_match(bucket, &text);
    if !token_gate && !regex_gate {
        return out;
    }
    // The secret regex rules run on every kept file, with the scan's
    // comment filter and bucket routing.
    if regex_gate {
        for (index, line) in text.lines().enumerate() {
            if is_comment(bucket, line) {
                continue;
            }
            for line_match in engine.scan_line(bucket, line) {
                if bucket == "config" && !line_match.rule.rule.secret {
                    continue;
                }
                if bucket == "material"
                    && !line_match.rule.rule.secret
                    && line_match.rule.rule.category != "versioned-material"
                {
                    continue;
                }
                out.push(regex_finding(relative, index, &line_match));
            }
        }
    }
    // The token layer runs on code buckets with a grammar.
    if token_gate
        && let Some(grammar) =
            crate::tree::grammar_for(bucket, path.extension().and_then(|e| e.to_str()))
            && let Some(tree) = crate::tree::parse(grammar, &text, PARSE_TIMEOUT)
                .filter(|tree| error_ratio(tree) <= MAX_ERROR_RATIO)
            {
                let discrimination = discriminate::collect(grammar, &tree, &text);
                let facts = walk(grammar, &tree, &text, &discrimination);
                let starts = line_starts(&text);
                out.extend(analyze_findings(&facts, &text, &starts, table, relative));
            }
    out
}

/// One finding from a secret regex match, carrying the rule's fields.
fn regex_finding(relative: &str, index: usize, line_match: &LineMatch<'_>) -> TokenFinding {
    let rule = &line_match.rule.rule;
    TokenFinding {
        file: relative.to_string(),
        line: index as u32 + 1,
        column: line_match.column as u32,
        rule_id: rule.id.clone(),
        category: rule.category.clone(),
        algorithm: rule.algorithm.clone(),
        severity: severity_str(rule.severity),
        recommendation: rule.recommendation.clone(),
        replacement: rule.replacement.clone(),
        cwe: rule.cwe.clone(),
        referential: rule.referential.clone(),
        migration: rule.migration.clone(),
        pqc: pqc_str(rule.pqc),
        excerpt: String::new(),
    }
}

/// The severity string of the prototype finding, matching the
/// report's serialized form.
fn severity_str(severity: crate::models::Severity) -> String {
    match severity {
        crate::models::Severity::Info => "info",
        crate::models::Severity::Low => "low",
        crate::models::Severity::Medium => "medium",
        crate::models::Severity::High => "high",
        crate::models::Severity::Critical => "critical",
    }
    .to_string()
}

/// The PQC state string of the prototype finding, matching the
/// report's serialized form.
fn pqc_str(pqc: crate::models::PqcState) -> String {
    match pqc {
        crate::models::PqcState::PqcReady => "pqc-ready",
        crate::models::PqcState::PqcHybrid => "pqc-hybrid",
        crate::models::PqcState::PqcLegacyName => "pqc-legacy-name",
        crate::models::PqcState::Vulnerable => "vulnerable",
        crate::models::PqcState::Na => "n/a",
    }
    .to_string()
}

/// Share of `ERROR` nodes in the tree, over a full walk.
fn error_ratio(tree: &Tree) -> f64 {
    let root = tree.root_node();
    let mut cursor: TreeCursor = root.walk();
    let mut total = 0usize;
    let mut errors = 0usize;
    loop {
        total += 1;
        if cursor.node().is_error() {
            errors += 1;
        }
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return errors as f64 / total.max(1) as f64;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tokenization shapes the table depends on.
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
        assert_eq!(
            tokenize("AES/ECB/PKCS5Padding"),
            ["aes", "ecb", "pkcs5", "padding"]
        );
        assert_eq!(tokenize("TripleDES"), ["triple", "des"]);
        assert_eq!(tokenize("DESede"), ["de", "sede"]);
        assert_eq!(tokenize("RSASign"), ["rsa", "sign"]);
        assert_eq!(tokenize("sha-1"), ["sha", "1"]);
        assert_eq!(tokenize("Ed25519"), ["ed25519"]);
        assert_eq!(tokenize("X25519MLKEM768"), ["x25519", "mlkem768"]);
        assert_eq!(tokenize("DESCRIPTION"), ["description"]);
        assert_eq!(
            tokenize("mbedtls_rsa_gen_key"),
            ["mbedtls", "rsa", "gen", "key"]
        );
        assert_eq!(tokenize("3DES"), ["3", "des"]);
        assert_eq!(tokenize("3des"), ["3des"]);
        assert_eq!(tokenize("RS256"), ["rs256"]);
        assert_eq!(tokenize("DiffieHellman"), ["diffie", "hellman"]);
    }

    /// The embedded table loads and validates.
    #[test]
    fn the_token_table_loads() {
        let table = TokenTable::load().expect("the embedded table validates");
        assert!(!table.specs.is_empty());
        assert!(!table.words.is_empty());
        assert!(!table.bigrams.is_empty());
        assert!(!table.seed_calls.is_empty());
        assert!(!table.key_ops.is_empty());
        // Whole-token keys only: DESCRIPTION is not DES.
        assert!(!table.words.contains_key("description"));
        assert!(table.words.contains_key("des"));
        // The prefilter is derived from the same table.
        assert!(table.may_match("x = HmacSHA1(data)"));
        assert!(!table.may_match("total = sum(items)"));
    }

    /// One sample per grammar, exercising every walk shape: an
    /// identifier token, a code string, a call and an assignment.
    /// A grammar bump that renames a kind fails here, not in a scan.
    #[test]
    fn every_grammar_walks_the_four_shapes() {
        let samples: &[(Grammar, &str)] = &[
            (
                Grammar::Python,
                "iv = b\"0011\"\ndigest = hashlib.md5(b\"x\")\n",
            ),
            (
                Grammar::Javascript,
                "const iv = Buffer.alloc(16, 0);\nconst s = \"0011\";\nsample(md5(x));\n",
            ),
            (
                Grammar::Typescript,
                "const iv: Buffer = Buffer.alloc(16, 0);\nconst s: string = \"0011\";\nsample(md5(x));\n",
            ),
            (
                Grammar::Java,
                "class A { byte[] iv = {1,2}; String s = \"0011\"; void f() { d.digest(md5(x)); } }\n",
            ),
            (
                Grammar::Kotlin,
                "val iv = ByteArray(16)\nval s = \"0011\"\nsample(md5(x))\n",
            ),
            (
                Grammar::Go,
                "package main\n\nvar iv = []byte{1, 2}\n\nvar s = \"0011\"\n\nfunc f() { md5(x) }\n",
            ),
            (
                Grammar::Rust,
                "fn f() { let iv = [1u8, 2]; let s = \"0011\"; md5(x); }\n",
            ),
            (
                Grammar::CSharp,
                "class A { byte[] iv = {1,2}; string s = \"0011\"; void F() { Sample(MD5(x)); } }\n",
            ),
            (
                Grammar::C,
                "unsigned char iv[8] = {1};\nconst char* s = \"0011\";\nint main() { return md5(x); }\n",
            ),
            (
                Grammar::Cpp,
                "unsigned char iv[8] = {1};\nconst char* s = \"0011\";\nint main() { return md5(x); }\n",
            ),
            (Grammar::Php, "<?php\n$iv = \"0011\";\nsample(md5($x));\n"),
            (Grammar::Ruby, "iv = \"0011\"\nsample(md5(x))\n"),
        ];
        for (grammar, sample) in samples {
            let tree = crate::tree::parse(*grammar, sample, PARSE_TIMEOUT)
                .unwrap_or_else(|| panic!("grammar {grammar:?} parses its sample"));
            let discrimination = discriminate::collect(*grammar, &tree, sample);
            let facts = walk(*grammar, &tree, sample, &discrimination);
            assert!(
                facts
                    .calls
                    .iter()
                    .any(|call| call.callee.to_lowercase().contains("md5")),
                "{grammar:?}: no call fact for the md5 call"
            );
            assert!(
                facts
                    .assigns
                    .iter()
                    .any(|assign| assign.text.contains("iv")),
                "{grammar:?}: no assignment fact for the iv binding"
            );
            assert!(
                facts
                    .tokens
                    .iter()
                    .any(|t| t.tokens.contains(&"md5".to_string())),
                "{grammar:?}: no identifier token for md5"
            );
            assert!(
                facts
                    .tokens
                    .iter()
                    .any(|t| t.tokens.contains(&"0011".to_string())),
                "{grammar:?}: no string token for the iv literal"
            );
        }
    }

    /// The findings of one sample text, for fact-level assertions.
    fn findings_of(grammar: Grammar, text: &str) -> Vec<TokenFinding> {
        let table = TokenTable::shared();
        let tree = crate::tree::parse(grammar, text, PARSE_TIMEOUT).expect("the sample parses");
        let discrimination = discriminate::collect(grammar, &tree, text);
        let facts = walk(grammar, &tree, text, &discrimination);
        let starts = line_starts(text);
        analyze_findings(&facts, text, &starts, table, "sample.py")
    }

    /// The spelling matrix the arbitration is about: the same SHA-1
    /// through APIs the rules never enumerated, the HMAC spelling,
    /// the CryptoJS member, the JCA string, the Node string, the
    /// Rust type, the C# provider class.
    #[test]
    fn sha1_spellings_yield_one_broken_algorithm_finding() {
        for sample in [
            "h = Mac.getInstance(\"HmacSHA1\")\n",
            "h = createHmac('sha1', k)\n",
            "h = Hmac::<Sha1>::new(k)\n",
            "h = SHA1CryptoServiceProvider.Create()\n",
            "h = MessageDigest.getInstance(\"SHA1\")\n",
            "h = hash(\"sha-1\")\n",
        ] {
            let findings = findings_of(Grammar::Python, sample);
            assert_eq!(
                findings.len(),
                1,
                "sample {sample:?} must yield exactly one finding: {findings:?}"
            );
            assert_eq!(findings[0].category, "broken-algorithm");
            assert_eq!(findings[0].algorithm, "SHA-1");
            assert_eq!(findings[0].line, 1);
        }
    }

    /// The precision controls: DESCRIPTION is not DES (whole-token),
    /// prose strings and comments stay silent, an ambiguous token
    /// without a crypto context stays silent.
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
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].category, "broken-algorithm");
        // A clean line with no crypto token at all.
        assert!(findings_of(Grammar::Python, "items = [i * 2 for i in range(20)]\n").is_empty());
    }

    /// The three facts on their canonical shapes.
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
                    .any(|f| f.rule_id == "TOK-SEED" && f.line == 1),
                "sample {sample:?} must yield a seeding finding: {findings:?}"
            );
        }
        // The Java constructor shape.
        let findings = findings_of(
            Grammar::Java,
            "class A { java.util.Random r = new java.util.Random(1234); }\n",
        );
        assert!(findings.iter().any(|f| f.rule_id == "TOK-SEED"));
        // Seeding from the clock.
        let findings = findings_of(Grammar::Python, "random.seed(time(NULL))\n");
        assert!(findings.iter().any(|f| f.rule_id == "TOK-SEED"));
        // A crypto generator is not flagged.
        assert!(findings_of(Grammar::Python, "x = secrets.token_bytes(16)\n").is_empty());
        assert!(findings_of(Grammar::Python, "x = SecureRandom()\n").is_empty());
        // Key size.
        let findings = findings_of(Grammar::Python, "k = rsa.generate_private_key(1024)\n");
        assert!(
            findings
                .iter()
                .any(|f| f.category == "short-key" && f.line == 1)
        );
        let findings = findings_of(
            Grammar::Java,
            "class A { void f() { g.initialize(2048); } }\n"
                .replace("g", "rsaGen")
                .as_str(),
        );
        assert!(
            findings
                .iter()
                .any(|f| f.category == "quantum-risk" && f.rule_id == "TOK-KEYSIZE")
        );
        // IV binding.
        for sample in [
            "iv = b\"00112233\"\n",
            "nonce = [0x00] * 12\n",
            "iv = Buffer.alloc(16, 0)\n",
            "iv = key[:16]\n",
            "LEGACY_IV = b\"0011\"\nfixed_iv = LEGACY_IV\n",
        ] {
            let findings = findings_of(Grammar::Python, sample);
            assert!(
                findings.iter().any(|f| f.rule_id == "TOK-IV"),
                "sample {sample:?} must yield an IV finding: {findings:?}"
            );
        }
        // A fresh random nonce is not flagged.
        assert!(findings_of(Grammar::Python, "nonce = os.urandom(12)\n").is_empty());
        assert!(findings_of(Grammar::Python, "nonce = secrets.token_bytes(12)\n").is_empty());
        // IV_LENGTH is a property, not an IV.
        assert!(findings_of(Grammar::Python, "IV_LENGTH = 16\n").is_empty());
    }

    /// The PQC hybrid masks its classical half, and the JWT
    /// spellings resolve through the table.
    #[test]
    fn pqc_and_jwt_spellings() {
        let findings = findings_of(Grammar::Go, "g := X25519MLKEM768()\n");
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].category, "pqc-detected");
        assert_eq!(findings[0].pqc, "pqc-hybrid");
        let findings = findings_of(Grammar::Python, "algs = [\"RS256\"]\n");
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].category, "quantum-risk");
        let findings = findings_of(Grammar::Python, "t = SigningMethodEdDSA\n");
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].algorithm, "EdDSA");
        // 3DES through the separator-split forms.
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

    /// Probe: dump the node kinds of a sample per grammar, for
    /// maintaining the kind sets. Ignored, run with --nocapture.
    #[test]
    #[ignore = "probe for maintaining the kind sets"]
    fn probe_grammar_kinds() {
        let samples: &[(Grammar, &str)] = &[
            (
                Grammar::Kotlin,
                "val iv = ByteArray(16)\nval s = \"0011\"\nsample(md5(x))\n",
            ),
            (
                Grammar::CSharp,
                "class A { byte[] iv = {1,2}; string s = \"0011\"; void F() { Sample(MD5(x)); } }\n",
            ),
            (Grammar::Ruby, "iv = \"0011\"\nsample(md5(x))\n"),
            (Grammar::Php, "<?php\n$iv = \"0011\";\nsample(md5($x));\n"),
            (
                Grammar::Java,
                "class A { byte[] iv = {1,2}; String s = \"0011\"; void f() { d.digest(md5(x)); } }\n",
            ),
            (
                Grammar::Go,
                "package main\n\nvar iv = []byte{1, 2}\n\nfunc f() { md5(x) }\n",
            ),
            (
                Grammar::Rust,
                "fn f() { let iv = [1u8, 2]; let s = \"0011\"; md5(x); }\n",
            ),
        ];
        fn dump(node: tree_sitter::Node, text: &str, depth: usize) {
            let snippet: String = text
                .get(node.start_byte()..node.end_byte().min(text.len()))
                .unwrap_or("")
                .chars()
                .take(44)
                .collect();
            println!(
                "{}{} {:?}  {snippet:?}",
                "  ".repeat(depth),
                node.kind(),
                node.is_named()
            );
            for index in 0..node.child_count() {
                if let Some(child) = node.child(index) {
                    dump(child, text, depth + 1);
                }
            }
        }
        for (grammar, sample) in samples {
            println!("=== {grammar:?} ===");
            let tree = crate::tree::parse(*grammar, sample, PARSE_TIMEOUT).expect("parses");
            dump(tree.root_node(), sample, 0);
        }
    }

    /// Probe: debug one file's facts and findings. Ignored, run with
    /// TOKEN_DEBUG_FILE=<path> -- --ignored --nocapture.
    #[test]
    #[ignore = "one-file debug probe of the token layer"]
    fn probe_one_file() {
        let Ok(path) = std::env::var("TOKEN_DEBUG_FILE") else {
            return;
        };
        let text = std::fs::read_to_string(&path).expect("the file reads");
        let extension = std::path::Path::new(&path)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("");
        let bucket = match extension {
            "py" => "py",
            "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" => "js",
            "java" => "java",
            "go" => "go",
            "rs" => "rs",
            "cs" => "cs",
            "c" | "h" | "cpp" | "hpp" | "cc" => "c",
            "php" => "php",
            "rb" => "rb",
            "kt" => "kt",
            _ => panic!("unknown extension {extension:?}"),
        };
        let grammar = crate::tree::grammar_for(bucket, Some(extension)).expect("a grammar");
        let tree = crate::tree::parse(grammar, &text, PARSE_TIMEOUT);
        let Some(tree) = tree else {
            println!("parse failed (timeout)");
            return;
        };
        println!("error ratio: {:.4}", error_ratio(&tree));
        let discrimination = discriminate::collect(grammar, &tree, &text);
        let facts = walk(grammar, &tree, &text, &discrimination);
        let starts = line_starts(&text);
        let table = TokenTable::shared();
        println!("calls: {}", facts.calls.len());
        for call in &facts.calls {
            println!(
                "  call {:?} args {:?} tokens {:?}",
                call.callee, call.args, call.tokens
            );
        }
        println!("assigns: {}", facts.assigns.len());
        println!("token spans: {}", facts.tokens.len());
        for finding in analyze_findings(&facts, &text, &starts, table, "probe") {
            println!(
                "  {}:{} [{}] {} ({}) -- {}",
                finding.line,
                finding.column,
                finding.category,
                finding.algorithm,
                finding.rule_id,
                finding.excerpt
            );
        }
    }

    /// The receiver-declaration binding of the key-size fact and the
    /// named-integer and DSA-parameter sizes.
    #[test]
    fn keygen_facts_through_bindings_and_named_sizes() {
        // The receiver binding: the algorithm comes from the
        // declaration, the size from the setter call.
        let text =
            "generator = KeyPairGenerator.getInstance(\"RSA\")\ngenerator.initialize(1024)\n";
        let findings = findings_of(Grammar::Python, text);
        assert!(
            findings
                .iter()
                .any(|f| f.category == "short-key" && f.line == 2 && f.algorithm.contains("RSA")),
            "{findings:?}"
        );
        // The named integer: modulusLength.
        let text = "k = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 })\n";
        let findings = findings_of(Grammar::Javascript, text);
        assert!(
            findings.iter().any(|f| f.category == "short-key"),
            "{findings:?}"
        );
        // The php named integer: private_key_bits.
        let text = "$key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);\n";
        let findings = findings_of(Grammar::Php, text);
        assert!(
            findings
                .iter()
                .any(|f| f.category == "quantum-risk" && f.rule_id == "TOK-KEYSIZE"),
            "{findings:?}"
        );
        // The DSA parameter set: the size is in the tokens.
        let text = "err = dsa.GenerateParameters(params, rand.Reader, dsa.L1024N160)\n";
        let findings = findings_of(Grammar::Go, text);
        assert!(
            findings.iter().any(|f| f.category == "short-key"),
            "{findings:?}"
        );
    }

    /// The IV fact through call arguments: the keyword form, the
    /// IV-named call, the cipher-call literal, and the constant.
    #[test]
    fn iv_facts_through_call_arguments() {
        let text = "c = DES3.new(key, DES3.MODE_CBC, iv=b\"12345678\")\n";
        assert!(
            findings_of(Grammar::Python, text)
                .iter()
                .any(|f| f.rule_id == "TOK-IV")
        );
        let text = "class A { static final byte[] FIXED_IV = {0, 1};\n".to_owned()
            + "void f() { c.init(1, spec, IvParameterSpec(FIXED_IV)); } }\n";
        let findings = findings_of(Grammar::Java, &text);
        assert!(
            findings.iter().any(|f| f.rule_id == "TOK-IV"),
            "the IV-named call fires with its constant resolved: {findings:?}"
        );
        let text = "cipher = Blowfish.new(BLOWFISH_KEY, Blowfish.MODE_CBC, b\"12345678\")\n";
        assert!(
            findings_of(Grammar::Python, text)
                .iter()
                .any(|f| f.rule_id == "TOK-IV")
        );
        let text = "x = openssl_encrypt($data, 'aes-128-cbc', $key, 4, 'fixediv123456')\n";
        assert!(
            findings_of(Grammar::Php, text)
                .iter()
                .any(|f| f.rule_id == "TOK-IV")
        );
        let text = "n = Buffer.from('000000000000000000000001', 'hex')\n";
        assert!(findings_of(Grammar::Javascript, text).is_empty());
        let text = "DEVICE_NONCE = Buffer.from('000000000000000000000001', 'hex')\n";
        assert!(
            findings_of(Grammar::Javascript, text)
                .iter()
                .any(|f| f.rule_id == "TOK-IV")
        );
        // A secure random IV argument is not flagged.
        let text = "c = AES.new(key, AES.MODE_GCM, nonce=os.urandom(12))\n";
        assert!(
            !findings_of(Grammar::Python, text)
                .iter()
                .any(|f| f.rule_id == "TOK-IV")
        );
    }

    /// The constructor enforcement of the seeding fact: a CSPRNG
    /// callback that merely carries the random token stays silent,
    /// and `generateSeed` (generating a seed from a CSPRNG) too.
    #[test]
    fn seeding_constructor_and_generate_seed_precision() {
        let text = "int main() { return mbedtls_ctr_drbg_random(&drbg, nonce, 12); }\n";
        assert!(
            findings_of(Grammar::C, text).is_empty(),
            "a CSPRNG callback carrying the random token stays silent"
        );
        let text = "class A { byte[] f() { return secureRandom.generateSeed(16); } }\n";
        assert!(
            findings_of(Grammar::Java, text).is_empty(),
            "generateSeed generates a seed, it does not seed a PRNG"
        );
    }
}
