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

/// Version of the embedded rule set, bumped when rules change behavior.
pub const RULES_VERSION: &str = "2026-12.2";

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
}

/// Language buckets a rule may target; any other value fails to
/// load. The `material` and `config` buckets are internal routing for
/// file extensions, never declared by a rule.
pub const KNOWN_LANGUAGES: &[&str] =
    &["py", "js", "java", "go", "rs", "cs", "c", "php", "rb", "kt"];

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
    }
    Ok(rules)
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
    pub excerpt: String,
    /// Redacted evidence for secret rules.
    pub secret: Option<(String, u32)>,
    /// Transient captured literal of an entropy-gated secret rule,
    /// dropped by the caller after fingerprinting.
    pub secret_bytes: Option<String>,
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
/// engine matches (`(?i)s` yields `s`, `S` and U+017F), so the
/// automaton matches the raw scanned text as-is: no folding of the
/// input, no fold table whose bugs would become false negatives.
pub struct Engine {
    /// Rules by language bucket; "" is the language-agnostic bucket.
    /// Each rule is compiled once and shared by every bucket it
    /// targets.
    buckets: HashMap<String, Vec<Arc<CompiledRule>>>,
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
            let compiled = Arc::new(CompiledRule {
                rule,
                regex: OnceLock::new(),
                branches,
            });
            let keys: Vec<String> = if compiled.rule.languages.is_empty() {
                vec![String::new()]
            } else {
                compiled.rule.languages.clone()
            };
            for key in keys {
                buckets.entry(key).or_default().push(Arc::clone(&compiled));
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
    /// matching rule id; the column is 1-based and counted in
    /// characters. Comment lines are filtered by the caller. Secret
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
            if let Some(min_entropy) = compiled.rule.min_entropy {
                // Entropy-gated rule: the candidate is the
                // captured literal when the pattern captures one,
                // the whole match otherwise. The threshold adapts
                // to the observed alphabet: a hex alphabet tops
                // out at log2(16) = 4 bits per character, so a
                // fixed 4.5 would make every hex key (an AES-256
                // key in hex, the textbook case) undetectable.
                let Some(captures) = compiled.regex().captures(line) else {
                    continue;
                };
                let literal = captures
                    .iter()
                    .skip(1)
                    .flatten()
                    .last()
                    .map(|m| m.as_str())
                    .unwrap_or_else(|| captures.get(0).map(|m| m.as_str()).unwrap_or_default());
                if literal.chars().count() < 16 {
                    continue;
                }
                let threshold = if literal.bytes().all(|b| b.is_ascii_hexdigit()) {
                    min_entropy.min(3.2)
                } else {
                    min_entropy
                };
                if shannon_entropy(literal) < threshold {
                    continue;
                }
                let column = captures
                    .get(0)
                    .map(|m| line[..m.start()].chars().count() + 1)
                    .unwrap_or(1);
                let secret = if compiled.rule.secret {
                    Some((
                        compiled
                            .rule
                            .kind
                            .clone()
                            .unwrap_or_else(|| "secret".to_string()),
                        literal.chars().count() as u32,
                    ))
                } else {
                    None
                };
                out.push(LineMatch {
                    rule: compiled,
                    column,
                    span: captures
                        .get(0)
                        .map(|m| (m.start(), m.end()))
                        .unwrap_or((0, 0)),
                    excerpt: String::new(),
                    secret,
                    secret_bytes: Some(literal.to_string()),
                });
            } else if let Some(m) = compiled.regex().find(line) {
                let column = line[..m.start()].chars().count() + 1;
                let excerpt: String = m.as_str().chars().take(80).collect();
                let secret = if compiled.rule.secret {
                    Some((
                        compiled
                            .rule
                            .kind
                            .clone()
                            .unwrap_or_else(|| "secret".to_string()),
                        excerpt.chars().count() as u32,
                    ))
                } else {
                    None
                };
                out.push(LineMatch {
                    rule: compiled,
                    column,
                    span: (m.start(), m.end()),
                    excerpt,
                    secret,
                    secret_bytes: None,
                });
            }
        }
        out
    }
}

// One clause: a disjunction of byte strings. A match of the analyzed
// expression contains at least one of them as a substring.
type Clause = Vec<Vec<u8>>;
// One branch: a conjunction of clauses. A match of the analyzed
// expression satisfies every clause of the branch, each by at least
// one of its literals. An empty branch holds vacuously: an
// alternative that can match without any literal.
type Branch = Vec<Clause>;

/// Upper bound on the literals of one clause, the point where a
/// clause costs more to match than the regexes it saves. Same order
/// as the extractor defaults of `regex-syntax`.
const MAX_LITERALS: usize = 250;
/// Upper bound on the members of a character class listed as
/// literals. Larger classes match too much of ordinary text to be
/// worth a literal each, and would blow up any run they enter.
const MAX_CLASS: usize = 32;

/// The mandatory-literal branches of a rule pattern: each a
/// conjunction of disjunctions such that every match of the pattern
/// satisfies every clause of at least one of them, each clause by at
/// least one of its literals. A file - then a line - that satisfies
/// no branch of a rule cannot match it, so the engine never runs the
/// rule's regex.
///
/// The clauses are extracted by a conservative walk of the
/// `regex-syntax` HIR - the parser the `regex` crate itself uses,
/// with the same flags, so extraction and matching cannot disagree on
/// semantics:
///
/// - a literal contributes itself; a class small enough to list
///   contributes its members (a match of a class is exactly one of
///   them);
/// - a concatenation conjoins: every element must match, so the
///   clauses of all its elements hold at once. Adjacent
///   single-character elements are first cross-multiplied into one
///   longer clause (a match contains one full element of the cross
///   product), stopping where the product would exceed
///   [`MAX_LITERALS`];
/// - an alternation keeps one clause: the union of the tightest
///   clause of each of its alternatives (a match takes exactly one
///   alternative, so the literal it must contain is one of that
///   union). An alternative that can match without any usable
///   literal - an optional element, an anchor, an oversized class,
///   a class of single bytes - makes the whole group demand nothing;
/// - a repetition with a minimum of at least one contains a match of
///   its sub-expression, so it keeps its clauses; one with a minimum
///   of zero can be empty and demands nothing.
///
/// Case-insensitive classes arrive from the parser already expanded
/// to the byte strings the regex matches (`(?i)s` yields `s`, `S` and
/// U+017F), so no folding of the scanned text is needed. A clause
/// whose union grows past the cap is progressively truncated to a
/// common prefix length - a match that contains a literal contains
/// its prefix too - and a union that stays over the cap even as
/// single bytes is dropped, which only weakens the prefilter. A
/// clause holding a literal shorter than two bytes is dropped for
/// the same reason: it never carries a rejection, while every
/// occurrence of its byte costs the automaton a hit.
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
    // A top-level alternation keeps one branch per alternative: a
    // match takes exactly one of them, and demanding that one
    // branch's clauses all hold keeps the alternatives from opening
    // each other's gates. Any other shape yields the single branch
    // of its own conjunction.
    let branches = match hir.kind() {
        HirKind::Alternation(children) => children.iter().map(hir_clauses).collect::<Vec<_>>(),
        _ => vec![hir_clauses(&hir)],
    };
    // A clause holding a literal shorter than two bytes is dropped:
    // such a literal is satisfied by nearly every line, so it never
    // carries a rejection, while every occurrence of its byte costs
    // the automaton a hit. Dropping a clause only weakens the branch.
    branches
        .into_iter()
        .map(|branch| {
            branch
                .into_iter()
                .filter(|clause| clause.iter().all(|literal| literal.len() >= 2))
                .collect()
        })
        .collect()
}

/// The walk itself. See [`required_clauses`] for the soundness rules.
fn hir_clauses(hir: &Hir) -> Branch {
    match hir.kind() {
        // The empty expression and look-around anchors match without
        // consuming anything, so they demand no literal.
        HirKind::Empty | HirKind::Look(_) => Branch::new(),
        HirKind::Literal(literal) => {
            if literal.0.is_empty() {
                Branch::new()
            } else {
                vec![vec![literal.0.to_vec()]]
            }
        }
        HirKind::Class(class) => match class_literals(class) {
            Some(members) => vec![members],
            None => Branch::new(),
        },
        HirKind::Repetition(repetition) => {
            if repetition.min == 0 {
                Branch::new()
            } else {
                hir_clauses(&repetition.sub)
            }
        }
        HirKind::Capture(capture) => hir_clauses(&capture.sub),
        HirKind::Concat(children) => concat_clauses(children),
        HirKind::Alternation(children) => alternation_clauses(children),
    }
}

/// The members of a class, each as its own literal: a match of the
/// class is exactly one member, so it contains it. `None` when the
/// class is empty or has more than [`MAX_CLASS`] members.
fn class_literals(class: &Class) -> Option<Clause> {
    let mut literals = Clause::new();
    match class {
        Class::Unicode(cls) => {
            let mut count = 0usize;
            for range in cls.iter() {
                count += (range.end() as u32 - range.start() as u32 + 1) as usize;
                if count > MAX_CLASS {
                    return None;
                }
            }
            for range in cls.iter() {
                for ch in range.start()..=range.end() {
                    let mut bytes = [0u8; 4];
                    literals.push(ch.encode_utf8(&mut bytes).as_bytes().to_vec());
                }
            }
        }
        Class::Bytes(cls) => {
            let mut count = 0usize;
            for range in cls.iter() {
                count += range.end() as usize - range.start() as usize + 1;
                if count > MAX_CLASS {
                    return None;
                }
            }
            for range in cls.iter() {
                for byte in range.start()..=range.end() {
                    literals.push(vec![byte]);
                }
            }
        }
    }
    if literals.is_empty() {
        None
    } else {
        Some(literals)
    }
}

/// The single-character elements of a concatenation that can join a
/// literal run: a literal string (one multi-byte member) or a class
/// small enough to list. Everything else breaks the run.
fn run_members(hir: &Hir) -> Option<Clause> {
    match hir.kind() {
        HirKind::Literal(literal) if !literal.0.is_empty() => Some(vec![literal.0.to_vec()]),
        HirKind::Class(class) => class_literals(class),
        _ => None,
    }
}

/// The clauses of a concatenation: the run clauses of its adjacent
/// single-character elements and the clauses of its other elements,
/// all conjoined - every element must match, so every clause holds.
fn concat_clauses(children: &[Hir]) -> Branch {
    let mut branch = Branch::new();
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
                    branch.push(std::mem::take(&mut run));
                    run = members;
                }
            }
            None => {
                if !run.is_empty() {
                    branch.push(std::mem::take(&mut run));
                }
                branch.extend(hir_clauses(child));
            }
        }
    }
    if !run.is_empty() {
        branch.push(run);
    }
    branch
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
            crossed.push(literal);
        }
    }
    *run = crossed;
}

/// Rank two clauses: the one with longer literals wins - longer
/// literals are rarer in ordinary code, so they reject more - and
/// among equals the smaller clause wins.
fn better(a: &Clause, b: &Clause) -> std::cmp::Ordering {
    let shortest = |clause: &Clause| {
        clause
            .iter()
            .map(|literal| literal.len())
            .min()
            .unwrap_or(0)
    };
    shortest(a).cmp(&shortest(b)).then(b.len().cmp(&a.len()))
}

/// The clause of an alternation: the union of the tightest clause of
/// each alternative. A match takes exactly one alternative, so it
/// contains that alternative's clause, hence one literal of the
/// union. An alternative without a usable clause - one that can match
/// without a literal, or with nothing but single-byte literals -
/// makes the whole group demand nothing, and a union that will not
/// fit even as single bytes is dropped: both only weaken the
/// prefilter.
fn alternation_clauses(children: &[Hir]) -> Branch {
    let mut chosen: Vec<Clause> = Vec::with_capacity(children.len());
    for child in children {
        // Only a clause free of literals shorter than two bytes can
        // carry a rejection: a shorter one is satisfied by nearly
        // every line while every occurrence of its byte costs the
        // automaton a hit. An alternative with no such clause makes
        // the whole group demand nothing.
        match hir_clauses(child)
            .into_iter()
            .filter(|clause| clause.iter().all(|literal| literal.len() >= 2))
            .max_by(better)
        {
            Some(clause) => chosen.push(clause),
            None => return Branch::new(),
        }
    }
    match union_literals(&chosen) {
        Some(clause) => vec![clause],
        None => Branch::new(),
    }
}

/// Union the given clauses into one, deduplicated. A union over the
/// cap is truncated to a common prefix length, which keeps it sound:
/// a match that contains a literal contains its prefix. `None` when
/// the union stays over the cap even as single bytes.
fn union_literals(clauses: &[Clause]) -> Option<Clause> {
    let mut all: Clause = clauses.iter().flatten().cloned().collect();
    for keep in [usize::MAX, 4, 3, 2, 1] {
        if keep != usize::MAX {
            for literal in &mut all {
                literal.truncate(keep);
            }
        }
        all.sort_unstable();
        all.dedup();
        if all.len() <= MAX_LITERALS {
            return Some(all);
        }
    }
    None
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
}

impl BucketFilter {
    fn new(rules: &[Arc<CompiledRule>]) -> Self {
        // One automaton pattern per distinct literal, shared across
        // the rules, branches and clauses that carry it. The pattern
        // is the literal folded to ASCII lowercase and the automaton
        // matches ASCII case-insensitively, so the case variants the
        // extractor expanded from a case-insensitive class collapse
        // into one pattern; the non-ASCII fold variants the regex
        // itself matches (U+017F for `s`) keep their own bytes and
        // their own patterns. Every variant of every literal is
        // still found, so the prefilter stays sound.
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
            to_confirm: false,
            profiles: Vec::new(),
            alternatives: Vec::new(),
        }
    }

    /// Clauses of a pattern that walks to a single branch, for
    /// comparison: one entry per clause, literals sorted and made
    /// printable.
    fn clauses_of(pattern: &str) -> Vec<Vec<String>> {
        let branches = required_clauses(pattern);
        assert_eq!(branches.len(), 1, "the pattern walks to one branch");
        branches
            .into_iter()
            .next()
            .unwrap()
            .into_iter()
            .map(|mut clause| {
                clause.sort();
                clause
                    .iter()
                    .map(|literal| String::from_utf8_lossy(literal).into_owned())
                    .collect()
            })
            .collect()
    }

    /// The extractor keeps only mandatory clauses: optional groups
    /// and quantifiers with a zero minimum demand nothing, and the
    /// clauses of a concatenation all hold at once.
    #[test]
    fn extractor_keeps_only_mandatory_literals() {
        // `md` and `5` are mandatory; `(?:\b|_)`, `(?:hex)?` and
        // `\s*` are not, and the single-byte clauses (`5`, `(`) are
        // pruned: they never carry a rejection.
        assert_eq!(
            clauses_of(r"(?i)(?:\b|_)md[-_]?5(?:hex)?\s*\("),
            vec![vec!["MD", "Md", "mD", "md"]]
        );
        // One clause per mandatory element of the concatenation,
        // each with its case variants.
        let clauses = clauses_of(r"(?i)\b(?:512|768)\s*-?\s*bits?\b[^\n]{0,40}\b(?:rsa|dsa)\b");
        assert_eq!(clauses.len(), 3);
        assert_eq!(clauses[0], vec!["512", "768"]);
        assert!(clauses[1].iter().all(|lit| lit.len() == 3));
        assert!(clauses[1].contains(&"bit".to_string()));
        assert!(clauses[2].contains(&"rsa".to_string()));
        assert!(clauses[2].contains(&"dsa".to_string()));
        // A mandatory alternation unions the clauses of its
        // alternatives; an optional group demands nothing.
        assert_eq!(clauses_of(r"ab(?:bc|cd)?de"), vec![vec!["ab"], vec!["de"]]);
        // A class too large to list and nothing else mandatory: no
        // usable clause, the rule always passes the prefilter.
        let branches = required_clauses(r"[A-Za-z0-9+/=._-]{16,}");
        assert!(branches.iter().all(Branch::is_empty));
    }

    /// A top-level alternation keeps one branch per alternative: a
    /// match takes exactly one of them, so the literals of one
    /// alternative never open the gate of another.
    #[test]
    fn top_level_alternation_keeps_branches() {
        let branches = required_clauses(r"\bmd5\(|weak::md5");
        assert_eq!(branches.len(), 2);
        // Branch one: the adjacent literals merge into one
        // `md5(` run.
        assert_eq!(branches[0], vec![vec![b"md5(".to_vec()]]);
        // Branch two: one `weak::md5` run.
        assert_eq!(branches[1], vec![vec![b"weak::md5".to_vec()]]);
    }

    /// Case-insensitive classes arrive expanded to every byte string
    /// the regex matches, including the Unicode simple-fold variants
    /// that reach into the pattern's own alphabet (`(?i)s` also
    /// matches U+017F), so the automaton matches raw text without
    /// any folding of its own.
    #[test]
    fn extractor_expands_case_variants() {
        let clauses = clauses_of(r"(?i)\bsecrets?\b");
        assert_eq!(clauses.len(), 1);
        assert!(clauses[0].contains(&"secret".to_string()));
        assert!(clauses[0].contains(&"Secret".to_string()));
        assert!(clauses[0].contains(&"\u{17f}ecret".to_string()));
    }

    /// A nested alternation unions the tightest clause of each of
    /// its alternatives, and a union that grows past the cap is
    /// truncated to a common prefix length rather than dropped:
    /// every literal stays, shortened, and a match that contains a
    /// literal contains its prefix.
    #[test]
    fn alternation_unions_and_truncates() {
        // Branches short enough to fit whole.
        let clauses = clauses_of(r"(?:\b|_)(?:secp256[kr]1|prime256v1|nistp256)(?:\b|_)");
        assert_eq!(clauses.len(), 1);
        for literal in ["nistp256", "prime256v1", "secp256k1", "secp256r1"] {
            assert!(clauses[0].contains(&literal.to_string()), "{literal}");
        }
        // Nine case-expanded alternatives overflow the cap and come
        // back as four-byte prefixes.
        let clauses =
            clauses_of(r"(?i)\b(?:alpha|bravo|charlie|delta|echo|foxtrot|golf|hotel|india)\b");
        assert_eq!(clauses.len(), 1);
        assert!(clauses[0].len() <= MAX_LITERALS);
        assert!(clauses[0].iter().all(|literal| literal.len() == 4));
        assert!(clauses[0].contains(&"char".to_string()));
        assert!(clauses[0].contains(&"foxt".to_string()));
    }

    /// A concatenation cross-multiplies adjacent single-character
    /// elements into one longer clause: `random.` with its case
    /// variants, then the two clauses of the factored alternation.
    #[test]
    fn concatenation_crosses_runs() {
        // The parser factors the common prefix of the alternatives,
        // so the group contributes the `rand` run clause and the
        // `(?:om|int)` union clause, in addition to the `random.`
        // run; the single-byte `(` clause is pruned.
        let clauses = required_clauses(r"(?i)\brandom\.(random|randint)\s*\(");
        assert_eq!(clauses.len(), 1);
        let clauses = &clauses[0];
        assert_eq!(clauses.len(), 3);
        assert!(
            clauses[0]
                .iter()
                .all(|literal| literal.len() == "random.".len())
        );
        assert!(clauses[0].iter().any(|literal| literal == b"random."));
        assert!(
            clauses[1]
                .iter()
                .all(|literal| literal.len() == "rand".len())
        );
        assert!(clauses[1].iter().any(|literal| literal == b"rand"));
        assert!(clauses[2].iter().any(|literal| literal == b"om"));
        assert!(clauses[2].iter().any(|literal| literal == b"int"));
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
