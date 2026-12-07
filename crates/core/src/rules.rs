//! Detection rules: versioned data, embedded at compile time.
//!
//! Rules live in `crates/core/rules/*.toml`, are embedded with
//! `include_str!` and deserialized at startup. Adding a rule means
//! editing TOML, not code; the rule table tests in `tests/` freeze the
//! expected behavior.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use regex::Regex;
use serde::Deserialize;

use crate::models::{PqcState, Severity};

/// Version of the embedded rule set, bumped when rules change behavior.
pub const RULES_VERSION: &str = "2026-12.5";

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

/// Optional syntax-tree block of a rule
/// (docs/arbitration-syntax-tree.md, section 5): `analysis` names
/// the tree analysis that can confirm, enrich or suppress the
/// rule's regex findings, `suppress_in` lists the node contexts a
/// finding is suppressed in. Phase 1 parses and validates the
/// table; no rule carries one yet, and the behavior of every
/// existing rule is unchanged until one opts in.
#[derive(Debug, Clone, Deserialize)]
pub struct TreeSpec {
    /// Name of the tree analysis the rule opts into, a lowercase
    /// snake_case identifier (for instance `jca_keypair` or
    /// `positional_size`).
    pub analysis: String,
    /// Node contexts a finding is suppressed in (for instance
    /// `["string", "comment"]`); the discrimination analysis makes
    /// it the default for every rule in phase 2.
    #[serde(default)]
    pub suppress_in: Vec<String>,
}

/// Node contexts the tree classifies a finding into
/// (docs/arbitration-syntax-tree.md, section 5a); the only values
/// `suppress_in` accepts.
pub const KNOWN_TREE_CONTEXTS: &[&str] = &["string", "comment", "code"];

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
    /// Optional syntax-tree block (arbitration section 5). None is
    /// every rule's state today: the tree pass changes no rule's
    /// behavior until the rule opts in.
    #[serde(default)]
    pub tree: Option<TreeSpec>,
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
        validate_tree(rule)?;
    }
    Ok(rules)
}

/// Validate a rule's optional syntax-tree block (arbitration
/// section 5): the analysis name is a lowercase snake_case
/// identifier and every suppressed context is one the tree actually
/// classifies into. A block a phase 2 analysis would silently
/// misread must fail at startup, never at scan time.
fn validate_tree(rule: &Rule) -> Result<(), RuleError> {
    let Some(spec) = &rule.tree else {
        return Ok(());
    };
    let valid_name = !spec.analysis.is_empty()
        && spec
            .analysis
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase())
        && spec
            .analysis
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if !valid_name {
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
    /// Mandatory-literal branches of the pattern (see
    /// [`extract_branches`]); shared by every language filter the
    /// rule belongs to.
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
/// Instead, the engine now exploits a structural property of the
/// rule table: every pattern provably contains mandatory literals -
/// every possible match of every rule contains at least one of the
/// literal runs of one of its top-level branches. `extract_branches`
/// extracts those runs conservatively (unclear syntax never yields a
/// clause, and a rule with no clause always passes), so a file or a
/// line whose folded text satisfies no branch conjunction of any
/// rule cannot match anything, and no regex is ever run on it. A
/// small Aho-Corasick automaton over the folded literals does that
/// check in one pass; per-rule `Regex` objects compile lazily on
/// first hit. The result: a clean file never touches a single regex
/// object, so no walker thread ever grows a regex cache, and peak
/// memory no longer scales with threads. Measured on the 100,000
/// file performance corpus: 80 MB down to about 11 MB at default
/// threads, with the same report and the same wall time.
///
/// Folding: patterns are matched case-insensitively by several
/// rules, so the scan folds both sides to ASCII lowercase. The only
/// non-ASCII characters whose Unicode simple case folding maps into
/// the ASCII range are U+017F (LONG S, folds to `s`) and U+212A
/// (KELVIN SIGN, folds to `k`); the scanner folds those two
/// sequences on the fly, which keeps the prefilter sound for any
/// valid UTF-8 input.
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
            let branches = extract_branches(&rule.pattern);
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

/// One clause of a branch: a disjunction of literals. A branch is a
/// conjunction of clauses; a pattern matches only if one of its
/// branches has every clause satisfied, each by at least one of its
/// literals.
type Clause = Vec<String>;
type Branch = Vec<Clause>;

/// Extract the mandatory-literal branches of a pattern, top-level
/// alternation by top-level alternation.
///
/// Soundness contract: whenever the pattern matches a text, at
/// least one returned branch has every clause satisfied by the
/// match. The extractor is conservative wherever the syntax is
/// unclear: unclear constructs never add a clause (dropping a clause
/// only weakens the prefilter), and a pattern whose branch carries
/// no clause simply always passes. Only elements that cannot be
/// skipped (a literal run without a `{0,..}`-style quantifier, a
/// group with a minimum repetition of one) contribute clauses; the
/// last character of a run made optional by `?`/`*`/`{0,..}` is
/// dropped from the run, because the match may omit it.
fn extract_branches(pattern: &str) -> Vec<Branch> {
    let bytes = pattern.as_bytes();
    match split_alternation(bytes, 0, bytes.len()) {
        Some(branches) => branches
            .into_iter()
            .map(|(start, end)| {
                let mut branch = Branch::new();
                let mut i = start;
                parse_sequence(bytes, &mut i, end, &mut branch);
                branch
            })
            .collect(),
        // Unbalanced delimiters cannot happen - the pattern was
        // compiled for validation - but bailing out to one empty
        // branch (a rule that always passes the prefilter) keeps
        // this sound even if they did: an empty branch satisfies
        // every clause vacuously.
        None => vec![Branch::new()],
    }
}

/// True for escape letters that never denote a literal character.
fn is_class_escape(byte: u8) -> bool {
    matches!(
        byte,
        b's' | b'S'
            | b'd'
            | b'D'
            | b'w'
            | b'W'
            | b'b'
            | b'B'
            | b'A'
            | b'z'
            | b'p'
            | b'P'
            | b'x'
            | b'u'
            | b'U'
            | b'h'
            | b'H'
            | b'1'..=b'9'
    )
}

/// Append the clauses of one sequence, from `*i` to `end`, to
/// `branch`. See [`extract_branches`] for the soundness rules.
fn parse_sequence(bytes: &[u8], i: &mut usize, end: usize, branch: &mut Branch) {
    while *i < end {
        let byte = bytes[*i];
        match byte {
            b'(' => parse_group(bytes, i, end, branch),
            b'[' => {
                skip_class(bytes, i, end);
                skip_quantifier(bytes, i, end);
            }
            b'.' => {
                *i += 1;
                skip_quantifier(bytes, i, end);
            }
            b'\\' if *i + 1 < end && is_class_escape(bytes[*i + 1]) => {
                *i += 2;
                skip_quantifier(bytes, i, end);
            }
            b'^' | b'$' => {
                *i += 1;
                skip_quantifier(bytes, i, end);
            }
            b'\\' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                parse_literal_run(bytes, i, end, branch)
            }
            // Any other punctuation: a literal in the pattern, but
            // treating it as a run boundary only weakens the
            // prefilter. Quantifier-looking bytes after it are
            // consumed so they do not attach to the next run.
            _ => {
                *i += 1;
                skip_quantifier(bytes, i, end);
            }
        }
    }
}

/// Parse one mandatory literal run starting at `*i`: literal
/// characters, escaped punctuation and escaped control characters,
/// ending at the first construct that is none of those. The run
/// becomes a clause of `branch`, minus its last character when the
/// trailing quantifier makes that character optional.
fn parse_literal_run(bytes: &[u8], i: &mut usize, end: usize, branch: &mut Branch) {
    let mut run: Vec<u8> = Vec::new();
    while *i < end {
        let byte = bytes[*i];
        if byte == b'\\' {
            if *i + 1 >= end {
                break;
            }
            let escaped = bytes[*i + 1];
            if is_class_escape(escaped) {
                break;
            }
            match escaped {
                b'n' => run.push(b'\n'),
                b't' => run.push(b'\t'),
                b'r' => run.push(b'\r'),
                b'a' => run.push(0x07),
                b'f' => run.push(0x0C),
                b'v' => run.push(0x0B),
                b'e' => run.push(0x1B),
                b'0' => run.push(0x00),
                // An escaped alphanumeric with no known meaning:
                // not a literal, and the pattern syntax is unclear
                // enough to end the run here.
                _ if escaped.is_ascii_alphanumeric() => break,
                // Escaped punctuation: a literal character.
                _ => run.push(escaped),
            }
            *i += 2;
            continue;
        }
        if byte.is_ascii_alphanumeric() || byte == b'_' {
            run.push(byte);
            *i += 1;
            continue;
        }
        break;
    }
    let min = peek_quantifier_min(bytes, *i, end);
    skip_quantifier(bytes, i, end);
    if run.is_empty() {
        return;
    }
    // An optional trailing character is not part of the mandatory
    // run: `bits?` always contains `bit`, but not necessarily `bits`.
    // A run the quantifier makes wholly optional (`a?`) demands
    // nothing at all.
    if min == 0 {
        if run.len() < 2 {
            return;
        }
        run.pop();
    }
    branch.push(vec![fold_literal(&run)]);
}

/// Parse a group at `(`: a plain, non-capturing or flag-scoped group,
/// possibly with alternatives inside, and its quantifier. Mandatory
/// groups contribute their clauses to `branch`; mandatory
/// alternations contribute one clause listing every literal of every
/// alternative (a match takes one alternative, so one of those
/// literals must be present); optional groups contribute nothing.
fn parse_group(bytes: &[u8], i: &mut usize, end: usize, branch: &mut Branch) {
    let Some(close) = find_group_close(bytes, *i, end) else {
        // Unbalanced: give up on the whole enclosing branch.
        *i = end;
        branch.clear();
        return;
    };
    let mut inner_start = *i + 1;
    if bytes.get(inner_start) == Some(&b'?') {
        // Flag group: `(?i)` stands alone, `(?i:...)` scopes flags.
        let mut j = inner_start + 1;
        while j < close && bytes[j] != b':' && bytes[j] != b')' {
            j += 1;
        }
        if j >= close || bytes[j] == b')' {
            // Pure flag group: no content to parse.
            *i = close + 1;
            skip_quantifier(bytes, i, end);
            return;
        }
        inner_start = j + 1;
    }
    let Some(alternatives) = split_alternation(bytes, inner_start, close) else {
        *i = end;
        branch.clear();
        return;
    };
    let mut alternative_branches: Vec<Branch> = Vec::new();
    for (start, stop) in alternatives {
        let mut alternative = Branch::new();
        let mut k = start;
        parse_sequence(bytes, &mut k, stop, &mut alternative);
        alternative_branches.push(alternative);
    }
    let min = peek_quantifier_min(bytes, close + 1, end);
    *i = close + 1;
    skip_quantifier(bytes, i, end);
    if min == 0 {
        // Optional group: its content is never required.
        return;
    }
    if alternative_branches.len() == 1 {
        // A mandatory sequence: every clause of the content holds.
        branch.append(&mut alternative_branches[0]);
        return;
    }
    // A mandatory alternation: a match takes one of the alternatives,
    // and that alternative then satisfies ALL of its clauses - so
    // one clause of each alternative is a necessary condition.
    // Keeping one clause per alternative (its longest-literal one)
    // instead of the union of everything keeps the prefilter tight:
    // the union would let a short literal of one alternative
    // (a bare digit, say) open the gate for every other.
    // An alternative without a clause can match without any literal,
    // so the group then demands nothing.
    if alternative_branches.iter().any(Branch::is_empty) {
        return;
    }
    let mut literals: Vec<String> = Vec::new();
    for alternative in &alternative_branches {
        let chosen = alternative
            .iter()
            .max_by_key(|clause| clause.iter().map(String::len).max().unwrap_or(0))
            .expect("a non-empty alternative holds at least one clause");
        literals.extend(chosen.iter().cloned());
    }
    if !literals.is_empty() {
        branch.push(literals);
    }
}

/// Skip a `[...]` class starting at `*i`, honoring escapes and the
/// `^]` first-character exceptions. Leaves `*i` on the byte after
/// the closing bracket, or at `end`.
fn skip_class(bytes: &[u8], i: &mut usize, end: usize) {
    *i += 1; // the opening '['
    if *i < end && bytes[*i] == b'^' {
        *i += 1;
    }
    if *i < end && bytes[*i] == b']' {
        *i += 1;
    }
    while *i < end && bytes[*i] != b']' {
        if bytes[*i] == b'\\' {
            *i += 1;
        }
        *i += 1;
    }
    if *i < end {
        *i += 1; // the closing ']'
    }
}

/// The minimum repetition of the quantifier at `*i`, or 1 when there
/// is no quantifier.
fn peek_quantifier_min(bytes: &[u8], i: usize, end: usize) -> u32 {
    match bytes.get(i) {
        Some(b'*') | Some(b'?') => 0,
        Some(b'+') => 1,
        Some(b'{') => {
            let mut j = i + 1;
            let mut digits = 0u32;
            while j < end && bytes[j].is_ascii_digit() {
                digits = digits * 10 + (bytes[j] - b'0') as u32;
                j += 1;
            }
            // Only a well-formed `{m,n}` / `{m,}` / `{m}` counts as a
            // quantifier; a bare `{` is a literal brace. `{0}` and
            // `{0,n}` are optional repetitions.
            if j < end && (bytes[j] == b'}' || bytes[j] == b',') {
                digits
            } else {
                1
            }
        }
        _ => 1,
    }
}

/// Skip the quantifier at `*i`, if any.
fn skip_quantifier(bytes: &[u8], i: &mut usize, end: usize) {
    match bytes.get(*i) {
        Some(b'*') | Some(b'+') | Some(b'?') => *i += 1,
        Some(b'{') => {
            let mut j = *i + 1;
            while j < end && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j < end && bytes[j] == b',' {
                j += 1;
            }
            while j < end && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j < end && bytes[j] == b'}' {
                j += 1;
                if j < end && bytes[j] == b'?' {
                    j += 1; // lazy repetition
                }
                *i = j;
            }
        }
        _ => {}
    }
}

/// Find the closing parenthesis of the group that opens at `start`.
fn find_group_close(bytes: &[u8], start: usize, end: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = start;
    while i < end {
        match bytes[i] {
            b'\\' => i += 1,
            b'[' => {
                let mut class = i + 1;
                if class < end && bytes[class] == b'^' {
                    class += 1;
                }
                if class < end && bytes[class] == b']' {
                    class += 1;
                }
                while class < end && bytes[class] != b']' {
                    if bytes[class] == b'\\' {
                        class += 1;
                    }
                    class += 1;
                }
                i = class;
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Split a range into its top-level alternation branches, or None
/// when the range holds unbalanced delimiters (the caller then gives
/// up on the whole rule). Escapes and classes are respected.
fn split_alternation(bytes: &[u8], start: usize, end: usize) -> Option<Vec<(usize, usize)>> {
    let mut branches = Vec::new();
    let mut branch_start = start;
    let mut depth = 0usize;
    let mut i = start;
    while i < end {
        match bytes[i] {
            b'\\' => i += 1,
            b'[' => {
                let mut class = i + 1;
                if class < end && bytes[class] == b'^' {
                    class += 1;
                }
                if class < end && bytes[class] == b']' {
                    class += 1;
                }
                while class < end && bytes[class] != b']' {
                    if bytes[class] == b'\\' {
                        class += 1;
                    }
                    class += 1;
                }
                if class >= end {
                    return None; // unterminated class
                }
                i = class;
            }
            b'(' => depth += 1,
            b')' => {
                if depth == 0 {
                    return None; // unbalanced group
                }
                depth -= 1;
            }
            b'|' if depth == 0 => {
                branches.push((branch_start, i));
                branch_start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if depth != 0 {
        return None; // unbalanced group
    }
    branches.push((branch_start, end));
    Some(branches)
}

/// Fold a literal to the comparison alphabet: ASCII lowercase. The
/// scan folds the text the same way, so the two sides meet.
fn fold_literal(run: &[u8]) -> String {
    run.iter()
        .map(|b| b.to_ascii_lowercase())
        .collect::<Vec<u8>>()
        .into_iter()
        .map(|b| b as char)
        .collect()
}

/// The merged prefilter of one language: its rules, the literal
/// index over their clauses, and a small Aho-Corasick automaton that
/// finds the literals of a text in one pass. The automaton is a
/// class-based full DFA: each byte maps to a class of the literal
/// alphabet (plus one "other" class), transitions live in one flat
/// table with a power-of-two stride, and the high bit of a table
/// entry marks that the target state carries literal ids - so the
/// scan pays one table load per byte and touches the output lists
/// only when a literal is actually found.
struct BucketFilter {
    rules: Vec<Arc<CompiledRule>>,
    /// Per rule: branch -> clause -> literal ids.
    clause_ids: Vec<Vec<Vec<Vec<u32>>>>,
    /// Byte -> class of its folded form.
    class_of: [u8; 256],
    /// Flattened transitions: state * stride + class -> next state
    /// with the high bit set when the target state has outputs.
    goto: Vec<u32>,
    /// State -> literal ids found there (own and via fail links).
    output: Vec<Vec<u32>>,
    /// Power-of-two row stride of `goto`.
    stride: usize,
    literals: usize,
}

/// The high bit of a `goto` entry: the target state carries outputs.
const HAS_OUTPUT: u32 = 0x8000_0000;
const STATE_MASK: u32 = 0x7fff_ffff;

impl BucketFilter {
    fn new(rules: &[Arc<CompiledRule>]) -> Self {
        // Collect the literal alphabet and give each distinct folded
        // literal an id.
        let mut literal_ids: HashMap<Vec<u8>, u32> = HashMap::new();
        let mut clause_ids: Vec<Vec<Vec<Vec<u32>>>> = Vec::new();
        for compiled in rules {
            let mut rule_branches = Vec::new();
            for branch in &compiled.branches {
                let mut branch_clauses = Vec::new();
                for clause in branch {
                    let mut ids = Vec::new();
                    for literal in clause {
                        let key = literal
                            .as_bytes()
                            .iter()
                            .map(|b| b.to_ascii_lowercase())
                            .collect::<Vec<u8>>();
                        let next = literal_ids.len() as u32;
                        let id = *literal_ids.entry(key).or_insert(next);
                        ids.push(id);
                    }
                    branch_clauses.push(ids);
                }
                rule_branches.push(branch_clauses);
            }
            clause_ids.push(rule_branches);
        }
        let literals = literal_ids.len();
        // Classes: one per distinct literal byte, plus one for
        // everything else. Upper-case bytes fold into the class of
        // their lower-case form.
        let mut class_of = [0u8; 256];
        let mut byte_classes: HashMap<u8, u8> = HashMap::new();
        for (literal, _) in literal_ids.iter() {
            for &byte in literal {
                let next = byte_classes.len() as u8;
                byte_classes.entry(byte).or_insert(next);
            }
        }
        let other = byte_classes.len() as u8;
        for byte in 0..256u32 {
            let folded = (byte as u8).to_ascii_lowercase();
            class_of[byte as usize] = *byte_classes.get(&folded).unwrap_or(&other);
        }
        let classes = byte_classes.len() + 1;
        let stride = classes.next_power_of_two();
        // Build the trie over class sequences, then turn it into a
        // full DFA with a breadth-first pass: missing edges follow
        // the fail links, outputs accumulate along them. State 0 is
        // the root; a missing edge and an edge to the root are the
        // same thing, which is why 0 doubles as "no transition".
        const NONE: u32 = 0;
        let mut trie: Vec<Vec<u32>> = vec![vec![NONE; classes]; 1];
        let mut output: Vec<Vec<u32>> = vec![Vec::new()];
        let mut fail: Vec<u32> = vec![0];
        for (literal, &id) in literal_ids.iter() {
            let mut state = 0usize;
            for &byte in literal {
                let class = byte_classes[&byte] as usize;
                if trie[state][class] == NONE {
                    trie.push(vec![NONE; classes]);
                    output.push(Vec::new());
                    fail.push(0);
                    trie[state][class] = (trie.len() - 1) as u32;
                }
                state = trie[state][class] as usize;
            }
            output[state].push(id);
        }
        let mut queue = std::collections::VecDeque::new();
        for &target in trie[0].iter().take(classes) {
            if target != NONE {
                fail[target as usize] = 0;
                queue.push_back(target as usize);
            }
        }
        while let Some(state) = queue.pop_front() {
            let fail_state = fail[state] as usize;
            // The class index reaches into the current row, the fail
            // row and the child row at once; a plain index loop is
            // the honest shape of the algorithm.
            #[allow(clippy::needless_range_loop)]
            for class in 0..classes {
                let child = trie[state][class];
                if child != NONE {
                    let child = child as usize;
                    fail[child] = trie[fail_state][class];
                    let inherited = output[fail[child] as usize].clone();
                    output[child].extend_from_slice(&inherited);
                    queue.push_back(child);
                } else {
                    trie[state][class] = trie[fail_state][class];
                }
            }
        }
        // Flatten with the output flag folded into each entry.
        let mut goto = Vec::with_capacity(trie.len() * stride);
        for row in &trie {
            for class in 0..stride {
                let target = if class < classes { row[class] } else { row[0] };
                let entry = if target != 0 && !output[target as usize].is_empty() {
                    target | HAS_OUTPUT
                } else {
                    target
                };
                goto.push(entry);
            }
        }
        Self {
            rules: rules.to_vec(),
            clause_ids,
            class_of,
            goto,
            output,
            stride,
            literals,
        }
    }

    /// The set of literals of the folded text, as a bitset.
    fn scan(&self, text: &str) -> Vec<u64> {
        let mut present = vec![0u64; self.literals / 64 + 1];
        let bytes = text.as_bytes();
        let len = bytes.len();
        let class_of = &self.class_of;
        let stride = self.stride;
        let mut state = 0usize;
        let mut i = 0;
        while i < len {
            let byte = bytes[i];
            let class;
            // U+017F (LONG S) and U+212A (KELVIN SIGN) fold to `s`
            // and `k` under Unicode simple case folding, the fold
            // the regex engine uses for `(?i)`: the scanner must see
            // them as such or a case-insensitive literal could be
            // missed.
            if byte < 0x80 {
                class = class_of[byte as usize] as usize;
                i += 1;
            } else if byte == 0xC5 && bytes.get(i + 1) == Some(&0xBF) {
                class = class_of[b's' as usize] as usize;
                i += 2;
            } else if byte == 0xE2
                && bytes.get(i + 1) == Some(&0x84)
                && bytes.get(i + 2) == Some(&0xAA)
            {
                class = class_of[b'k' as usize] as usize;
                i += 3;
            } else {
                class = class_of[byte as usize] as usize;
                i += 1;
            }
            let entry = self.goto[state * stride + class];
            state = (entry & STATE_MASK) as usize;
            if entry & HAS_OUTPUT != 0 {
                for &id in &self.output[state] {
                    present[(id / 64) as usize] |= 1 << (id % 64);
                }
            }
        }
        present
    }

    /// True when rule `index` has one branch with every clause
    /// satisfied by `present`.
    fn is_candidate(&self, index: usize, present: &[u64]) -> bool {
        self.clause_ids[index].iter().any(|branch| {
            branch.iter().all(|clause| {
                clause
                    .iter()
                    .any(|&id| present[(id / 64) as usize] & (1 << (id % 64)) != 0)
            })
        })
    }

    /// True when any rule of the filter has one satisfied branch.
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
            tree: None,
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
    /// suppressed contexts are checked at load time, and no
    /// embedded rule carries one yet.
    #[test]
    fn tree_block_parses_and_validates() {
        let spec: Rule = toml::from_str(&rule_toml(
            "[tree]\nanalysis = \"jca_keypair\"\nsuppress_in = [\"string\", \"comment\"]\n",
        ))
        .expect("a well-formed tree block parses");
        assert!(validate_tree(&spec).is_ok(), "a valid block validates");
        let tree = spec.tree.expect("the tree block deserializes");
        assert_eq!(tree.analysis, "jca_keypair");
        assert_eq!(tree.suppress_in, ["string", "comment"]);
        // No embedded rule opts in: phase 1 changes no rule's
        // behavior, so the block must stay absent from the rule
        // set the engine loads.
        for rule in load_rules().expect("embedded rules load") {
            assert!(rule.tree.is_none(), "rule {} opts into the tree", rule.id);
        }
    }

    /// A malformed analysis name or an unknown suppressed context
    /// fails at load time, never at scan time.
    #[test]
    fn a_bad_tree_block_fails_to_load() {
        let bad_name: Rule = toml::from_str(&rule_toml("[tree]\nanalysis = \"Jca KeyPair\"\n"))
            .expect("the TOML itself parses; the name is rejected by validation");
        assert!(matches!(
            validate_tree(&bad_name),
            Err(RuleError::BadTreeAnalysis { .. })
        ));
        let bad_context: Rule = toml::from_str(&rule_toml(
            "[tree]\nanalysis = \"jca_keypair\"\nsuppress_in = [\"prose\"]\n",
        ))
        .expect("the TOML itself parses; the context is rejected by validation");
        assert!(matches!(
            validate_tree(&bad_context),
            Err(RuleError::UnknownTreeContext { .. })
        ));
    }

    /// Clauses of a pattern, flattened for comparison: one
    /// (branch, clause) entry per extracted clause, literals sorted.
    fn clauses_of(pattern: &str) -> Vec<Vec<String>> {
        extract_branches(pattern)
            .into_iter()
            .flatten()
            .map(|mut clause| {
                clause.sort();
                clause
            })
            .collect()
    }

    /// The extractor keeps only mandatory literals, drops the last
    /// character of a run an optional quantifier covers, gives a
    /// mandatory alternation one clause per alternative (its
    /// longest-literal one, so a bare digit of one alternative
    /// cannot open the gate for the others), and demands nothing
    /// from optional groups.
    #[test]
    fn extractor_keeps_only_mandatory_literals() {
        // `md`, `5` are mandatory; `(?:\b|_)` and `(?:hex)?` are not.
        assert_eq!(
            clauses_of(r"(?i)(?:\b|_)md[-_]?5(?:hex)?\s*\("),
            vec![
                vec![String::from("md")],
                vec![String::from("5")],
                vec![String::from("(")],
            ]
        );
        // `bits?` demands `bit`, never `bits`.
        assert_eq!(
            clauses_of(r"(?i)\b(?:512|768)\s*-?\s*bits?\b[^\n]{0,40}\b(?:rsa|dsa)\b"),
            vec![
                vec![String::from("512"), String::from("768")],
                vec![String::from("bit")],
                vec![String::from("dsa"), String::from("rsa")],
            ]
        );
        // One clause per alternative of a mandatory alternation, and
        // the chosen clause carries the alternative's longest
        // literal: `secp256[kr]1` contributes `secp256`, not `1`.
        assert_eq!(
            clauses_of(r"(?:\b|_)(?:secp256[kr]1|prime256v1|nistp256)(?:\b|_)"),
            vec![vec![
                String::from("nistp256"),
                String::from("prime256v1"),
                String::from("secp256")
            ]]
        );
        // An optional group demands nothing; the runs around it do.
        assert_eq!(
            clauses_of(r"a(?:b|c)?d"),
            vec![vec![String::from("a")], vec![String::from("d")]]
        );
        // Escaped punctuation belongs to the run; classes, anchors
        // and word boundaries end it.
        assert_eq!(
            clauses_of(r"openssl_(?:encrypt|decrypt)\s*\("),
            vec![
                vec![String::from("openssl_")],
                vec![String::from("decrypt"), String::from("encrypt")],
                vec![String::from("(")],
            ]
        );
        // A wholly optional run (`a?`) demands nothing.
        assert_eq!(clauses_of(r"a?b"), vec![vec![String::from("b")]]);
    }

    /// Every embedded rule must be prefilterable: at least one of
    /// its branches carries a clause, so the prefilter can reject a
    /// text no rule can match. A rule whose branches all came out
    /// empty would silently disable the prefilter for its whole
    /// bucket - this pins that it cannot regress unnoticed.
    #[test]
    fn every_embedded_rule_holds_a_mandatory_literal() {
        let rules = load_rules().expect("embedded rules load");
        for rule in &rules {
            let prefilterable = extract_branches(&rule.pattern)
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
