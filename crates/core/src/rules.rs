//! Detection rules: versioned data, embedded at compile time.
//!
//! Rules live in `crates/core/rules/*.toml`, are embedded with
//! `include_str!` and deserialized at startup. Adding a rule means
//! editing TOML, not code; the rule table tests in `tests/` freeze the
//! expected behavior.

use std::collections::HashMap;

use regex::{Regex, RegexSet};
use serde::Deserialize;

use crate::models::{PqcState, Severity};

/// Version of the embedded rule set, bumped when rules change behavior.
pub const RULES_VERSION: &str = "2026-12.1";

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

/// One compiled rule with its ready-to-run regex.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub rule: Rule,
    pub regex: Regex,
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

/// The matching engine: one regex per rule, bucketed by language and
/// prefiltered through a `RegexSet` per bucket, so a line pays one
/// multi-pattern pass instead of one pass per rule. A second set per
/// bucket, built in multi-line CRLF mode, prefilters whole files:
/// a file no rule of its buckets can match is skipped before the
/// per-line pass.
pub struct Engine {
    buckets: HashMap<String, Vec<CompiledRule>>,
    sets: HashMap<String, RegexSet>,
    file_sets: HashMap<String, RegexSet>,
    profile: Profile,
}

impl Engine {
    /// Build the engine from a rule set under a compliance profile:
    /// rules scoped to other profiles are left out.
    pub fn new(rules: Vec<Rule>, profile: Profile) -> Result<Self, RuleError> {
        let mut buckets: HashMap<String, Vec<CompiledRule>> = HashMap::new();
        for rule in rules {
            if !profile.includes(&rule.profiles) {
                continue;
            }
            let compiled = CompiledRule {
                regex: Regex::new(&rule.pattern).map_err(|e| RuleError::BadPattern {
                    id: rule.id.clone(),
                    source: e,
                })?,
                rule,
            };
            let keys: Vec<String> = if compiled.rule.languages.is_empty() {
                vec![String::new()]
            } else {
                compiled.rule.languages.clone()
            };
            for key in keys {
                buckets.entry(key).or_default().push(compiled.clone());
            }
        }
        let mut sets = HashMap::new();
        for (key, bucket) in &buckets {
            let patterns: Vec<&str> = bucket.iter().map(|c| c.rule.pattern.as_str()).collect();
            let set = RegexSet::new(patterns).map_err(|e| RuleError::BadPattern {
                id: "<regexset>".into(),
                source: e,
            })?;
            sets.insert(key.clone(), set);
        }
        // Whole-file prefilter sets: the same patterns in multi-line
        // CRLF mode, so `^` and `$` anchors hold at every line
        // boundary of the file exactly as they do on a standalone
        // line. A pattern matching a line always matches the whole
        // file, never the other way around: the prefilter can only
        // produce false positives, which the per-line pass then
        // dismisses, never false negatives.
        let mut file_sets = HashMap::new();
        for (key, bucket) in &buckets {
            let patterns: Vec<&str> = bucket.iter().map(|c| c.rule.pattern.as_str()).collect();
            let set = regex::RegexSetBuilder::new(patterns)
                .multi_line(true)
                .crlf(true)
                .build()
                .map_err(|e| RuleError::BadPattern {
                    id: "<regexset>".into(),
                    source: e,
                })?;
            file_sets.insert(key.clone(), set);
        }
        Ok(Self {
            buckets,
            sets,
            file_sets,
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

    /// Whole-file prefilter: true when any rule of the language
    /// bucket or of the language-agnostic bucket might match
    /// somewhere in the text. The file sets are a superset of the
    /// per-line matches, so a file they reject cannot contain a
    /// detection and the per-line pass is skipped for it.
    pub fn may_match(&self, language: &str, text: &str) -> bool {
        for key in [language, ""] {
            if let Some(set) = self.file_sets.get(key)
                && set.is_match(text)
            {
                return true;
            }
        }
        false
    }

    /// Match one line of `language` code. Returns one `LineMatch` per
    /// matching rule id; the column is 1-based and counted in
    /// characters. Comment lines are filtered by the caller. Secret
    /// rules yield redacted evidence and no excerpt; entropy-gated
    /// rules yield only when the captured literal is random enough.
    pub fn scan_line(&self, language: &str, line: &str) -> Vec<LineMatch<'_>> {
        let mut out: Vec<LineMatch> = Vec::new();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for key in [language, ""] {
            let (Some(bucket), Some(set)) = (self.buckets.get(key), self.sets.get(key)) else {
                continue;
            };
            for i in set.matches(line) {
                let compiled = &bucket[i];
                if !seen.insert(compiled.rule.id.clone()) {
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
                    let Some(captures) = compiled.regex.captures(line) else {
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
                } else if let Some(m) = compiled.regex.find(line) {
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
        }
        out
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
        assert!(!engine.may_match("js", "import hashlib\n"));
    }
}
