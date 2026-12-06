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
pub const RULES_VERSION: &str = "2026-12";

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
    /// At most two conditional alternatives (specification 6.5).
    #[serde(default)]
    pub alternatives: Vec<AlternativeSpec>,
}

/// Language buckets a rule may target; any other value fails to load.
pub const KNOWN_LANGUAGES: &[&str] =
    &["py", "js", "java", "go", "rs", "cs", "c", "php", "rb", "kt"];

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

/// The matching engine: one regex per rule, bucketed by language and
/// prefiltered through a `RegexSet` per bucket, so a line pays one
/// multi-pattern pass instead of one pass per rule.
pub struct Engine {
    buckets: HashMap<String, Vec<CompiledRule>>,
    sets: HashMap<String, RegexSet>,
}

impl Engine {
    /// Build the engine from a rule set.
    pub fn new(rules: Vec<Rule>) -> Result<Self, RuleError> {
        let mut buckets: HashMap<String, Vec<CompiledRule>> = HashMap::new();
        for rule in rules {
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
        Ok(Self { buckets, sets })
    }

    /// Build the engine from the embedded rule set.
    pub fn from_embedded() -> Result<Self, RuleError> {
        Self::new(load_rules()?)
    }

    /// Total number of compiled rules across all buckets.
    pub fn rule_count(&self) -> usize {
        self.buckets.values().map(Vec::len).sum()
    }

    /// Match one line of `language` code. Returns one (rule, column,
    /// excerpt) triple per matching rule id; the column is 1-based and
    /// counted in characters. Comment lines are filtered by the caller.
    pub fn scan_line(&self, language: &str, line: &str) -> Vec<(&CompiledRule, usize, String)> {
        let mut out: Vec<(&CompiledRule, usize, String)> = Vec::new();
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
                if let Some(m) = compiled.regex.find(line) {
                    let column = line[..m.start()].chars().count() + 1;
                    let excerpt: String = m.as_str().chars().take(80).collect();
                    out.push((compiled, column, excerpt));
                }
            }
        }
        out
    }
}
