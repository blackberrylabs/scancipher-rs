//! The algorithm token table: versioned data, embedded at compile
//! time like the rule files, and the loader seam where the sourced
//! reference table will replace the prototype's
//! (docs/arbitration-token-semantics.md, section 6).
//!
//! Today's source is `crates/core/data/token_table.toml`, the
//! prototype's table moved and renamed: canonical algorithms with
//! the spellings the tokenizer produces, two-token sequences,
//! precision controls (`ambiguous`, `context_tokens`,
//! `string_context`, `local_only`), the seeding and key-operation
//! markers, and the report fields (category, severity,
//! recommendation, replacement, CWE, PQC state, migration target).
//!
//! The sourced reference `crates/core/data/algorithms.toml`
//! (branch `algorithm-reference`, per-`[[algorithm]]` `canonical`,
//! `family`, `aliases` keyed by ecosystem, `ambiguous_tokens`,
//! `category`, `pqc`, `key_size`, `state`, `quantum`,
//! `end_of_life`, `known_issues`, `replacement`, `cwe`, `sources`)
//! replaces it through [`AlgorithmSource`]: a new implementation
//! that adapts the reference rows to [`SourceRows`] plus a change
//! of [`EMBEDDED_SOURCE`] - a data change. The layer's tokenizer,
//! walk and facts do not move in the swap; this file is the only
//! seam. No row of the prototype table is copied into the reference
//! file: the reference is sourced independently.

use std::collections::HashMap;
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickKind, StartKind};
use serde::Deserialize;

use crate::models::{PqcState, Severity};

/// The embedded prototype table, today's source. The swap point:
/// when the sourced reference lands, this becomes the reference
/// file and a second `AlgorithmSource` implementation adapts its
/// schema to [`SourceRows`] - nothing else in the layer changes.
const EMBEDDED_SOURCE: &str = include_str!("../../data/token_table.toml");

/// One canonical algorithm of the table.
#[derive(Debug, Clone, Deserialize)]
pub struct AlgorithmSpec {
    /// The canonical name reported in the `algorithm` field; the
    /// finding's rule id is `TOK-<CANONICAL>-<CATEGORY>`.
    pub canonical: String,
    /// The finding category the canonical algorithm yields.
    pub category: String,
    /// The finding severity.
    pub severity: SeverityLike,
    /// Normalized single-token spellings (whole-token match only).
    pub spellings: Vec<String>,
    /// Normalized two-token spellings, space-joined ("sha 1").
    #[serde(default)]
    pub sequences: Vec<String>,
    /// Ambiguous spellings among `spellings`: they fire only with a
    /// crypto-context signal.
    #[serde(default)]
    pub ambiguous: Vec<String>,
    /// Ambiguous spellings that need a LOCAL signal (a context token
    /// in the same identifier or call, not anywhere in the file):
    /// short words whose file-level signal is noise (`ec`, the
    /// error-chain carrier, next to an `elliptic` import).
    #[serde(default)]
    pub local_only: Vec<String>,
    /// Crypto-context tokens: an ambiguous spelling occurring in the
    /// same identifier, the same call, or the same file as one of
    /// these fires.
    #[serde(default)]
    pub context_tokens: Vec<String>,
    /// The stricter signal list for string-literal tokens
    /// (F1, docs/arbitration-token-semantics.md section 4): a
    /// string that is not a pure spelling of the entry fires only
    /// with one of these tokens in the same string or the enclosing
    /// call. Deliberately narrower than `context_tokens`: a column
    /// name (`content_md5`) or a URL path segment is a string in
    /// code position, and words like `crypto` or `sign` appear in
    /// documentation strings of exactly the APIs the names describe.
    #[serde(default)]
    pub string_context: Vec<String>,
    /// The recommendation, replacement, CWE and referential carried
    /// by the finding, like a rule.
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
    pub pqc: PqcLike,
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

/// A severity deserialized from its serialized name, so the table
/// shares the report's enum instead of a string.
#[derive(Debug, Clone, Deserialize)]
#[serde(transparent)]
pub struct SeverityLike(#[serde(with = "severity_serde")] pub Severity);

mod severity_serde {
    use serde::Deserialize;

    use super::Severity;

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Severity, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let name = String::deserialize(deserializer)?;
        match name.as_str() {
            "info" => Ok(Severity::Info),
            "low" => Ok(Severity::Low),
            "medium" => Ok(Severity::Medium),
            "high" => Ok(Severity::High),
            "critical" => Ok(Severity::Critical),
            _ => Err(serde::de::Error::custom(format!(
                "unknown severity {name:?}"
            ))),
        }
    }
}

/// A PQC state deserialized from its serialized name. The default
/// (`n/a`) covers entries that declare no state: symmetric and
/// hash algorithms carry no quantum exposure of their own.
#[derive(Debug, Clone, Deserialize)]
#[serde(transparent)]
pub struct PqcLike(#[serde(with = "pqc_serde")] pub PqcState);

impl Default for PqcLike {
    fn default() -> Self {
        PqcLike(PqcState::Na)
    }
}

mod pqc_serde {
    use serde::Deserialize;

    use super::PqcState;

    pub fn deserialize<'de, D>(deserializer: D) -> Result<PqcState, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let name = String::deserialize(deserializer)?;
        match name.as_str() {
            "pqc-ready" => Ok(PqcState::PqcReady),
            "pqc-hybrid" => Ok(PqcState::PqcHybrid),
            "pqc-legacy-name" => Ok(PqcState::PqcLegacyName),
            "vulnerable" => Ok(PqcState::Vulnerable),
            "n/a" => Ok(PqcState::Na),
            _ => Err(serde::de::Error::custom(format!(
                "unknown pqc state {name:?}"
            ))),
        }
    }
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

/// The raw rows of a table source, schema-agnostic: what the layer
/// consumes. The prototype schema deserializes into it directly;
/// the reference schema will be adapted into it.
pub struct SourceRows {
    pub algorithm: Vec<AlgorithmSpec>,
    pub seed_call: Vec<SeedCallSpec>,
    pub key_op: Vec<KeyOpSpec>,
    /// Guard tokens (F2): an identifier naming both a guard verb
    /// and an algorithm (`checkRsaStrength`) checks the algorithm,
    /// it does not use it.
    pub guard_tokens: Vec<String>,
    /// Path words (F1): a compound naming a URL or path
    /// (`md5_index_url`) names a location, not an algorithm use.
    pub path_words: Vec<String>,
}

/// The loader seam of the table: a source of [`SourceRows`]. The
/// prototype's embedded file is today's implementation; the swap
/// to the sourced reference (`crates/core/data/algorithms.toml`,
/// branch `algorithm-reference`) adds a second implementation and
/// changes [`EMBEDDED_SOURCE`] - a data change, not an engine
/// change.
trait AlgorithmSource {
    /// The raw rows, validated.
    fn rows(&self) -> Result<SourceRows, String>;
}

/// The embedded prototype table (`data/token_table.toml`).
struct EmbeddedTable;

impl AlgorithmSource for EmbeddedTable {
    fn rows(&self) -> Result<SourceRows, String> {
        #[derive(Deserialize)]
        struct File {
            algorithm: Vec<AlgorithmSpec>,
            #[serde(default)]
            seed_call: Vec<SeedCallSpec>,
            #[serde(default)]
            key_op: Vec<KeyOpSpec>,
            #[serde(default)]
            guard_tokens: Vec<String>,
            #[serde(default)]
            path_words: Vec<String>,
        }
        let parsed: File =
            toml::from_str(EMBEDDED_SOURCE).map_err(|e| format!("token table: {e}"))?;
        Ok(SourceRows {
            algorithm: parsed.algorithm,
            seed_call: parsed.seed_call,
            key_op: parsed.key_op,
            guard_tokens: parsed.guard_tokens,
            path_words: parsed.path_words,
        })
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
    /// Guard tokens (F2), folded.
    guards: Vec<String>,
    /// Path words (F1), folded.
    paths: Vec<String>,
    /// The folded prefilter literals.
    prefilter: OnceLock<AhoCorasick>,
}

impl TokenTable {
    /// Load and validate the embedded table. Validation doubles as
    /// error reporting for the data file, like the rule loader.
    pub fn load() -> Result<Self, String> {
        // The swap point: EmbeddedTable is the prototype source;
        // the reference source replaces it here as a data change.
        let rows = EmbeddedTable.rows()?;
        let mut words: HashMap<String, usize> = HashMap::new();
        let mut bigrams: HashMap<String, usize> = HashMap::new();
        let mut prefixes: HashMap<String, usize> = HashMap::new();
        for (index, spec) in rows.algorithm.iter().enumerate() {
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
            for local in &spec.local_only {
                if !spec.ambiguous.iter().any(|a| fold(a) == fold(local)) {
                    return Err(format!(
                        "token table: {} declares local-only spelling {local} that is not ambiguous",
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
                if !rows.algorithm.iter().any(|other| &other.canonical == masked) {
                    return Err(format!(
                        "token table: {} masks unknown canonical {masked}",
                        spec.canonical
                    ));
                }
            }
        }
        if rows.seed_call.is_empty() {
            return Err("token table: no seeding operation declared".to_string());
        }
        let key_ops: Vec<String> = rows
            .key_op
            .first()
            .map(|spec| spec.markers.clone())
            .ok_or_else(|| "token table: no key operation marker declared".to_string())?;
        let guards = rows.guard_tokens.iter().map(|t| fold(t)).collect();
        let paths = rows.path_words.iter().map(|t| fold(t)).collect();
        Ok(Self {
            words,
            bigrams,
            prefixes,
            specs: rows.algorithm,
            seed_calls: rows.seed_call,
            key_ops: key_ops.iter().map(|t| fold(t)).collect(),
            guards,
            paths,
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
    /// a substring cannot hold a token-layer finding: the algorithm
    /// tokens and the seeding fact read the same tokens. The literal
    /// set stays sound but lean: the exclusion tokens of a seeding
    /// entry gate nothing (their presence is the negative signal),
    /// the key-operation markers only matter beside an algorithm
    /// token (already gated), and the two-token sequences contribute
    /// their alphabetic token only (`de sede` gates on `sede`, not
    /// on the two-byte `de` that would match every `def`, and
    /// `kyber 768` gates on `kyber`, not on the random-number `768`).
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

    /// True when the token is one of the guard tokens (F2).
    pub fn is_guard(&self, token: &str) -> bool {
        self.guards.iter().any(|guard| guard == token)
    }

    /// True when the token is one of the path words (F1).
    pub fn is_path_word(&self, token: &str) -> bool {
        self.paths.iter().any(|path| path == token)
    }

    /// The card of a token rule for the `--explain` surface, by
    /// rule id. None for a fact rule (its fields are generated) and
    /// for an unknown id.
    pub fn card_of<'a>(&'a self, rule_id: &'a str) -> Option<super::TokenRuleCard<'a>> {
        let spec = self.specs.iter().find(|spec| {
            super::rule_id(&spec.canonical, &spec.category) == rule_id
        })?;
        Some(super::TokenRuleCard {
            id: rule_id,
            title: super::title(&spec.category, &spec.canonical),
            category: &spec.category,
            algorithm: &spec.canonical,
            recommendation: &spec.recommendation,
            replacement: &spec.replacement,
            cwe: spec.cwe.as_deref(),
            referential: spec.referential.as_deref(),
        })
    }

    /// The specs a token stream matches, with the spans consumed.
    /// Single tokens match whole; a two-token sequence consumes both
    /// tokens and wins over the single-token match of either. The
    /// result holds (spec index, matched spelling, token start index)
    /// per match, so a caller can tell whether the matches consume a
    /// whole token list (the pure-spelling rule of the F1 gate).
    pub(crate) fn match_tokens(&self, tokens: &[String]) -> Vec<(usize, String, usize)> {
        let mut out = Vec::new();
        let mut index = 0;
        while index < tokens.len() {
            if index + 1 < tokens.len() {
                let joined = format!("{} {}", tokens[index], tokens[index + 1]);
                if let Some(&spec) = self.bigrams.get(&joined) {
                    out.push((spec, joined, index));
                    index += 2;
                    continue;
                }
            }
            if let Some(&spec) = self.words.get(tokens[index].as_str()) {
                out.push((spec, tokens[index].clone(), index));
                index += 1;
                continue;
            }
            if let Some((_, &spec)) = self
                .prefixes
                .iter()
                .find(|(prefix, _)| tokens[index].starts_with(prefix.as_str()))
            {
                out.push((spec, tokens[index].clone(), index));
                index += 1;
                continue;
            }
            index += 1;
        }
        out
    }
}

/// Fold a spelling or token: ASCII lowercase, trimmed.
pub(crate) fn fold(text: &str) -> String {
    text.trim().to_ascii_lowercase()
}
