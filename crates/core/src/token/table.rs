//! The algorithm table of the token layer, loaded from the sourced
//! reference `crates/core/data/algorithms.toml`
//! (docs/algorithm-reference.md): canonical names, aliases per
//! ecosystem, ambiguous tokens, category, PQC state, key sizes,
//! replacement and CWE all come from the reference - one table of
//! algorithms, no second copy. What the reference does not carry -
//! the precision controls and the semantic-fact call shapes - lives
//! in `crates/core/data/token_semantics.toml`, which annotates the
//! reference rows by canonical name and never repeats one.
//!
//! The derivation is mechanical: an alias the tokenizer splits into
//! one token becomes a whole-token spelling, two tokens become a
//! two-token sequence (matched before single tokens, so
//! `HmacSHA1` resolves through the `hmac sha1` sequence), and
//! `ambiguous_tokens` become spellings that fire only with a
//! crypto-context signal. Aliases of three or more tokens are API
//! shapes (`generateKeyPairSync(' rsa')`), not spellings, and are
//! not registered: their ecosystems reach the row through the bare
//! names. A `[[algorithm]]` row whose category is `ok` is a
//! precision anchor, never a finding; a canonical on the semantics
//! stop list is the engine's documented refusal, not the
//! reference's verdict.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickKind, StartKind};
use serde::Deserialize;

use crate::models::{AlgorithmReference, PqcState, Severity};
use crate::token::walk::tokenize;

/// The sourced algorithm reference: the one table of algorithms.
const EMBEDDED_REFERENCE: &str = include_str!("../../data/algorithms.toml");

/// The token layer's engine data: precision controls and fact call
/// shapes, keyed by the reference's canonical names.
const EMBEDDED_SEMANTICS: &str = include_str!("../../data/token_semantics.toml");

/// The categories the token layer emits findings for. `ok` rows are
/// precision anchors, and every other reference category maps to a
/// report category the scanner already emits.
const FINDING_CATEGORIES: &[&str] = &[
    "broken-algorithm",
    "deprecated-algorithm",
    "weak-mode",
    "quantum-risk",
    "pqc-detected",
    "short-key",
    "insecure-randomness",
];

/// One canonical algorithm as the layer consumes it: the reference
/// row's verdict fields plus the spellings derived from its aliases
/// and the signal annotations the semantics file carries.
#[derive(Debug, Clone)]
pub struct AlgorithmSpec {
    /// The canonical name reported in the `algorithm` field; the
    /// finding's rule id is `TOK-<CANONICAL>-<CATEGORY>`.
    pub canonical: String,
    /// The finding category, the reference row's own.
    pub category: String,
    /// The finding severity, derived from the category (the
    /// reference carries none) like the rule table's convention
    /// (specification 6.1).
    pub severity: Severity,
    /// Whole-token spellings (folded), from the aliases the
    /// tokenizer splits into one token.
    pub spellings: Vec<String>,
    /// Two-token spellings, space-joined ("sha 1"), from the
    /// aliases the tokenizer splits into two tokens; a sequence
    /// wins over the single-token match of either part.
    pub sequences: Vec<String>,
    /// Spellings that fire only with a crypto-context signal: the
    /// row's `ambiguous_tokens`.
    pub ambiguous: Vec<String>,
    /// Ambiguous spellings that need a LOCAL signal (a context
    /// token in the same identifier or call, never a file-level
    /// one): short words whose file-level signal is noise.
    pub local_only: Vec<String>,
    /// Crypto-context tokens of the ambiguous signal.
    pub context_tokens: Vec<String>,
    /// The stricter signal list for string-literal tokens (F1).
    pub string_context: Vec<String>,
    /// Token prefixes: crate names concatenate the parameter set
    /// (`sphincsshake256128ssimple`), so a whole prefix names the
    /// algorithm where no whole token does.
    pub prefixes: Vec<String>,
    /// The recommendation, generated from the category, the
    /// canonical name and the row's replacement.
    pub recommendation: String,
    /// The row's replacement target.
    pub replacement: String,
    /// The row's CWE.
    pub cwe: Option<String>,
    /// The NIST migration target for classical asymmetric rows:
    /// the row's replacement.
    pub migration: Option<String>,
    /// The row's PQC state.
    pub pqc: PqcState,
    /// The reference row's lifecycle state, quantum assessment and
    /// end-of-life dates, carried by the finding's report item.
    pub reference: AlgorithmReference,
    /// The row's key-size table, read by the key-size fact.
    pub key_size: HashMap<String, u64>,
    /// For a PQC hybrid row: the classical canonicals its name
    /// carries, masked on every line the hybrid's own spellings
    /// match - a hybrid's classical component is the recommended
    /// transition shape, not a standalone quantum-risk finding.
    pub masks: Vec<String>,
}

impl AlgorithmSpec {
    /// True when the spelling is one of the entry's ambiguous ones.
    pub(crate) fn is_ambiguous(&self, spelling: &str) -> bool {
        self.ambiguous.iter().any(|a| a == spelling)
    }
}

/// One seeding operation of the PRNG fact: a call whose token set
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

/// The engine data of `data/token_semantics.toml`.
#[derive(Debug, Deserialize)]
struct Semantics {
    stop: StopLists,
    #[serde(default)]
    guard_tokens: Vec<String>,
    #[serde(default)]
    path_words: Vec<String>,
    defaults: SignalDefaults,
    #[serde(default)]
    signal: HashMap<String, SignalEntry>,
    key_size: KeySizeFallback,
    #[serde(default)]
    seed_call: Vec<SeedCallSpec>,
    #[serde(default)]
    key_op: Vec<KeyOpSpec>,
}

#[derive(Debug, Deserialize)]
struct StopLists {
    #[serde(default)]
    canonicals: Vec<String>,
    #[serde(default)]
    words: Vec<String>,
    /// Multi-token spellings (space-joined, like `system random`)
    /// that never fire, whoever claims them.
    #[serde(default)]
    forms: Vec<String>,
    /// Tokens the prefilter omits although the table holds them
    /// (`crypto`, `crypt`): substrings of the vocabulary of every
    /// cryptography-adjacent file, which would walk the tree on
    /// every file that mentions the field. The loader validates
    /// the omission stays sound.
    #[serde(default)]
    prefilter: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct SignalDefaults {
    context: Vec<String>,
    string_context: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct SignalEntry {
    #[serde(default)]
    context: Vec<String>,
    #[serde(default)]
    string_context: Vec<String>,
    #[serde(default)]
    local_only: Vec<String>,
    #[serde(default)]
    prefixes: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct KeySizeFallback {
    dsa_default_min_bits: u64,
    dsa_rgs_min_bits: u64,
}

/// The reference row as it lies in the file.
#[derive(Debug, Clone, Deserialize)]
struct ReferenceRow {
    canonical: String,
    category: String,
    state: String,
    quantum: String,
    #[serde(default)]
    pqc: String,
    #[serde(default)]
    aliases: HashMap<String, Vec<String>>,
    #[serde(default)]
    ambiguous_tokens: Vec<String>,
    #[serde(default)]
    end_of_life: HashMap<String, String>,
    #[serde(default)]
    key_size: HashMap<String, u64>,
    #[serde(default)]
    replacement: String,
    #[serde(default)]
    cwe: Option<String>,
}

#[derive(Deserialize)]
struct ReferenceFile {
    algorithm: Vec<ReferenceRow>,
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
    /// The reference rows by canonical, including the `ok` rows and
    /// the stop-listed ones: the key-size fact reads the sizes of
    /// rows the token layer never fires on, and the semantics
    /// annotations resolve against every row.
    rows: HashMap<String, ReferenceRow>,
    /// Seeding operations of the PRNG fact.
    pub seed_calls: Vec<SeedCallSpec>,
    /// Key-generation markers of the key-size fact.
    pub key_ops: Vec<String>,
    /// The key-size fact's threshold for the classical asymmetric
    /// rows the reference carries no key-size table for (DSA).
    dsa_min_bits: (u64, u64),
    /// Guard tokens (F2), folded.
    guards: Vec<String>,
    /// Path words (F1), folded.
    paths: Vec<String>,
    /// Prefilter omissions, folded: tokens the literal prefilter
    /// leaves out although the table holds them.
    prefilter_stop: Vec<String>,
    /// The folded prefilter literals.
    prefilter: OnceLock<AhoCorasick>,
}

impl TokenTable {
    /// Load and validate the reference and the semantics. Validation
    /// doubles as error reporting for the data files, like the rule
    /// loader.
    pub fn load() -> Result<Self, String> {
        let parsed: ReferenceFile =
            toml::from_str(EMBEDDED_REFERENCE).map_err(|e| format!("algorithm reference: {e}"))?;
        let semantics: Semantics =
            toml::from_str(EMBEDDED_SEMANTICS).map_err(|e| format!("token semantics: {e}"))?;
        let stop_canonicals: HashSet<&str> = semantics
            .stop
            .canonicals
            .iter()
            .map(String::as_str)
            .collect();
        let stop_words: HashSet<String> = semantics.stop.words.iter().map(|w| fold(w)).collect();
        let stop_forms: HashSet<String> = semantics.stop.forms.iter().map(|w| fold(w)).collect();
        let prefilter_stop: HashSet<String> =
            semantics.stop.prefilter.iter().map(|w| fold(w)).collect();

        let rows: HashMap<String, ReferenceRow> = parsed
            .algorithm
            .iter()
            .map(|row| (row.canonical.clone(), row.clone()))
            .collect();
        let mut words: HashMap<String, usize> = HashMap::new();
        let mut bigrams: HashMap<String, usize> = HashMap::new();
        let mut prefixes: HashMap<String, usize> = HashMap::new();
        let mut specs: Vec<AlgorithmSpec> = Vec::new();
        for row in &parsed.algorithm {
            if !FINDING_CATEGORIES.contains(&row.category.as_str())
                || stop_canonicals.contains(row.canonical.as_str())
            {
                continue;
            }
            let spec = build_spec(row, &semantics, &stop_words, &stop_forms);
            let index = specs.len();
            for spelling in &spec.spellings {
                // A spelling claimed twice resolves to the first
                // row in file order: the reference orders its rows
                // from the general to the parameterized, and a
                // duplicate claim is a data bug the measurement
                // surfaces, not a runtime error.
                words.entry(spelling.clone()).or_insert(index);
            }
            for sequence in &spec.sequences {
                bigrams.entry(sequence.clone()).or_insert(index);
            }
            for prefix in &spec.prefixes {
                prefixes.entry(prefix.clone()).or_insert(index);
            }
            specs.push(spec);
        }
        // A PQC hybrid row masks the classical canonicals its own
        // name carries (`X25519MLKEM768` carries `X25519`) on every
        // line the hybrid's spellings match: the classical half of
        // a hybrid is the recommended transition shape, not a
        // standalone quantum-risk finding.
        for index in 0..specs.len() {
            if specs[index].category == "pqc-detected" && specs[index].pqc == PqcState::PqcHybrid {
                let hybrid = fold(&specs[index].canonical);
                let masks: Vec<String> = specs
                    .iter()
                    .filter(|other| other.category == "quantum-risk")
                    .map(|other| (other.canonical.clone(), fold(&other.canonical)))
                    .filter(|(canonical, folded)| {
                        folded.len() >= 2
                            && *folded != hybrid
                            && hybrid.contains(folded.as_str())
                            && *canonical != specs[index].canonical
                    })
                    .map(|(canonical, _)| canonical)
                    .collect();
                specs[index].masks = masks;
            }
        }
        // The prefilter omission must stay sound: an omitted token
        // can never be a whole-word spelling, a prefix or a seeding
        // marker (a file holding only it could still fire), no
        // sequence may rest on it alone (its other token must gate:
        // at least two characters and a letter, itself not omitted),
        // and the IV fact's own tokens are never omitted.
        for excluded in &prefilter_stop {
            if words.contains_key(excluded.as_str()) {
                return Err(format!(
                    "token semantics: the prefilter omission of {excluded} is unsound, it is a whole-word spelling"
                ));
            }
            if prefixes.contains_key(excluded.as_str()) {
                return Err(format!(
                    "token semantics: the prefilter omission of {excluded} is unsound, it is a token prefix"
                ));
            }
            if semantics
                .seed_call
                .iter()
                .any(|spec| spec.all_of.iter().any(|token| fold(token) == *excluded))
            {
                return Err(format!(
                    "token semantics: the prefilter omission of {excluded} is unsound, it is a seeding marker"
                ));
            }
            if [
                "iv", "nonce", "gcm", "cfb", "ofb", "des", "des3", "3des", "blowfish", "aes",
                "rc4", "cast5", "bf",
            ]
            .contains(&excluded.as_str())
            {
                return Err(format!(
                    "token semantics: the prefilter omission of {excluded} is unsound, the IV fact reads it"
                ));
            }
            for sequence in bigrams.keys() {
                let tokens: Vec<&str> = sequence.split(' ').collect();
                if !tokens.contains(&excluded.as_str()) {
                    continue;
                }
                let gates = tokens.iter().any(|token| {
                    token != &excluded.as_str()
                        && !prefilter_stop.contains(*token)
                        && token.len() >= 2
                        && token.chars().any(|c| c.is_ascii_alphabetic())
                });
                if !gates {
                    return Err(format!(
                        "token semantics: the prefilter omission of {excluded} is unsound, the sequence {sequence} gates on it alone"
                    ));
                }
            }
        }
        if semantics.seed_call.is_empty() {
            return Err("token semantics: no seeding operation declared".to_string());
        }
        let key_ops: Vec<String> = semantics
            .key_op
            .first()
            .map(|spec| spec.markers.clone())
            .ok_or_else(|| "token semantics: no key operation marker declared".to_string())?;
        Ok(Self {
            words,
            bigrams,
            prefixes,
            specs,
            rows,
            seed_calls: semantics.seed_call,
            key_ops: key_ops.iter().map(|t| fold(t)).collect(),
            dsa_min_bits: (
                semantics.key_size.dsa_default_min_bits,
                semantics.key_size.dsa_rgs_min_bits,
            ),
            guards: semantics.guard_tokens.iter().map(|t| fold(t)).collect(),
            paths: semantics.path_words.iter().map(|t| fold(t)).collect(),
            prefilter_stop: semantics.stop.prefilter.iter().map(|t| fold(t)).collect(),
            prefilter: OnceLock::new(),
        })
    }

    /// The table's process-wide instance.
    pub fn shared() -> &'static Self {
        static TABLE: OnceLock<TokenTable> = OnceLock::new();
        TABLE.get_or_init(|| Self::load().expect("the embedded tables validate"))
    }

    /// The reference row of a canonical, `ok` and stop-listed rows
    /// included: the key-size fact reads row sizes the token layer
    /// itself never fires on.
    fn row(&self, canonical: &str) -> Option<&ReferenceRow> {
        self.rows.get(canonical)
    }

    /// The reference row's state, quantum assessment and
    /// end-of-life dates of a canonical: what a finding that names
    /// the row carries in its report item. None for a canonical the
    /// reference does not hold.
    pub fn reference_of(&self, canonical: &str) -> Option<AlgorithmReference> {
        let row = self.row(canonical)?;
        Some(AlgorithmReference {
            state: row.state.clone(),
            quantum: row.quantum.clone(),
            end_of_life: if row.end_of_life.is_empty() {
                None
            } else {
                Some(
                    row.end_of_life
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect(),
                )
            },
        })
    }

    /// The key-size fact's short-key threshold of a canonical under
    /// a profile: the reference row's `key_size` table
    /// (`default_min_bits`, `rgs_min_bits`) when the row carries
    /// one, the semantics fallback for the rows that do not (DSA).
    pub(crate) fn min_bits(&self, canonical: &str, rgs: bool) -> Option<u64> {
        if canonical == "DSA" {
            return Some(if rgs {
                self.dsa_min_bits.1
            } else {
                self.dsa_min_bits.0
            });
        }
        let row = self.row(canonical)?;
        if rgs {
            row.key_size.get("rgs_min_bits").copied()
        } else {
            row.key_size.get("default_min_bits").copied()
        }
    }

    /// The prefilter automaton over the table's own tokens, folded
    /// to lowercase, built once. A file containing none of the
    /// tokens as a substring cannot hold a token-layer finding: the
    /// algorithm tokens and the seeding fact read the same tokens.
    /// The literal set stays sound but lean: the exclusion tokens of
    /// a seeding entry gate nothing (their presence is the negative
    /// signal), the key-operation markers only matter beside an
    /// algorithm token (already gated), and the two-token sequences
    /// contribute their alphabetic token only (`de sede` gates on
    /// `sede`, not on the two-byte `de` that would match every
    /// `def`, and `kyber 768` gates on `kyber`, not on the
    /// random-number `768`).
    /// The prefilter's literal set, shared with the line engine's
    /// bucket automata: the union scans each file once, the bucket
    /// automaton holding both the rule literals and these.
    pub fn prefilter_literals(&self) -> Vec<String> {
        let mut literals: Vec<String> = Vec::new();
        for key in self.words.keys() {
            literals.push(key.clone());
        }
        for key in self.bigrams.keys() {
            let tokens: Vec<&str> = key.split(' ').collect();
            let omitted = tokens.iter().any(|token| {
                self.prefilter_stop
                    .iter()
                    .any(|stop| stop.as_str() == *token)
            });
            for token in tokens {
                // A short pure-digit token (`768`, `160`) matches
                // random numbers in ordinary code; the alphabetic
                // token of the sequence gates, and a digit run
                // gates only when it is long enough to be rare
                // (`25519`). A token whose partner is omitted gates
                // at two characters already: it is the sequence's
                // only gate left.
                let alphabetic = token.chars().any(|c| c.is_ascii_alphabetic());
                let retained = if omitted {
                    !self
                        .prefilter_stop
                        .iter()
                        .any(|stop| stop.as_str() == token)
                        && token.len() >= 2
                        && alphabetic
                } else {
                    token.len() >= 3 && alphabetic || token.len() >= 5
                };
                if retained {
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
        // The APIs it judges by position, whose names carry none of
        // those.
        literals.extend(
            [
                "createencryptor",
                "createdecryptor",
                "newcbc",
                "newctr",
                "modes.cbc",
                "modes.ctr",
                ".mode_cbc",
                ".mode_ctr",
                "evp_encryptinit",
                "evp_decryptinit",
                "evp_cipherinit",
                "openssl_encrypt",
                "openssl_decrypt",
                "aes_cbc_encrypt",
                "aes_crypt_cbc",
                "new_from_slices",
                "cryptojs",
            ]
            .map(String::from),
        );
        literals.retain(|literal| literal.len() >= 2);
        literals
    }

    /// The prefilter automaton over the table's own tokens, folded
    /// to lowercase, built once. A file containing none of the
    /// tokens as a substring cannot hold a token-layer finding: the
    /// algorithm tokens and the seeding fact read the same tokens.
    /// The scan path gates through the line engine's bucket
    /// automata (they carry these literals too, so a file is read
    /// once); this automaton serves the table's own tests.
    pub fn prefilter(&self) -> &AhoCorasick {
        self.prefilter.get_or_init(|| {
            let mut builder = AhoCorasick::builder();
            builder.ascii_case_insensitive(true);
            builder.kind(Some(AhoCorasickKind::DFA));
            builder.start_kind(StartKind::Unanchored);
            builder
                .build(self.prefilter_literals())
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
        let spec = self
            .specs
            .iter()
            .find(|spec| super::rule_id(&spec.canonical, &spec.category) == rule_id)?;
        Some(super::TokenRuleCard {
            id: rule_id,
            title: super::title(&spec.category, &spec.canonical),
            category: &spec.category,
            algorithm: &spec.canonical,
            severity: spec.severity,
            pqc: spec.pqc,
            recommendation: &spec.recommendation,
            replacement: &spec.replacement,
            cwe: spec.cwe.as_deref(),
            referential: None,
        })
    }

    /// Whether the classical algorithm `part` only spells a piece of
    /// the name of `whole` (DSA in ECDSA or ML-DSA).
    fn names_part_of(&self, part: usize, whole: usize) -> bool {
        let (part, whole) = (&self.specs[part], &self.specs[whole]);
        part.category == "quantum-risk"
            && part.canonical != whole.canonical
            && fold(&whole.canonical)
                .find(&fold(&part.canonical))
                .is_some_and(|at| at > 0)
    }

    /// The specs a token stream matches, with the token index each
    /// match starts at. Single tokens match whole; a two-token
    /// sequence consumes both tokens and wins over the single-token
    /// match of either part, and the tokens it consumes stay
    /// visible to their own single-token registrations: `des ecb`
    /// names ECB and `des` still names DES on the same line, so a
    /// co-located algorithm reports alongside the mode. One part
    /// stays silent: the tail of a longer algorithm name
    /// (`ec dsa`, `ml dsa`) is not a second algorithm, DSA.
    pub(crate) fn match_tokens(&self, tokens: &[String]) -> Vec<(usize, String, usize)> {
        let mut out = Vec::new();
        let mut index = 0;
        while index < tokens.len() {
            if index + 1 < tokens.len() {
                let joined = format!("{} {}", tokens[index], tokens[index + 1]);
                if let Some(&spec) = self.bigrams.get(&joined) {
                    out.push((spec, joined, index));
                    for offset in 0..2 {
                        if let Some(&word) = self.words.get(tokens[index + offset].as_str())
                            && !self.names_part_of(word, spec)
                        {
                            out.push((word, tokens[index + offset].clone(), index + offset));
                        }
                    }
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

/// Build the layer's spec of a reference row: the verdict fields
/// carried as they lie, the spellings derived from the aliases, the
/// signal annotations from the semantics file.
fn build_spec(
    row: &ReferenceRow,
    semantics: &Semantics,
    stop_words: &HashSet<String>,
    stop_forms: &HashSet<String>,
) -> AlgorithmSpec {
    let mut spellings: Vec<String> = Vec::new();
    let mut sequences: Vec<String> = Vec::new();
    let add_form = |tokens: &[String], spellings: &mut Vec<String>, sequences: &mut Vec<String>| {
        let joined = tokens.join(" ");
        if joined.is_empty() || stop_words.contains(&joined) || stop_forms.contains(&joined) {
            return;
        }
        // A bare digit run (`1`, from a `$1$` alias) matches random
        // numbers; a spelling carries letters.
        if !joined.chars().any(|c| c.is_ascii_alphabetic()) || joined.len() < 2 {
            return;
        }
        if tokens.len() == 1 {
            if !spellings.contains(&joined) {
                spellings.push(joined);
            }
        } else if tokens.len() == 2 && !sequences.contains(&joined) {
            sequences.push(joined);
        }
        // Three or more tokens is an API shape, not a spelling: the
        // row's bare names reach it through the one- and two-token
        // aliases.
    };
    for aliases in row.aliases.values() {
        for alias in aliases {
            let tokens = tokenize(alias);
            add_form(&tokens, &mut spellings, &mut sequences);
        }
    }
    for ambiguous in &row.ambiguous_tokens {
        // An ambiguous token is itself a spelling, gated by the
        // context signal instead of firing unconditionally.
        let tokens = tokenize(ambiguous);
        add_form(&tokens, &mut spellings, &mut sequences);
    }
    let ambiguous: Vec<String> = row
        .ambiguous_tokens
        .iter()
        .map(|token| tokenize(token).join(" "))
        .filter(|form| !form.is_empty() && !stop_words.contains(form))
        .collect();
    let entry = semantics.signal.get(&row.canonical);
    let defaults = &semantics.defaults;
    let context = entry
        .map(|e| e.context.clone())
        .filter(|c| !c.is_empty())
        .unwrap_or_else(|| defaults.context.clone());
    let string_context = entry
        .map(|e| e.string_context.clone())
        .filter(|c| !c.is_empty())
        .unwrap_or_else(|| defaults.string_context.clone());
    let local_only = entry.map(|e| e.local_only.clone()).unwrap_or_default();
    let prefixes = entry.map(|e| e.prefixes.clone()).unwrap_or_default();
    let severity = severity_of(&row.category);
    let replacement = if row.replacement.is_empty() {
        default_replacement(&row.category)
    } else {
        row.replacement.clone()
    };
    let recommendation = recommendation_of(&row.category, &row.canonical, &replacement, &row.pqc);
    let migration = if row.category == "quantum-risk" && replacement.is_empty() {
        Some(default_replacement(&row.category))
    } else if row.category == "quantum-risk" {
        Some(replacement.clone())
    } else {
        None
    };
    let end_of_life = if row.end_of_life.is_empty() {
        None
    } else {
        Some(
            row.end_of_life
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<BTreeMap<String, String>>(),
        )
    };
    AlgorithmSpec {
        canonical: row.canonical.clone(),
        category: row.category.clone(),
        severity,
        spellings,
        sequences,
        ambiguous,
        local_only,
        context_tokens: context,
        string_context,
        prefixes,
        recommendation,
        replacement,
        cwe: row.cwe.clone(),
        migration,
        pqc: pqc_of(&row.pqc),
        reference: AlgorithmReference {
            state: row.state.clone(),
            quantum: row.quantum.clone(),
            end_of_life,
        },
        key_size: row.key_size.clone(),
        masks: Vec::new(),
    }
}

/// The severity of a finding category, the rule table's convention
/// (specification 6.1).
fn severity_of(category: &str) -> Severity {
    match category {
        "broken-algorithm" | "weak-mode" | "short-key" => Severity::High,
        "deprecated-algorithm" | "insecure-randomness" => Severity::Medium,
        _ => Severity::Info,
    }
}

/// The replacement the recommendation names when the reference row
/// carries none.
fn default_replacement(category: &str) -> String {
    match category {
        "quantum-risk" => "ML-KEM / ML-DSA".to_string(),
        "pqc-detected" => "the standardized name".to_string(),
        _ => "a modern standard".to_string(),
    }
}

/// The recommendation, generated from the row's verdict: the
/// reference carries no recommendation text, and the wording stays
/// with the engine so a reference update never changes it.
fn recommendation_of(category: &str, canonical: &str, replacement: &str, pqc: &str) -> String {
    match category {
        "broken-algorithm" => format!(
            "Replace {canonical} with {replacement}; {canonical} is cryptographically broken and must not protect data."
        ),
        "deprecated-algorithm" => {
            format!("Replace {canonical} with {replacement}; {canonical} is deprecated.")
        }
        "weak-mode" => format!(
            "Replace the {canonical} mode with {replacement}; it leaks structure or carries no integrity."
        ),
        "short-key" => format!("{canonical} is breakable today; migrate to {replacement}."),
        "quantum-risk" => format!(
            "{canonical} is breakable by a quantum computer; plan the migration to {replacement}."
        ),
        "pqc-detected" => match pqc {
            "pqc-ready" => format!("{canonical} is a standardized post-quantum algorithm."),
            "pqc-hybrid" => format!(
                "{canonical} is a hybrid classical and post-quantum algorithm, the recommended transition shape."
            ),
            _ => format!(
                "{canonical} is a round-3 name; migrate the identifier to the standardized spelling ({replacement})."
            ),
        },
        "insecure-randomness" => {
            format!("Replace {canonical} with the platform's cryptographic generator.")
        }
        _ => format!("Review the use of {canonical} against {replacement}."),
    }
}

/// The report's PQC state of the row's `pqc` field.
fn pqc_of(pqc: &str) -> PqcState {
    match pqc {
        "pqc-ready" => PqcState::PqcReady,
        "pqc-hybrid" => PqcState::PqcHybrid,
        "pqc-legacy-name" => PqcState::PqcLegacyName,
        "vulnerable" => PqcState::Vulnerable,
        _ => PqcState::Na,
    }
}

/// Fold a spelling or token: ASCII lowercase, trimmed.
pub(crate) fn fold(text: &str) -> String {
    text.trim().to_ascii_lowercase()
}
