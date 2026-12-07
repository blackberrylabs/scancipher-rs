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
//! The layer has three parts, all data-driven from
//! `crates/core/data/token_table.toml` (see `table.rs` for the
//! sourced-reference swap):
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
//!    argument), key size (an integer literal at a key-generation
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

mod analyze;
mod table;
mod walk;

pub(crate) use analyze::{rule_id, title};

use std::ops::Range;

pub use table::TokenTable;
use tree_sitter::Tree;

use crate::models::{PqcState, Severity};
use crate::rules::Profile;
use crate::tree::discriminate::Discrimination;
use crate::tree::Grammar;

/// One finding of the token layer: the location and the full report
/// field set, so the scan builds the same item shape as a rule
/// finding - same stable-id contract, same evidence, same CBOM,
/// JSON and SARIF surfaces.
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
) -> Vec<TokenFinding> {
    let facts = walk::walk(grammar, tree, text, discrimination);
    analyze::analyze(&facts, text, TokenTable::shared(), profile)
}
