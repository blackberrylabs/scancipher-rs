//! Discrimination analysis (a) of the tree pass
//! (docs/arbitration-syntax-tree.md, sections 5a and 6): classify
//! the matched byte span of a regex finding as code, string or
//! comment using the parse tree, so a rule that opts in through
//! `[rule.tree]` can drop its findings in prose - the algorithm
//! names a log line or a comment mentions - while keeping the
//! ones whose evidence is real code.
//!
//! The classification is never by node kind alone: a string
//! literal that is an argument of a logging, printing or
//! formatting call (the per-language allowlists live in the
//! `.scm` query files, as data) or a standalone message is prose;
//! a string argument of any other call - `Cipher.getInstance`,
//! `hashlib.new`, `createCipheriv` - is an argument the tree
//! keeps, because enumerating every crypto API of ten languages
//! is not maintainable while enumerating the logging and printing
//! ones is. A string nested inside a call nested in a prose call
//! belongs to the inner call, so `log.debug(json.dumps(cfg))`
//! does not turn a config string into prose.
//!
//! A finding whose span coincides exactly with the receiver of a
//! call collapses when the same rule already has a finding inside
//! that receiver's declaration - `mlDsa.initialize(...)` after
//! `KeyPairGenerator mlDsa = KeyPairGenerator.getInstance(...)`
//! is a duplicate of the declaration's detection, not a second
//! one.

use std::ops::Range;

use tree_sitter::{QueryCursor, StreamingIterator, Tree};

use super::Grammar;

/// The context of a matched byte span, per the tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Context {
    /// Real code: an identifier, a call, an operator.
    Code,
    /// Inside a comment node.
    Comment,
    /// A string argument of a logging / printing / formatting call,
    /// or a standalone message string: prose.
    Prose,
    /// A string the tree keeps: an argument of a call the prose
    /// allowlist does not name - a crypto-API argument among them -
    /// or a string literal in any other position.
    KeptString,
}

/// The discrimination facts of one parsed file: the byte ranges the
/// query captured, sorted and deduplicated. All checks are full
/// containment: a finding whose match only starts or ends inside a
/// node is not classified into it, so a pattern that spans code and
/// string (a call shape with its quoted argument) stays code.
pub struct Discrimination {
    /// Comment node ranges.
    comments: Vec<Range<usize>>,
    /// String literal node ranges.
    strings: Vec<Range<usize>>,
    /// Standalone string statement ranges (docstrings, echo).
    standalones: Vec<Range<usize>>,
    /// Argument container ranges of every call shape the query
    /// names, prose or not.
    call_args: Vec<Range<usize>>,
    /// The subset of `call_args` whose call name matched the prose
    /// allowlist.
    prose_args: Vec<Range<usize>>,
    /// Receiver identifier ranges of calls.
    receivers: Vec<Range<usize>>,
    /// Declaration ranges with their declared-name ranges.
    decls: Vec<Declaration>,
    /// The alias uses that resolve: the identifier span of a
    /// receiver or plain call name that the import table binds.
    alias_uses: Vec<(Range<usize>, String)>,
    /// Plain calls with an integer literal argument.
    sized_calls: Vec<SizedCall>,
    /// Multi-line literal initializers bound to a declarator.
    inits: Vec<Initializer>,
    /// The spans of the range-draw calls the query captured.
    range_draws: Vec<Range<usize>>,
}

/// One variable declaration the query captured: the whole
/// declaration (or declarator) and the declared name.
struct Declaration {
    decl: Range<usize>,
    name: Range<usize>,
}

/// One call with at least one integer literal argument, named by a
/// plain identifier: the positional facts (analysis
/// `positional_size`) read the argument the rule names. Calls
/// without an integer argument cannot confirm any size and are not
/// kept.
pub(crate) struct SizedCall {
    /// The call's name text.
    name: String,
    /// The name's byte range, to bind a regex candidate to its call.
    name_span: Range<usize>,
    /// Every argument that parses as an integer literal: its 1-based
    /// position and its value.
    args: Vec<(usize, u64)>,
}

/// One multi-line literal initializer bound to a declarator
/// (analysis `initializer`): the name the finding anchors on, the
/// whole span the rule already matched lines of, and the flattened
/// text the rule's pattern runs over.
pub(crate) struct Initializer {
    /// The declarator name's byte range.
    pub name: Range<usize>,
    /// The whole initializer's byte range.
    pub value: Range<usize>,
    /// The initializer text flattened to one line.
    pub text: String,
}

impl Discrimination {
    /// Classify a matched byte span.
    pub fn context(&self, span: Range<usize>) -> Context {
        if self.contains(&self.comments, &span) {
            return Context::Comment;
        }
        // A standalone message string is prose wherever its node
        // sits.
        if self.contains(&self.standalones, &span) {
            return Context::Prose;
        }
        // The minimal argument container containing the span names
        // the call the string belongs to: nested calls win over
        // their enclosing prose call, so a config string logged
        // through a nested call is not prose.
        let container = self
            .call_args
            .iter()
            .chain(self.prose_args.iter())
            .filter(|range| range.start <= span.start && span.end <= range.end)
            .min_by_key(|range| range.end - range.start);
        if let Some(container) = container {
            return if self.prose_args.contains(container) {
                Context::Prose
            } else {
                Context::KeptString
            };
        }
        if self.contains(&self.strings, &span) {
            return Context::KeptString;
        }
        Context::Code
    }

    /// True when the span is exactly a captured call receiver whose
    /// declared name has a declaration in the file carrying one of
    /// the kept same-rule findings: the receiver's use site is a
    /// duplicate of the declaration's detection.
    pub fn receiver_duplicates_declaration(
        &self,
        span: Range<usize>,
        text: &str,
        kept_same_rule: &[Range<usize>],
    ) -> bool {
        if !self.receivers.contains(&span) {
            return false;
        }
        let Some(name) = slice(text, &span) else {
            return false;
        };
        self.decls
            .iter()
            .filter(|declaration| slice(text, &declaration.name) == Some(name))
            .any(|declaration| {
                kept_same_rule.iter().any(|kept| {
                    *kept != span
                        && declaration.decl.start <= kept.start
                        && kept.end <= declaration.decl.end
                })
            })
    }

    /// True when one of the ranges fully contains the span.
    fn contains(&self, ranges: &[Range<usize>], span: &Range<usize>) -> bool {
        ranges
            .iter()
            .any(|range| range.start <= span.start && span.end <= range.end)
    }

    /// The alias uses that resolve: the byte span of each receiver
    /// or plain call name the import table binds, with its fully
    /// qualified target (analysis `import_alias`).
    pub(crate) fn alias_uses(&self) -> &[(Range<usize>, String)] {
        &self.alias_uses
    }

    /// The multi-line literal initializers (analysis `initializer`).
    pub(crate) fn initializers(&self) -> &[Initializer] {
        &self.inits
    }

    /// True when the span sits inside a call the query captured as a
    /// range draw (analysis `range_draw`).
    pub(crate) fn is_range_draw(&self, span: Range<usize>) -> bool {
        self.range_draws
            .iter()
            .any(|draw| draw.start <= span.start && span.end <= draw.end)
    }

    /// True when a call named by the rule's allowlist overlaps the
    /// candidate's span and carries one of the rule's sizes at the
    /// named argument index (analysis `positional_size`). The
    /// candidate's regex matched the call name, so the overlap binds
    /// it to its call.
    pub(crate) fn confirms_positional(
        &self,
        span: Range<usize>,
        functions: &[String],
        index: usize,
        sizes: &[u64],
    ) -> bool {
        self.sized_calls
            .iter()
            .filter(|call| {
                functions.contains(&call.name)
                    && call.name_span.start < span.end
                    && span.start < call.name_span.end
            })
            .any(|call| {
                call.args
                    .iter()
                    .any(|(position, value)| *position == index && sizes.contains(value))
            })
    }
}

/// A text slice by node range, None when the range is not a char
/// boundary (never, for parsed nodes of a decoded text).
fn slice<'a>(text: &'a str, range: &Range<usize>) -> Option<&'a str> {
    text.get(range.start..range.end)
}

/// Run the discrimination analysis over a parsed file: one query
/// walk collects every capture. The query is data pinned by tests;
/// unknown capture names are ignored, so a future pattern never
/// breaks the scan.
pub(crate) fn collect(grammar: Grammar, tree: &Tree, text: &str) -> Discrimination {
    let query = grammar.query();
    let mut cursor = QueryCursor::new();
    let mut comments = Vec::new();
    let mut strings = Vec::new();
    let mut standalones = Vec::new();
    let mut call_args = Vec::new();
    let mut prose_args = Vec::new();
    let mut receivers = Vec::new();
    let mut decls = Vec::new();
    let mut decl_ranges = Vec::new();
    let mut decl_names = Vec::new();
    let mut call_names = Vec::new();
    let mut imports: Vec<(String, String)> = Vec::new();
    let mut sized_calls = Vec::new();
    let mut inits = Vec::new();
    let mut range_draws = Vec::new();
    let mut matches = cursor.matches(query, tree.root_node(), text.as_bytes());
    while let Some(match_) = matches.next() {
        // The phase 3 facts pair captures within one match (a call
        // name with its arguments, a declarator with its
        // initializer, an alias with its target); gather the
        // captures of the match first, then handle each fact.
        let mut call_name: Option<tree_sitter::Node> = None;
        let mut call_args_node: Option<tree_sitter::Node> = None;
        let mut init_name: Option<Range<usize>> = None;
        let mut init_value: Option<tree_sitter::Node> = None;
        let mut alias: Option<String> = None;
        let mut target: Option<String> = None;
        let mut module: Option<String> = None;
        let mut orig: Option<String> = None;
        for capture in match_.captures() {
            let name = query.capture_names()[capture.index as usize];
            let node = capture.node;
            let range = Range {
                start: node.start_byte(),
                end: node.end_byte(),
            };
            match name {
                "string" => strings.push(range),
                "comment" => comments.push(range),
                "standalone" => standalones.push(range),
                "call.args" => call_args.push(range),
                "prose.args" => prose_args.push(range),
                "receiver" => receivers.push(range),
                "decl" => decl_ranges.push(range),
                "decl.name" => decl_names.push(range),
                "call.name" => {
                    call_names.push(range);
                    call_name = Some(node);
                }
                "call.args.node" => call_args_node = Some(node),
                "init.name" => init_name = Some(range),
                "init.value" => init_value = Some(node),
                "imp.alias" => alias = slice(text, &range).map(str::to_owned),
                "imp.target" => target = unquote(slice(text, &range)).map(str::to_owned),
                "imp.module" => module = unquote(slice(text, &range)).map(str::to_owned),
                "imp.orig" => orig = unquote(slice(text, &range)).map(str::to_owned),
                "range.draw" => range_draws.push(range),
                _ => {}
            }
        }
        // One import binding: the local alias and its target - the
        // path itself, or the module and the original name of a
        // from-import, joined into the qualified form.
        if let (Some(alias), Some(target)) = (&alias, target) {
            imports.push((alias.clone(), target));
        } else if let (Some(alias), Some(module), Some(orig)) = (&alias, module, orig) {
            imports.push((alias.clone(), format!("{module}.{orig}")));
        }
        // One plain call with at least one integer literal
        // argument: its name, the name's span, and every integer
        // argument with its 1-based position.
        if let (Some(name_node), Some(args_node)) = (call_name, call_args_node) {
            let mut args = Vec::new();
            for position in 0..args_node.named_child_count() {
                let Some(child) = args_node.named_child(position as u32) else {
                    continue;
                };
                if let Some(value) = int_literal(&text[child.start_byte()..child.end_byte()]) {
                    args.push((position + 1, value));
                }
            }
            if !args.is_empty() {
                sized_calls.push(SizedCall {
                    name: text[name_node.start_byte()..name_node.end_byte()].to_owned(),
                    name_span: Range {
                        start: name_node.start_byte(),
                        end: name_node.end_byte(),
                    },
                    args,
                });
            }
        }
        // One multi-line literal initializer bound to a declarator.
        if let (Some(name), Some(value_node)) = (init_name, init_value)
            && value_node.start_position().row != value_node.end_position().row
        {
            let value = Range {
                start: value_node.start_byte(),
                end: value_node.end_byte(),
            };
            inits.push(Initializer {
                name,
                value: value.clone(),
                text: text[value].replace(['\n', '\r'], " "),
            });
        }
    }
    // A declared name belongs to the smallest declaration range
    // containing it: the query may capture the declaration and the
    // name in separate patterns.
    for name in decl_names {
        if let Some(decl) = decl_ranges
            .iter()
            .filter(|decl| decl.start <= name.start && name.end <= decl.end)
            .min_by_key(|decl| decl.end - decl.start)
        {
            decls.push(Declaration {
                decl: decl.clone(),
                name,
            });
        }
    }
    // The alias uses: every receiver and plain call name the
    // import table binds, with its resolved target.
    let alias_uses = receivers
        .iter()
        .chain(call_names.iter())
        .filter_map(|span| {
            let identifier = slice(text, span)?;
            let target = imports.iter().find(|(alias, _)| alias == identifier)?;
            Some((span.clone(), target.1.clone()))
        })
        .collect();
    let sort = |ranges: &mut Vec<Range<usize>>| {
        ranges.sort_by_key(|range| (range.start, range.end));
        ranges.dedup();
    };
    sort(&mut comments);
    sort(&mut strings);
    sort(&mut standalones);
    sort(&mut call_args);
    sort(&mut prose_args);
    sort(&mut receivers);
    sort(&mut call_names);
    sort(&mut range_draws);
    decls.sort_by_key(|declaration| (declaration.decl.start, declaration.decl.end));
    decls.dedup_by(|a, b| a.decl == b.decl && a.name == b.name);
    imports.sort();
    imports.dedup();
    Discrimination {
        comments,
        strings,
        standalones,
        call_args,
        prose_args,
        receivers,
        decls,
        alias_uses,
        sized_calls,
        inits,
        range_draws,
    }
}

/// The text of a string-literal range without its quotes: import
/// paths arrive as string nodes.
fn unquote(raw: Option<&str>) -> Option<&str> {
    let raw = raw?.trim();
    raw.strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .or_else(|| {
            raw.strip_prefix('\'')
                .and_then(|inner| inner.strip_suffix('\''))
        })
        .or(Some(raw))
}

/// An integer literal argument, decimal or 0x-prefixed: the values
/// the positional facts compare against.
fn int_literal(raw: &str) -> Option<u64> {
    let raw = raw.trim();
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        raw.parse::<u64>().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::analyze_file;

    /// The analysis of a sample, with the query on.
    fn analyzed(grammar: Grammar, text: &str) -> Discrimination {
        analyze_file(grammar, text, true).expect("the sample parses")
    }

    /// The byte range of the first occurrence of a needle.
    fn span_of(text: &str, needle: &str) -> Range<usize> {
        let start = text
            .find(needle)
            .unwrap_or_else(|| panic!("the sample contains {needle:?}"));
        start..start + needle.len()
    }

    /// Every grammar classifies the four contexts: a prose string
    /// (an argument of a call the query's allowlist names), a
    /// crypto-API argument string (a call the allowlist does not
    /// name), a comment, and plain code. One keep case and one
    /// suppress case per language bucket, for each of the twelve
    /// grammars behind the ten buckets.
    /// One classification case: a needle and the context it must
    /// classify into.
    type Case = (&'static str, Context);
    /// One grammar's sample and its classification cases.
    type Sample = (Grammar, &'static str, &'static [Case]);

    #[test]
    fn every_grammar_classifies_the_four_contexts() {
        let samples: &[Sample] = &[
            (
                Grammar::Python,
                r#"
import hashlib
log.debug("issued via RS256 today", account)
digest = hashlib.new("md5")
# legacy mlkem path pending
"""module docstring mentions kyber"""
"#,
                &[
                    ("RS256", Context::Prose),
                    ("md5", Context::KeptString),
                    ("mlkem", Context::Comment),
                    ("kyber", Context::Prose),
                    ("hashlib.new", Context::Code),
                ],
            ),
            (
                Grammar::Javascript,
                r#"
console.log("token signed with RS256");
const c = createCipheriv("des", key);
// mlkem pending
"#,
                &[
                    ("RS256", Context::Prose),
                    ("des", Context::KeptString),
                    ("mlkem", Context::Comment),
                    ("createCipheriv", Context::Code),
                ],
            ),
            (
                Grammar::Typescript,
                r#"
console.log("token signed with RS256");
const c: Cipher = createCipheriv("des", key);
// mlkem pending
"#,
                &[
                    ("RS256", Context::Prose),
                    ("des", Context::KeptString),
                    ("mlkem", Context::Comment),
                    ("createCipheriv", Context::Code),
                ],
            ),
            (
                Grammar::Java,
                r#"
class S {
    void f() {
        log.debug("issued via RS256 for {}", a);
        Cipher c = Cipher.getInstance("RC4");
        /*
         * mlkem pending
         */
    }
}
"#,
                &[
                    ("RS256", Context::Prose),
                    ("RC4", Context::KeptString),
                    ("mlkem", Context::Comment),
                    ("Cipher.getInstance", Context::Code),
                ],
            ),
            (
                Grammar::Kotlin,
                r#"
fun f() {
    log.info("signed with ES256 today")
    val c = Cipher.getInstance("RC4")
    // mlkem pending
}
"#,
                &[
                    ("ES256", Context::Prose),
                    ("RC4", Context::KeptString),
                    ("mlkem", Context::Comment),
                    ("Cipher.getInstance", Context::Code),
                ],
            ),
            (
                Grammar::Go,
                r#"
package main

func f() {
	log.Printf("kyber handshake pending", x)
	k := NewKEM("mlkem768")
	// kyber pending
}
"#,
                &[
                    ("kyber handshake", Context::Prose),
                    ("mlkem768", Context::KeptString),
                    ("// kyber pending", Context::Comment),
                    ("NewKEM", Context::Code),
                ],
            ),
            (
                Grammar::Rust,
                r#"
fn f() {
    println!("md5 fallback in use");
    let k = Kem::new("mlkem768");
    // kyber pending
}
"#,
                &[
                    ("md5 fallback", Context::Prose),
                    ("mlkem768", Context::KeptString),
                    ("kyber pending", Context::Comment),
                    ("Kem::new", Context::Code),
                ],
            ),
            (
                Grammar::CSharp,
                r#"
class S {
    void F() {
        Console.WriteLine("md5 is used here");
        var k = Kem.Create("mlkem768");
        // kyber pending
    }
}
"#,
                &[
                    ("md5 is used", Context::Prose),
                    ("mlkem768", Context::KeptString),
                    ("kyber pending", Context::Comment),
                    ("Kem.Create", Context::Code),
                ],
            ),
            (
                Grammar::C,
                r#"
#include <stdio.h>
int f(void) {
    printf("md5 is used\n");
    struct Kem k = kem_new("mlkem768");
    /* kyber pending */
    return 0;
}
"#,
                &[
                    ("md5 is used", Context::Prose),
                    ("mlkem768", Context::KeptString),
                    ("kyber pending", Context::Comment),
                    ("kem_new", Context::Code),
                ],
            ),
            (
                Grammar::Cpp,
                r#"
#include <cstdio>
int f() {
    printf("md5 is used\n");
    auto k = kem_new("mlkem768");
    /* kyber pending */
    return 0;
}
"#,
                &[
                    ("md5 is used", Context::Prose),
                    ("mlkem768", Context::KeptString),
                    ("kyber pending", Context::Comment),
                    ("kem_new", Context::Code),
                ],
            ),
            (
                Grammar::Php,
                r#"
<?php
printf("md5 is used");
$x = openssl_encrypt($d, "des-cbc", $k);
// mlkem pending
"#,
                &[
                    ("md5 is used", Context::Prose),
                    ("des-cbc", Context::KeptString),
                    ("mlkem", Context::Comment),
                    ("openssl_encrypt", Context::Code),
                ],
            ),
            (
                Grammar::Ruby,
                r#"
puts "md5 is used"
cipher = OpenSSL::Cipher.new("rc4")
# mlkem pending
"#,
                &[
                    ("md5 is used", Context::Prose),
                    ("rc4", Context::KeptString),
                    ("mlkem", Context::Comment),
                    ("OpenSSL::Cipher", Context::Code),
                ],
            ),
        ];
        for &(grammar, text, cases) in samples {
            let analysis = analyzed(grammar, text);
            for (needle, expected) in cases {
                let span = span_of(text, needle);
                assert_eq!(
                    analysis.context(span),
                    *expected,
                    "{grammar:?}: {needle:?} must classify as {expected:?}"
                );
            }
        }
    }

    /// A match that only starts or ends inside a node is not
    /// classified into it: a pattern spanning code and a crypto
    /// argument stays code.
    #[test]
    fn spans_are_classified_by_full_containment() {
        let text = concat!(
            "import hashlib\n",
            "h = hash(\"md5\")\n",
            "log.debug(json.dumps(cfg))\n",
        );
        let analysis = analyzed(Grammar::Python, text);
        // `hash("md5"` spans the call, the parenthesis and the
        // opening quote of the string: neither fully code nor fully
        // inside one node.
        let span = span_of(text, "hash(\"md5\"");
        assert_eq!(analysis.context(span), Context::Code);
    }

    /// A string inside a call nested in a prose call belongs to the
    /// inner call: logging a serialized config does not turn the
    /// config's algorithm names into prose.
    #[test]
    fn a_nested_call_keeps_its_own_strings() {
        let text = r#"
import json
log.debug(json.dumps({"alg": "RS256"}))
"#;
        let analysis = analyzed(Grammar::Python, text);
        // RS256 sits inside json.dumps's arguments, inside the
        // prose call's arguments: the minimal container is the
        // inner call, not the logger.
        let span = span_of(text, "RS256");
        assert_eq!(analysis.context(span), Context::KeptString);
    }

    /// The receiver collapse: a span that coincides with a call
    /// receiver collapses when the same rule already has a kept
    /// finding inside the receiver's declaration - the blind2
    /// `mlDsa.initialize(...)` shape - and not when the
    /// declaration carries no finding of that rule.
    #[test]
    fn a_receiver_duplicates_the_declaration_detection() {
        let text = r#"
class K {
    byte[] f() {
        KeyPairGenerator mlDsa = KeyPairGenerator.getInstance("ML-DSA-65");
        mlDsa.initialize(new SecureRandom());
        return mlDsa.generateKeyPair().getPublic().getEncoded();
    }
}
"#;
        let analysis = analyzed(Grammar::Java, text);
        let decl_finding = span_of(text, "ML-DSA-65");
        let receiver_uses: Vec<Range<usize>> = text
            .match_indices("mlDsa")
            .skip(1)
            .map(|(start, _)| start..start + "mlDsa".len())
            .collect();
        assert_eq!(receiver_uses.len(), 2, "one declaration, two uses");
        for receiver in &receiver_uses {
            assert!(
                analysis.receiver_duplicates_declaration(
                    receiver.clone(),
                    text,
                    std::slice::from_ref(&decl_finding)
                ),
                "the receiver use collapses onto the declaration's detection"
            );
        }
        // Without a finding inside the declaration, the receiver use
        // stands: the collapse never invents a duplicate.
        assert!(
            !analysis.receiver_duplicates_declaration(
                receiver_uses[0].clone(),
                text,
                &[span_of(text, "KeyPairGenerator")]
            ),
            "a different rule's finding does not anchor a collapse"
        );
        // The declared name itself is not a receiver: the
        // declaration's own finding is never collapsed away.
        let declared = span_of(text, "mlDsa");
        assert!(!analysis.receiver_duplicates_declaration(declared, text, &[decl_finding]));
    }

    /// The receiver collapse is data-driven: the grammars whose
    /// queries capture the receiver and declaration shapes collapse,
    /// and a use of a name whose declaration carries no same-rule
    /// finding never does.
    #[test]
    fn receiver_collapse_works_across_the_grammars_that_capture_it() {
        let samples: &[(Grammar, &str, &str, &str)] = &[
            (
                Grammar::Kotlin,
                r#"
fun f() {
    val mlDsa = KeyPairGenerator.getInstance("ML-DSA-65")
    mlDsa.initialize(1)
}
"#,
                "ML-DSA-65",
                "mlDsa",
            ),
            (
                Grammar::CSharp,
                r#"
class K {
    byte[] F() {
        var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        return mlDsa.ExportMlDsaPublicKey();
    }
}
"#,
                "MLDsa65",
                "mlDsa",
            ),
            (
                Grammar::Go,
                r#"
package main

func f() {
	mlDsa := GenerateMLDSA("ML-DSA-65")
	mlDsa.initialize(1)
}
"#,
                "ML-DSA-65",
                "mlDsa",
            ),
            (
                Grammar::Python,
                r#"
def f():
    ml_dsa = kem.new("ML-DSA-65")
    ml_dsa.initialize(1)
"#,
                "ML-DSA-65",
                "ml_dsa",
            ),
            (
                Grammar::Javascript,
                r#"
const mlDsa = kem.newInstance("ML-DSA-65");
mlDsa.initialize(1);
"#,
                "ML-DSA-65",
                "mlDsa",
            ),
            (
                Grammar::Rust,
                r#"
fn f() {
    let ml_dsa = Kem::new("ML-DSA-65");
    ml_dsa.initialize(1);
}
"#,
                "ML-DSA-65",
                "ml_dsa",
            ),
            (
                Grammar::C,
                r#"
struct Kem ml_dsa = kem_new("ML-DSA-65");
ml_dsa.init(1);
"#,
                "ML-DSA-65",
                "ml_dsa",
            ),
            (
                Grammar::Cpp,
                r#"
auto ml_dsa = kem_new("ML-DSA-65");
ml_dsa->init(1);
"#,
                "ML-DSA-65",
                "ml_dsa",
            ),
            (
                Grammar::Php,
                r#"
<?php
$mlDsa = kem_new("ML-DSA-65");
$mlDsa->init(1);
"#,
                "ML-DSA-65",
                "mlDsa",
            ),
            (
                Grammar::Ruby,
                r#"
ml_dsa = Kem.new("ML-DSA-65")
ml_dsa.init(1)
"#,
                "ML-DSA-65",
                "ml_dsa",
            ),
        ];
        for &(grammar, text, declared_finding, receiver_name) in samples {
            let analysis = analyzed(grammar, text);
            let decl_finding = span_of(text, declared_finding);
            let uses: Vec<(usize, Range<usize>)> = text
                .match_indices(receiver_name)
                .skip(1)
                .map(|(start, found)| (start, start..start + found.len()))
                .collect();
            assert_eq!(
                uses.len(),
                1,
                "{grammar:?}: one declaration, one receiver use"
            );
            assert!(
                analysis.receiver_duplicates_declaration(uses[0].1.clone(), text, &[decl_finding]),
                "{grammar:?}: the receiver use collapses"
            );
        }
    }
}
