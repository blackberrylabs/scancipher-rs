//! Syntax-tree pass over prefiltered candidate files
//! (docs/arbitration-syntax-tree.md, sections 1, 5 and 6).
//!
//! The tree confirms, enriches or suppresses what the regex
//! prefilter already found; it never goes looking on its own, so it
//! runs only on files the prefilter kept. Phase 2 adds the
//! discrimination analysis (a): a finding whose matched span sits
//! inside a comment, or inside a prose string - an argument of a
//! logging, printing or formatting call, or a standalone message -
//! is suppressed when its rule opts in through `[rule.tree]`, and a
//! receiver use duplicates its declaration's detection of the same
//! rule collapses there. The fallback is total - a file with no
//! grammar, a parse that runs past the timeout or a tree
//! contaminated with `ERROR` nodes above the threshold yields "no
//! opinion" and the regex-only result stands, so the engine is
//! never worse than the line engine on any file.

mod discriminate;
mod registry;

use std::ops::{ControlFlow, Range};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tree_sitter::{ParseOptions, ParseState, Parser, Point, Tree};

use discriminate::{Context, Discrimination, collect};
pub use registry::Grammar;

/// Parse timeout per file: a file that cannot be parsed in time
/// keeps its regex-only result. Generous against the measured
/// throughputs of the arbitration (section 4: 8-18 MB/s per core;
/// the scan's 10 MB size cap bounds the input), and the walk
/// stays parallel, so one slow file never blocks the scan.
const PARSE_TIMEOUT: Duration = Duration::from_millis(2_000);

/// Maximum share of `ERROR` nodes in a tree before the pass
/// returns "no opinion". A tree that mostly failed to parse says
/// nothing trustworthy about node contexts; the arbitration
/// measured real corpus files at 0 to 0.7 percent error nodes, so
/// a tenth of the tree is a generous contamination bound.
const MAX_ERROR_RATIO: f64 = 0.1;

/// Files handed to the parser since process start. Internal and
/// deliberately outside the reports - phase 1 changes no report
/// byte - so the plumbing tests can assert the candidates-only
/// gate and the measurements can count prefiltered files.
static FILES_PARSED: AtomicU64 = AtomicU64::new(0);

/// The grammar of a scanned file: the language bucket, with js/ts
/// and c/cpp resolved by extension. None means the bucket has no
/// grammar (config and material files, or an internal routing
/// bucket): the tree pass has no opinion on the file.
pub fn grammar_for(bucket: &str, extension: Option<&str>) -> Option<Grammar> {
    match bucket {
        "py" => Some(Grammar::Python),
        // The js bucket spans .js/.mjs/.cjs/.jsx and .ts/.tsx: two
        // grammars, one per extension family.
        "js" => match extension {
            Some("ts" | "tsx") => Some(Grammar::Typescript),
            _ => Some(Grammar::Javascript),
        },
        "java" => Some(Grammar::Java),
        "go" => Some(Grammar::Go),
        "rs" => Some(Grammar::Rust),
        "cs" => Some(Grammar::CSharp),
        // The c bucket spans .c/.h and .cpp/.hpp/.cc.
        "c" => match extension {
            Some("cpp" | "hpp" | "cc") => Some(Grammar::Cpp),
            _ => Some(Grammar::C),
        },
        "php" => Some(Grammar::Php),
        "rb" => Some(Grammar::Ruby),
        "kt" => Some(Grammar::Kotlin),
        _ => None,
    }
}

/// Tree pass over one prefiltered candidate file (phase 2). The
/// file is parsed whenever its bucket has a grammar - the
/// candidates-only gate is a phase 1 property the parsed-file
/// count pins - and the discrimination query runs only when the
/// caller has opted-in matches to arbitrate, so the analysis cost
/// is paid only when it can change a finding. None is "no
/// opinion": no grammar (the caller checks), a parse that ran
/// past the timeout, a tree contaminated past the threshold, or
/// no rule that opted in. The caller keeps its regex-only result.
pub(crate) fn analyze_file(
    grammar: Grammar,
    text: &str,
    with_query: bool,
) -> Option<Discrimination> {
    FILES_PARSED.fetch_add(1, Ordering::Relaxed);
    let tree = parse(grammar, text, PARSE_TIMEOUT)?;
    if !with_query {
        return None;
    }
    Some(collect(grammar, &tree, text))
}

/// Arbitrate the line matches of one file against its
/// discrimination analysis: drop the matches whose rule opted in
/// for the context they sit in (a comment, a prose string), then
/// collapse the receiver uses whose declaration already carries
/// the same rule's detection. Matches of rules without a tree
/// block, and every match when there is no opinion, stand
/// untouched, in the same order.
pub(crate) fn arbitrate<'a>(
    analysis: Option<&Discrimination>,
    matches: Vec<(usize, crate::rules::LineMatch<'a>)>,
    text: &str,
) -> Vec<(usize, crate::rules::LineMatch<'a>)> {
    let Some(analysis) = analysis else {
        return matches;
    };
    let starts = line_starts(text);
    let spans: Vec<Range<usize>> = matches
        .iter()
        .map(|(index, line_match)| {
            let start = starts.get(*index).copied().unwrap_or(0) + line_match.span.0;
            start..start + (line_match.span.1 - line_match.span.0)
        })
        .collect();
    // Pass 1: the string and comment suppression of the rules that
    // opted in. The other rules never consult the tree.
    let kept: Vec<bool> = matches
        .iter()
        .zip(&spans)
        .map(|((_, line_match), span)| {
            let Some(spec) = &line_match.rule.rule.tree else {
                return true;
            };
            match analysis.context(span.clone()) {
                Context::Comment => !spec.suppress_in.iter().any(|c| c == "comment"),
                Context::Prose => !spec.suppress_in.iter().any(|c| c == "string"),
                Context::Code | Context::KeptString => true,
            }
        })
        .collect();
    // Pass 2: the receiver collapse, only for the rules that opted
    // in and only on code matches - a receiver is an identifier.
    // The declaration's own finding must have survived pass 1: a
    // prose-suppressed mention does not anchor a collapse.
    let mut collapsed = vec![false; matches.len()];
    for index in 0..matches.len() {
        if !kept[index] || collapsed[index] {
            continue;
        }
        let rule = &matches[index].1.rule.rule;
        if rule.tree.is_none() || analysis.context(spans[index].clone()) != Context::Code {
            continue;
        }
        let same_rule: Vec<Range<usize>> = (0..matches.len())
            .filter(|&other| {
                kept[other]
                    && !collapsed[other]
                    && other != index
                    && matches[other].1.rule.rule.id == rule.id
            })
            .map(|other| spans[other].clone())
            .collect();
        if analysis.receiver_duplicates_declaration(spans[index].clone(), text, &same_rule) {
            collapsed[index] = true;
        }
    }
    let keep: Vec<bool> = (0..matches.len())
        .map(|index| kept[index] && !collapsed[index])
        .collect();
    let mut out = Vec::with_capacity(matches.len());
    for ((index, line_match), keep) in matches.into_iter().zip(keep) {
        if keep {
            out.push((index, line_match));
        }
    }
    out
}

/// The byte offset of every line of the text, indexed the way
/// `str::lines` numbers them: a match's line-relative span maps to
/// its file span by shifting with the line's start. A `\r` before
/// the newline belongs to the line in `split` but not in `lines`,
/// which only shrinks the line from its end, so the offsets of
/// every prefix agree.
fn line_starts(text: &str) -> Vec<usize> {
    let mut starts = Vec::with_capacity(64);
    let mut position = 0;
    for line in text.split('\n') {
        starts.push(position);
        position += line.len() + 1;
    }
    starts
}

/// Files handed to the parser since process start: the
/// candidates-only gate of the tree pass, observable by tests.
pub fn parsed_files() -> u64 {
    FILES_PARSED.load(Ordering::Relaxed)
}

/// Parse one file with a deadline. None is "no opinion": the
/// grammar could not parse the text in time (a cancelled parse
/// returns no tree), or the tree is contaminated with `ERROR`
/// nodes above the threshold. The caller keeps its regex-only
/// result either way. The scan's 10 MB size cap is enforced before
/// the file is read, so the input is already bounded here.
fn parse(grammar: Grammar, text: &str, timeout: Duration) -> Option<Tree> {
    let mut parser = Parser::new();
    // The language is pinned and load-tested; an assignment failure
    // would be a build error, not a scan condition.
    parser.set_language(&grammar.language()).ok()?;
    let deadline = Instant::now() + timeout;
    let mut progress = |_: &ParseState| {
        if Instant::now() >= deadline {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    let len = text.len();
    let mut chunks = |offset: usize, _: Point| &text[offset.min(len)..];
    let tree = parser.parse_with_options(
        &mut chunks,
        None,
        Some(ParseOptions::new().progress_callback(&mut progress)),
    )?;
    if error_ratio(&tree) > MAX_ERROR_RATIO {
        return None;
    }
    Some(tree)
}

/// Share of `ERROR` nodes in the tree, counted over every node of
/// a full walk.
fn error_ratio(tree: &Tree) -> f64 {
    let root = tree.root_node();
    let mut cursor = root.walk();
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
    use std::collections::HashMap;

    use tree_sitter::{QueryCursor, StreamingIterator};

    use super::*;

    /// A one-line code sample per grammar, each with a string and
    /// a comment: the node kinds of the embedded queries are
    /// exercised on real parses, so a grammar bump that renames a
    /// kind fails here, not in the field.
    const SAMPLES: &[(Grammar, &str)] = &[
        (Grammar::Python, "s = \"a\"\n# comment\n"),
        (Grammar::Javascript, "const s = \"a\"; // comment\n"),
        (Grammar::Typescript, "const s: string = \"a\"; // comment\n"),
        (Grammar::Java, "class A { String s = \"a\"; }\n// comment\n"),
        (Grammar::Kotlin, "val s = \"a\"\n// comment\n"),
        (Grammar::Go, "package main\n\nvar s = \"a\"\n\n// comment\n"),
        (Grammar::Rust, "fn f() { let s = \"a\"; }\n// comment\n"),
        (
            Grammar::CSharp,
            "class A { string s = \"a\"; }\n// comment\n",
        ),
        (Grammar::C, "int main() { char *s = \"a\"; }\n// comment\n"),
        (
            Grammar::Cpp,
            "int main() { char *s = \"a\"; }\n// comment\n",
        ),
        (Grammar::Php, "<?php\n$s = \"a\";\n// comment\n"),
        (Grammar::Ruby, "s = \"a\" # comment\n"),
    ];

    /// Every grammar loads under the pinned core (ABI in the
    /// supported range), parses its sample, and its embedded query
    /// compiles and captures at least one string and one comment.
    #[test]
    fn every_grammar_loads_and_its_query_compiles() {
        for (grammar, sample) in SAMPLES {
            let language = grammar.language();
            assert!(
                (tree_sitter::MIN_COMPATIBLE_LANGUAGE_VERSION..=tree_sitter::LANGUAGE_VERSION)
                    .contains(&language.abi_version()),
                "grammar {grammar:?} reports ABI {} outside the core's supported range",
                language.abi_version()
            );
            let tree = parse(*grammar, sample, PARSE_TIMEOUT)
                .unwrap_or_else(|| panic!("grammar {grammar:?} parses its sample"));
            let query = grammar.query();
            let mut cursor = QueryCursor::new();
            let mut names = std::collections::BTreeSet::new();
            let mut matches = cursor.matches(query, tree.root_node(), sample.as_bytes());
            while let Some(match_) = matches.next() {
                for capture in match_.captures() {
                    let name: &str = query.capture_names()[capture.index as usize];
                    names.insert(name);
                }
            }
            assert!(
                names.contains("string"),
                "grammar {grammar:?} captures no string node"
            );
            assert!(
                names.contains("comment"),
                "grammar {grammar:?} captures no comment node"
            );
        }
    }

    /// An unparsable file yields "no opinion": ERROR contamination
    /// above the threshold turns the pass off for that file, and
    /// the regex findings stand.
    #[test]
    fn an_unparsable_file_yields_no_opinion() {
        let garbage = "@@@ ]]] ))) ~~~ $$$ %%% \n((( !!! ^^^ *** ###\n";
        assert!(
            parse(Grammar::Python, garbage, PARSE_TIMEOUT).is_none(),
            "garbage must contaminate the tree past the threshold"
        );
    }

    /// A parse that runs past its deadline is cancelled and yields
    /// "no opinion", even on a perfectly parsable file.
    #[test]
    fn a_timed_out_parse_yields_no_opinion() {
        let text = "x = 1\n".repeat(64);
        assert!(
            parse(Grammar::Python, &text, Duration::ZERO).is_none(),
            "a parse whose deadline has passed must be cancelled"
        );
    }

    /// A file whose bucket has no grammar never reaches the
    /// parser: config and material buckets are out of the tree
    /// pass, and the js/ts and c/cpp splits follow the extension.
    #[test]
    fn the_registry_maps_buckets_and_extensions() {
        let mut expected: HashMap<(&str, Option<&str>), Option<Grammar>> = HashMap::new();
        expected.insert(("py", None), Some(Grammar::Python));
        expected.insert(("js", Some("js")), Some(Grammar::Javascript));
        expected.insert(("js", Some("ts")), Some(Grammar::Typescript));
        expected.insert(("js", Some("tsx")), Some(Grammar::Typescript));
        expected.insert(("java", None), Some(Grammar::Java));
        expected.insert(("go", None), Some(Grammar::Go));
        expected.insert(("rs", None), Some(Grammar::Rust));
        expected.insert(("cs", None), Some(Grammar::CSharp));
        expected.insert(("c", Some("c")), Some(Grammar::C));
        expected.insert(("c", Some("h")), Some(Grammar::C));
        expected.insert(("c", Some("cpp")), Some(Grammar::Cpp));
        expected.insert(("c", Some("cc")), Some(Grammar::Cpp));
        expected.insert(("php", None), Some(Grammar::Php));
        expected.insert(("rb", None), Some(Grammar::Ruby));
        expected.insert(("kt", None), Some(Grammar::Kotlin));
        expected.insert(("config", None), None);
        expected.insert(("material", None), None);
        expected.insert(("", None), None);
        for ((bucket, extension), grammar) in expected {
            assert_eq!(
                grammar_for(bucket, extension),
                grammar,
                "bucket {bucket:?} with extension {extension:?}"
            );
        }
    }
}
