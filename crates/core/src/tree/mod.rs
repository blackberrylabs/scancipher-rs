//! Syntax-tree pass over prefiltered candidate files
//! (docs/arbitration-syntax-tree.md, sections 1, 5 and 6).
//!
//! The tree confirms, enriches or suppresses what the regex
//! prefilter already found; it never goes looking on its own, so it
//! runs only on files the prefilter kept. Phase 2 adds the
//! discrimination analysis (a): a finding whose matched span sits
//! inside a comment, or inside a prose string - an argument of a
//! logging, printing or formatting call, or a standalone message -
//! is suppressed, by default for every rule whose evidence is an
//! algorithm or API name and as declared in the rule's
//! `[rule.tree]` block otherwise, and a receiver use duplicates
//! its declaration's detection of the same
//! rule collapses there. The fallback is total - a file with no
//! grammar, a parse that runs past the timeout or a tree
//! contaminated with `ERROR` nodes above the threshold yields "no
//! opinion" and the regex-only result stands, so the engine is
//! never worse than the line engine on any file. Phase 3 (first
//! half) adds the analyses (c), (d) and the positional facts of
//! section 5: import-alias resolution rewrites an aliased call to
//! its fully qualified package and runs the opted-in rules'
//! resolved patterns on the rewritten line; multi-line literal
//! initializers are flattened to their declaration line and scanned
//! with the `initializer` rules' patterns; positional size and
//! range-draw candidates are findings only once the tree confirms
//! the fact. Phase 3b (the second half) adds the propagation
//! analyses of section 5b: a receiver size-setter call confirmed
//! through the algorithm factory of the receiver's declaration, a
//! receiver call confirmed through its declaration's factory, a
//! wrapper function's generator call reified with the caller's
//! literal, and an IV/nonce-named getter function synthesized as
//! `name = <returned literal>` for the getter rules - a
//! synthetic-only rule set the line scan never sees. Phase 4
//! adds the duplicate collapse: a finding the tree produced -
//! a confirmed candidate or an addition - that lands on a line a
//! plain regex item of the same category already reports is one
//! fact found twice, and the regex item is the one that stands.

// Crate-visible for the token-prototype module, which reuses the
// discrimination facts for its code-position gate.
pub(crate) mod discriminate;
mod registry;

use std::ops::{ControlFlow, Range};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tree_sitter::{ParseOptions, ParseState, Parser, Point, Tree};

use crate::rules::LineMatch;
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

/// The tree pass with the parse kept: the token layer
/// (docs/arbitration-token-semantics.md) reuses the same tree and
/// the same discrimination for its own walk, so a file is parsed
/// once per scan whatever asks for it. The parse count is taken
/// here, once.
pub(crate) fn analyze_file_full(
    grammar: Grammar,
    text: &str,
    with_query: bool,
) -> Option<(Tree, Option<Discrimination>)> {
    FILES_PARSED.fetch_add(1, Ordering::Relaxed);
    let tree = parse(grammar, text, PARSE_TIMEOUT)?;
    if !with_query {
        return Some((tree, None));
    }
    let discrimination = collect(grammar, &tree, text);
    Some((tree, Some(discrimination)))
}

/// Arbitrate the line matches of one file against its
/// discrimination analysis: drop the matches the prose suppression
/// applies to (a comment, a prose string - by default for every
/// rule whose evidence is an algorithm or API name, or as the rule's
/// `[rule.tree]` block declares), then collapse the receiver uses
/// whose declaration already carries the same rule's detection.
/// Matches of the content categories without a tree block, of the
/// `prose_evidence` opt-outs, and every match when there is no
/// opinion, stand untouched, in the same order.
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
    // Pass 1: the string and comment suppression. Every rule whose
    // evidence is an algorithm or API name suppresses its prose and
    // comment mentions by default; a rule's `[rule.tree]` block is
    // the explicit per-rule control, and `prose_evidence` opts a
    // rule out of the default (its evidence can legitimately be
    // prose). The other rules - the content categories, the
    // opt-outs - never consult the tree.
    let kept: Vec<bool> = matches
        .iter()
        .zip(&spans)
        .map(|((_, line_match), span)| {
            let (suppress_comment, suppress_prose) = line_match.rule.rule.prose_suppression();
            match analysis.context(span.clone()) {
                Context::Comment => !suppress_comment,
                Context::Prose => !suppress_prose,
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

/// Compose the tree pass over the arbitrated matches of one file
/// (docs/arbitration-syntax-tree.md, section 5): confirm the
/// candidates of the confirming analyses (`positional_size`,
/// `range_draw`), add the findings the regex could not see - an
/// aliased call resolved to its package, a multi-line literal
/// initializer flattened to its declaration line - and return the
/// merged set. Without an opinion the confirming candidates are
/// dropped (those rules never existed for the line engine) and
/// everything else stands untouched. The closures scan one line
/// with the rules that opted into a given analysis; the engine
/// provides them.
///
/// Phase 4 adds the same-line, same-category collapse: a finding
/// the tree produced - a confirmed candidate of a confirming
/// analysis, an addition below - that lands on a line a plain
/// regex item of the same category already reports describes one
/// fact twice (`rsaGen.initialize(2048)` fires RSA-SIZE through
/// the regex and QUANTUM-JCA-KEYSIZE through the receiver
/// binding). The regex item is the one that stands, the
/// tree-produced one drops: the regex finding is what the line
/// engine produces on its own, so the line, the item and the id
/// a `--no-default-features` build and a pre-tree baseline carry
/// stay untouched - the regex result is never the side that
/// disappears. The choice is deterministic by construction: no
/// timing, no grammar opinion, no order dependence.
pub(crate) fn compose<'a>(
    analysis: Option<&Discrimination>,
    matched: Vec<(usize, crate::rules::LineMatch<'a>)>,
    lines: &[&str],
    text: &str,
    scan_analysis: impl Fn(&str, &str) -> Vec<crate::rules::LineMatch<'a>>,
    scan_resolved: impl Fn(&str) -> Vec<crate::rules::LineMatch<'a>>,
    scan_synthetic: impl Fn(&str, &str) -> Vec<crate::rules::LineMatch<'a>>,
) -> Vec<(usize, crate::rules::LineMatch<'a>)> {
    let Some(analysis) = analysis else {
        return matched
            .into_iter()
            .filter(|(_, line_match)| !confirms(line_match))
            .collect();
    };
    let starts = line_starts(text);
    // Pass 1: the confirming analyses. The candidate's span must
    // sit inside the fact the tree confirms, and the fact must name
    // the rule's own data (its size table, its range shape, its
    // factory list).
    let mut kept: Vec<(usize, crate::rules::LineMatch<'a>)> = Vec::with_capacity(matched.len());
    let mut tree_produced: Vec<bool> = Vec::with_capacity(matched.len());
    for (index, line_match) in matched {
        let tree_item = confirms(&line_match);
        if tree_item {
            let spec = line_match
                .rule
                .rule
                .tree
                .as_ref()
                .expect("a confirming candidate carries its tree block");
            let span = file_span(&starts, index, line_match.span);
            let confirmed = match spec.analysis.as_str() {
                "positional_size" => {
                    let size = spec.size_argument.as_ref().expect("validated at rule load");
                    analysis.confirms_positional(span, &size.functions, size.index, size)
                }
                "range_draw" => analysis.is_range_draw(span),
                "receiver_size" => {
                    let size = spec.receiver_size.as_ref().expect("validated at rule load");
                    analysis.confirms_receiver_size(span, size, text)
                }
                "receiver_factory" => {
                    let factory = spec
                        .receiver_factory
                        .as_ref()
                        .expect("validated at rule load");
                    analysis.confirms_receiver_factory(span, &factory.sources, text)
                }
                "argument_alias" => {
                    let alias = spec
                        .argument_alias
                        .as_ref()
                        .expect("validated at rule load");
                    analysis.confirms_argument_alias(span, alias, text)
                }
                // Unreachable: confirms() names the confirming set.
                _ => false,
            };
            if !confirmed {
                continue;
            }
        }
        kept.push((index, line_match));
        tree_produced.push(tree_item);
    }
    // Pass 1b (phase 4): the same-line, same-category collapse. A
    // tree-produced finding whose line a plain regex item of the
    // same category already reports is a duplicate of one fact;
    // the regex item stands and the tree-produced one drops. The
    // slot table is built from the surviving regex items only, so
    // the decision never depends on the order the rules matched in.
    let regex_slots: Vec<(usize, &str)> = kept
        .iter()
        .zip(&tree_produced)
        .filter(|(_, tree_item)| !**tree_item)
        .map(|((index, line_match), _)| (*index, line_match.rule.rule.category.as_str()))
        .collect();
    // A dropped receiver item read the declaration the line engine
    // cannot see: when it names another algorithm than the regex item
    // over the same call, that name carries over.
    let receivers: Vec<(usize, (usize, usize), &'a crate::rules::CompiledRule)> = kept
        .iter()
        .zip(&tree_produced)
        .filter(|((_, line_match), tree_item)| {
            **tree_item
                && line_match
                    .rule
                    .rule
                    .tree
                    .as_ref()
                    .is_some_and(|spec| spec.analysis == "receiver_size")
        })
        .map(|((index, line_match), _)| (*index, line_match.span, line_match.rule))
        .collect();
    let kept: Vec<(usize, crate::rules::LineMatch<'a>)> = kept
        .into_iter()
        .zip(tree_produced)
        .filter(|((index, line_match), tree_item)| {
            !*tree_item || !regex_slots.contains(&(*index, line_match.rule.rule.category.as_str()))
        })
        .map(|((index, mut line_match), tree_item)| {
            if !tree_item {
                line_match.named_by = receivers
                    .iter()
                    .find(|(line, span, receiver)| {
                        let (rule, other) = (&line_match.rule.rule, &receiver.rule);
                        *line == index
                            && other.category == rule.category
                            && other.algorithm != rule.algorithm
                            && span.0 < line_match.span.1
                            && line_match.span.0 < span.1
                    })
                    .map(|(_, _, receiver)| *receiver);
            }
            (index, line_match)
        })
        .collect();
    let existing: Vec<(usize, &str)> = kept
        .iter()
        .map(|(index, line_match)| (*index, line_match.rule.rule.id.as_str()))
        .collect();
    let reported = Reported {
        rules: existing,
        categories: regex_slots,
    };
    // Pass 2: the additions the regex could not see. An addition
    // that lands on a line a plain regex item of the same
    // category already reports collapses the same way (pass 1b):
    // the regex item stands, the addition drops.
    let mut additions = alias_additions(analysis, lines, &starts, &reported, &scan_resolved);
    additions.extend(call_argument_additions(
        analysis,
        text,
        &starts,
        &reported,
        &additions,
        &scan_analysis,
    ));
    additions.extend(initializer_additions(
        analysis,
        lines,
        text,
        &starts,
        &reported,
        &additions,
        &scan_analysis,
    ));
    additions.extend(binding_additions(
        analysis,
        lines,
        text,
        &starts,
        &reported,
        &additions,
        &scan_synthetic,
    ));
    additions.extend(getter_additions(
        analysis,
        lines,
        text,
        &starts,
        &reported,
        &additions,
        &scan_synthetic,
    ));
    additions.extend(wrapper_additions(
        analysis,
        lines,
        text,
        &starts,
        &reported,
        &additions,
        &scan_analysis,
    ));
    additions.sort_by_key(|(index, line_match)| {
        (*index, line_match.column, line_match.rule.rule.id.as_str())
    });
    additions.dedup_by(|a, b| a.0 == b.0 && a.1.rule.rule.id == b.1.rule.rule.id);
    let mut out = kept;
    out.extend(additions);
    out
}

/// True when the match's rule opted into a confirming analysis: its
/// regex candidate is a finding only once the tree confirms it.
fn confirms(line_match: &crate::rules::LineMatch<'_>) -> bool {
    line_match.rule.rule.tree.as_ref().is_some_and(|spec| {
        crate::rules::CONFIRMING_TREE_ANALYSES.contains(&spec.analysis.as_str())
    })
}

/// The file-absolute byte span of a line-relative match span.
fn file_span(starts: &[usize], line: usize, span: (usize, usize)) -> Range<usize> {
    let start = starts.get(line).copied().unwrap_or(0) + span.0;
    start..start + (span.1 - span.0)
}

/// The collapse table of the composed pass (phase 4): the
/// `(line, rule id)` pairs of every surviving finding - an
/// addition of a rule that already reported on the line never
/// adds a second item - and the `(line, category)` slots a plain
/// regex item occupies, which a tree-produced finding of the same
/// slot must not duplicate.
struct Reported<'a> {
    rules: Vec<(usize, &'a str)>,
    categories: Vec<(usize, &'a str)>,
}

/// The alias-resolved additions (docs/arbitration-syntax-tree.md,
/// 5c): each line holding an aliased call is rewritten to the fully
/// qualified form and scanned with the `import_alias` rules'
/// resolved patterns; a rule that already matched the original line
/// keeps its own finding, a resolved match whose line and category a
/// plain regex item already reports collapses onto it (phase 4),
/// and a resolved match that lands in prose respects the rule's
/// suppressed contexts like any other finding.
fn alias_additions<'a>(
    analysis: &Discrimination,
    lines: &[&str],
    starts: &[usize],
    reported: &Reported<'_>,
    scan_resolved: &dyn Fn(&str) -> Vec<crate::rules::LineMatch<'a>>,
) -> Vec<(usize, crate::rules::LineMatch<'a>)> {
    let mut by_line: std::collections::BTreeMap<usize, Vec<(Range<usize>, String)>> =
        std::collections::BTreeMap::new();
    for (use_span, target) in analysis.alias_uses() {
        let line = line_index(starts, use_span.start);
        let start = starts.get(line).copied().unwrap_or(0);
        by_line.entry(line).or_default().push((
            (use_span.start - start)..(use_span.end - start),
            target.clone(),
        ));
    }
    let mut out = Vec::new();
    for (line, mut edits) in by_line {
        edits.sort_by_key(|(span, _)| span.start);
        edits.dedup_by(|a, b| a.0 == b.0);
        let original = lines.get(line).copied().unwrap_or("");
        let resolved = apply_edits(original, &edits);
        for line_match in scan_resolved(&resolved) {
            let rule = &line_match.rule.rule;
            if reported.rules.contains(&(line, rule.id.as_str()))
                || reported
                    .categories
                    .contains(&(line, rule.category.as_str()))
                || out
                    .iter()
                    .any(|(kept_line, kept): &(usize, LineMatch<'_>)| {
                        *kept_line == line && kept.rule.rule.id == rule.id
                    })
            {
                continue;
            }
            // Map the resolved match back to the original text: the
            // finding's location and excerpt are the code the author
            // wrote, and the prose suppression sees the real node.
            let start = map_back(&edits, line_match.span.0);
            let end = map_back(&edits, line_match.span.1).max(start);
            let span = (start, end);
            // No prose suppression here, unlike arbitrate: the
            // evidence is a call the query captured, and an aliased
            // call that is itself an argument of a formatting call
            // (fmt.Sprintf("..", mrand.Intn(..))) is classified
            // prose by the argument-container rule - the phase 2
            // suppression was built for matched string content, not
            // for call nodes. The false-positive guard is the clean
            // line budget of the corpora.
            let column = original[..start].chars().count() + 1;
            let excerpt: String = original
                .get(start..end)
                .unwrap_or(original)
                .chars()
                .take(80)
                .collect();
            out.push((
                line,
                crate::rules::LineMatch {
                    rule: line_match.rule,
                    column,
                    span,
                    value: span,
                    excerpt,
                    secret: None,
                    secret_bytes: None,
                    named_by: None,
                },
            ));
        }
    }
    out
}

/// The multi-line call additions (the `call_argument` analysis):
/// a call that spans lines is flattened to one - the newline and
/// carriage-return bytes each become one space, so every offset of
/// the flattened text maps back to the file - and the opted-in
/// rules' own patterns run over it. The finding anchors on the
/// argument the match carries: the overlapping argument with the
/// highest end, and the call's own span when the match holds no
/// argument at all. A rule that already reported the anchor line
/// keeps its own finding, and a flattened match whose line and
/// category a plain regex item already reports collapses onto it
/// (phase 4).
fn call_argument_additions<'a>(
    analysis: &Discrimination,
    text: &str,
    starts: &[usize],
    reported: &Reported<'_>,
    added: &[(usize, crate::rules::LineMatch<'a>)],
    scan_analysis: &dyn Fn(&str, &str) -> Vec<crate::rules::LineMatch<'a>>,
) -> Vec<(usize, crate::rules::LineMatch<'a>)> {
    let mut out = Vec::new();
    for call in analysis.calls().iter().filter(|call| call.multiline) {
        let Some(call_text) = text.get(call.span.clone()) else {
            continue;
        };
        let synthetic = call_text.replace(['\n', '\r'], " ");
        for line_match in scan_analysis(&synthetic, "call_argument") {
            let rule = &line_match.rule.rule;
            let start = call.span.start + line_match.span.0;
            let end = call.span.start + line_match.span.1;
            // The argument the match carries: the overlapping
            // argument with the highest end, whether the match
            // swallows it whole (a whole-call pattern carries its
            // last argument, the literal that made it a finding)
            // or stops inside it (an IV literal cut short by the
            // call's closing parenthesis).
            let anchor = call
                .args
                .iter()
                .filter(|arg| arg.start < end && start < arg.end)
                .max_by_key(|arg| arg.end);
            let anchor = anchor.cloned().unwrap_or_else(|| call.span.clone());
            let line = line_index(starts, anchor.start);
            if reported.rules.contains(&(line, rule.id.as_str()))
                || reported
                    .categories
                    .contains(&(line, rule.category.as_str()))
                || added.iter().chain(out.iter()).any(
                    |(kept_line, kept): &(usize, LineMatch<'_>)| {
                        *kept_line == line && kept.rule.rule.id == rule.id
                    },
                )
            {
                continue;
            }
            let line_start = starts.get(line).copied().unwrap_or(0);
            let start = anchor.start.saturating_sub(line_start);
            let end = anchor.end.saturating_sub(line_start).max(start);
            let column = text
                .get(line_start..anchor.start)
                .unwrap_or("")
                .chars()
                .count()
                + 1;
            let excerpt = line_match.excerpt.clone();
            out.push((
                line,
                crate::rules::LineMatch {
                    rule: line_match.rule,
                    column,
                    span: (start, end),
                    value: (start, end),
                    excerpt,
                    secret: None,
                    secret_bytes: None,
                    named_by: None,
                },
            ));
        }
    }
    out
}

/// The multi-line initializer additions
/// (docs/arbitration-syntax-tree.md, 5d): the declaration is
/// flattened to `name = <initializer>` and scanned with the
/// `initializer` rules' own patterns, which keeps every constant
/// check of the pattern - name shape, literal shape - over the
/// whole initializer. The finding anchors on the declaration line;
/// a rule that already matched a line of the declaration keeps its
/// own finding, and a flattened match whose line and category a
/// plain regex item already reports collapses onto it (phase 4).
fn initializer_additions<'a>(
    analysis: &Discrimination,
    lines: &[&str],
    text: &str,
    starts: &[usize],
    reported: &Reported<'_>,
    added: &[(usize, crate::rules::LineMatch<'a>)],
    scan_analysis: &dyn Fn(&str, &str) -> Vec<crate::rules::LineMatch<'a>>,
) -> Vec<(usize, crate::rules::LineMatch<'a>)> {
    let mut out = Vec::new();
    for init in analysis.initializers() {
        let Some(name) = text.get(init.name.clone()) else {
            continue;
        };
        let line = line_index(starts, init.name.start);
        let line_start = starts.get(line).copied().unwrap_or(0);
        let synthetic = format!("{name} = {}", init.text);
        for line_match in scan_analysis(&synthetic, "initializer") {
            let rule = &line_match.rule.rule;
            let decl_end = line_index(starts, init.value.end);
            let already = reported.rules.iter().any(|(kept_line, id)| {
                (line..=decl_end).contains(kept_line) && *id == rule.id.as_str()
            }) || reported
                .categories
                .contains(&(line, rule.category.as_str()))
                || added
                    .iter()
                    .any(|(kept_line, kept): &(usize, LineMatch<'_>)| {
                        *kept_line == line && kept.rule.rule.id == rule.id
                    })
                || out
                    .iter()
                    .any(|(kept_line, kept): &(usize, LineMatch<'_>)| {
                        *kept_line == line && kept.rule.rule.id == rule.id
                    });
            if already {
                continue;
            }
            let start = init.name.start - line_start;
            let end = init.name.end - line_start;
            let column = lines
                .get(line)
                .copied()
                .unwrap_or("")
                .get(..start)
                .unwrap_or("")
                .chars()
                .count()
                + 1;
            let excerpt: String = synthetic.chars().take(80).collect();
            out.push((
                line,
                crate::rules::LineMatch {
                    rule: line_match.rule,
                    column,
                    span: (start, end),
                    value: (start, end),
                    excerpt,
                    secret: None,
                    secret_bytes: None,
                    named_by: None,
                },
            ));
        }
    }
    out
}

/// The secret-binding additions (analysis `secret_binding`): a
/// declaration or assignment whose value carries a string literal -
/// directly, wrapped in a conversion call, or as a getter's
/// returned expression - or a numeric byte-array initializer is
/// synthesized as `<name> = "literal"` and scanned with the
/// analysis' rules; the rule's data then decides what the name and
/// the value mean, so a human-readable secret bound to an
/// unmistakable name is a finding the entropy gate could never
/// make, while placeholders, lookup keys, URLs, paths and format
/// strings are not. The finding anchors on the declaration line
/// (the return line for a getter); the evidence is redacted like
/// every secret rule's, and a finding whose line and category a
/// plain regex item already reports collapses onto it (phase 4).
fn binding_additions<'a>(
    analysis: &Discrimination,
    lines: &[&str],
    text: &str,
    starts: &[usize],
    reported: &Reported<'_>,
    added: &[(usize, crate::rules::LineMatch<'a>)],
    scan_synthetic: &dyn Fn(&str, &str) -> Vec<crate::rules::LineMatch<'a>>,
) -> Vec<(usize, crate::rules::LineMatch<'a>)> {
    let mut out = Vec::new();
    // The binding facts: a declaration binds at its name, a getter
    // at its returned expression (the line the literal lives on).
    let facts = analysis
        .bindings()
        .iter()
        .map(|binding| (&binding.name, &binding.value, false))
        .chain(
            analysis
                .getters()
                .iter()
                .map(|getter| (&getter.name, &getter.expr, true)),
        );
    for (name_span, value_span, is_getter) in facts {
        let Some(name) = text.get(name_span.clone()) else {
            continue;
        };
        let (anchor, evidence_span) = if is_getter {
            (value_span.start, value_span.clone())
        } else {
            (name_span.start, name_span.clone())
        };
        // The literal candidates of the value: the string literals
        // it holds, or the bytes of its numeric array initializer.
        // A byte array is binary material by construction - no
        // placeholder, URL or format-string shape can hide in it -
        // so it takes the byte gate, not the string gate.
        let mut candidates: Vec<(String, u32, bool, Range<usize>)> = analysis
            .string_literals_in(text, value_span)
            .into_iter()
            .map(|(content, span)| {
                let length = content.chars().count() as u32;
                (content, length, false, span)
            })
            .collect();
        if candidates.is_empty() {
            let flattened = text
                .get(value_span.clone())
                .unwrap_or("")
                .replace(['\n', '\r'], " ");
            if let Some((decoded, length, false)) = decoded_byte_array(&flattened) {
                candidates.push((decoded, length, true, 0..0));
            }
        }
        // A getter's returned expression is ambiguous material: an
        // argument of a returned call is a parameter of the
        // operation (an algorithm or an encoding name), so a getter
        // carries material only when the expression is the literal
        // itself, or when the rule's data marks the expression as a
        // lookup with a fallback - whose literals, read from the
        // fallback backwards, the value gate then tells apart.
        let expression = text.get(value_span.clone()).unwrap_or("");
        let bare_literal = {
            let trimmed = expression.trim_start_matches(['b', 'B', 'r', 'R']).trim();
            trimmed.starts_with('"') || trimmed.starts_with('\'')
        };
        // One fact, one item: the first literal that passes the
        // gate carries the binding. For a getter the candidates run
        // from the last literal backwards: the fallback of a lookup
        // is what the function returns when the lookup fails, and
        // it is the hardcoded material.
        let indices: Vec<usize> = if is_getter {
            (0..candidates.len()).rev().collect()
        } else {
            (0..candidates.len()).collect()
        };
        for index in indices {
            let (candidate, length, material, literal_span) = &candidates[index];
            let synthetic = format!("{name} = \"{candidate}\"");
            let line = line_index(starts, anchor);
            let line_start = starts.get(line).copied().unwrap_or(0);
            for line_match in scan_synthetic(&synthetic, "secret_binding") {
                let rule = &line_match.rule.rule;
                let Some(spec) = rule
                    .tree
                    .as_ref()
                    .and_then(|tree| tree.secret_binding.as_ref())
                else {
                    continue;
                };
                if is_getter
                    && !bare_literal
                    && !spec
                        .getter_fallbacks
                        .iter()
                        .any(|marker| expression.contains(marker))
                {
                    continue;
                }
                if !spec.is_strong_name(name) {
                    continue;
                }
                // A string literal nested deeper than the rule's
                // bound is a parameter of an inner operation, not
                // the payload of a conversion call.
                if !*material && analysis.call_depth(literal_span) > spec.max_call_depth {
                    continue;
                }
                let accepted = if *material {
                    *length >= spec.min_value_length as u32
                } else {
                    spec.accepts_value(candidate, name)
                };
                if !accepted {
                    continue;
                }
                if reported.rules.contains(&(line, rule.id.as_str()))
                    || reported
                        .categories
                        .contains(&(line, rule.category.as_str()))
                    || added.iter().chain(out.iter()).any(
                        |(kept_line, kept): &(usize, LineMatch<'_>)| {
                            *kept_line == line && kept.rule.rule.id == rule.id
                        },
                    )
                {
                    continue;
                }
                let start = evidence_span.start.saturating_sub(line_start);
                let end = evidence_span
                    .end
                    .saturating_sub(line_start)
                    .min(lines.get(line).copied().unwrap_or("").len())
                    .max(start);
                let column = lines
                    .get(line)
                    .copied()
                    .unwrap_or("")
                    .get(..start)
                    .unwrap_or("")
                    .chars()
                    .count()
                    + 1;
                let secret = Some((
                    rule.kind.clone().unwrap_or_else(|| "secret".to_string()),
                    *length,
                ));
                out.push((
                    line,
                    crate::rules::LineMatch {
                        rule: line_match.rule,
                        column,
                        span: (start, end),
                        value: (start, end),
                        excerpt: String::new(),
                        secret,
                        secret_bytes: Some(candidate.clone()),
                        named_by: None,
                    },
                ));
                break;
            }
        }
    }
    out
}
/// carry a string literal to be a secret candidate.
fn decoded_byte_array(value: &str) -> Option<(String, u32, bool)> {
    for (open, close) in [('[', ']'), ('{', '}'), ('(', ')')] {
        let Some(open_position) = value.find(open) else {
            continue;
        };
        let inner_start = open_position + open.len_utf8();
        let Some(relative) = value[inner_start..].find(close) else {
            continue;
        };
        let inner = &value[inner_start..inner_start + relative];
        let mut bytes: Vec<u8> = Vec::new();
        let mut pure = false;
        for token in inner.split([',', ' ', '\t']) {
            if token.is_empty() {
                continue;
            }
            let parsed = if let Some(hex) = token
                .strip_prefix("0x")
                .or_else(|| token.strip_prefix("0X"))
            {
                u32::from_str_radix(hex, 16).ok()
            } else {
                token.parse::<u32>().ok()
            };
            match parsed.filter(|parsed| *parsed <= 255) {
                Some(byte) => {
                    pure = true;
                    bytes.push(byte as u8);
                }
                None => {
                    pure = false;
                    break;
                }
            }
        }
        if pure {
            let uniform = bytes.iter().all(|byte| *byte == bytes[0]);
            return Some((
                String::from_utf8_lossy(&bytes).into_owned(),
                bytes.len() as u32,
                uniform,
            ));
        }
    }
    None
}

/// The getter additions (docs/arbitration-syntax-tree.md, 5b): a
/// function whose body returns an expression holding a string
/// literal is synthesized as `<name> = <expression>` and scanned
/// with the getter rules' own patterns - the name shape and the
/// literal shape stay in the rule data, the engine names nothing.
/// The finding anchors on the line of the returned expression,
/// where the fixed literal lives; a getter finding whose line and
/// category a plain regex item already reports collapses onto it
/// (phase 4).
fn getter_additions<'a>(
    analysis: &Discrimination,
    lines: &[&str],
    text: &str,
    starts: &[usize],
    reported: &Reported<'_>,
    added: &[(usize, crate::rules::LineMatch<'a>)],
    scan_synthetic: &dyn Fn(&str, &str) -> Vec<crate::rules::LineMatch<'a>>,
) -> Vec<(usize, crate::rules::LineMatch<'a>)> {
    let mut out = Vec::new();
    for getter in analysis.getters() {
        let (Some(name), Some(expr)) =
            (text.get(getter.name.clone()), text.get(getter.expr.clone()))
        else {
            continue;
        };
        let synthetic = format!("{name} = {}", expr.replace(['\n', '\r'], " "));
        let line = line_index(starts, getter.expr.start);
        let line_start = starts.get(line).copied().unwrap_or(0);
        for line_match in scan_synthetic(&synthetic, "getter") {
            let rule = &line_match.rule.rule;
            if reported.rules.contains(&(line, rule.id.as_str()))
                || reported
                    .categories
                    .contains(&(line, rule.category.as_str()))
                || added
                    .iter()
                    .any(|(kept_line, kept): &(usize, LineMatch<'_>)| {
                        *kept_line == line && kept.rule.rule.id == rule.id
                    })
                || out
                    .iter()
                    .any(|(kept_line, kept): &(usize, LineMatch<'_>)| {
                        *kept_line == line && kept.rule.rule.id == rule.id
                    })
            {
                continue;
            }
            let start = getter.expr.start.saturating_sub(line_start);
            let end = getter.expr.end.saturating_sub(line_start).max(start);
            let column = lines
                .get(line)
                .copied()
                .unwrap_or("")
                .get(..start)
                .unwrap_or("")
                .chars()
                .count()
                + 1;
            let excerpt: String = synthetic.chars().take(80).collect();
            out.push((
                line,
                crate::rules::LineMatch {
                    rule: line_match.rule,
                    column,
                    span: (start, end),
                    value: (start, end),
                    excerpt,
                    secret: None,
                    secret_bytes: None,
                    named_by: None,
                },
            ));
        }
    }
    out
}

/// The wrapper additions (docs/arbitration-syntax-tree.md, 5b): a
/// wrapper function whose parameter reaches a call's keyword
/// argument is called with an integer literal at that parameter's
/// position; the call inside the wrapper is reified with the
/// caller's literal - the parameter identifier replaced by the
/// number - and the opted-in rules' own patterns run over the
/// reified form. The finding anchors on the caller's line, where
/// the size becomes known; a wrapper finding whose line and
/// category a plain regex item already reports collapses onto it
/// (phase 4). One level only: the wrapper's own callers are not
/// followed further.
fn wrapper_additions<'a>(
    analysis: &Discrimination,
    lines: &[&str],
    text: &str,
    starts: &[usize],
    reported: &Reported<'_>,
    added: &[(usize, crate::rules::LineMatch<'a>)],
    scan_analysis: &dyn Fn(&str, &str) -> Vec<crate::rules::LineMatch<'a>>,
) -> Vec<(usize, crate::rules::LineMatch<'a>)> {
    let mut out = Vec::new();
    for func in analysis.functions() {
        let Some(name) = text.get(func.name.clone()) else {
            continue;
        };
        // The keyword-argument bindings inside this function: a
        // parameter reaching a call's keyword argument.
        for binding in analysis.kwargs() {
            if !func.node.contains(&binding.value.start) {
                continue;
            }
            let Some(parameter) = text.get(binding.value.clone()) else {
                continue;
            };
            let Some(position) = func
                .params
                .iter()
                .position(|param| text.get(param.clone()) == Some(parameter))
            else {
                continue;
            };
            // The call sites of the wrapper: plain calls with an
            // integer literal at the parameter's position.
            for call in analysis.plain_calls() {
                if call.name != name
                    || !call
                        .args
                        .iter()
                        .any(|(arg_position, _)| *arg_position == position + 1)
                {
                    continue;
                }
                let Some((_, literal)) = call
                    .args
                    .iter()
                    .find(|(arg_position, _)| *arg_position == position + 1)
                else {
                    continue;
                };
                // Reify the bound call with the caller's literal.
                let Some(call_text) = text.get(binding.call.clone()) else {
                    continue;
                };
                let offset = binding.value.start.saturating_sub(binding.call.start);
                let Some(head) = call_text.get(..offset) else {
                    continue;
                };
                let tail_start = offset + binding.value.len();
                let tail = call_text.get(tail_start..).unwrap_or("");
                let synthetic = format!("{head}{literal}{tail}");
                let line = line_index(starts, call.name_span.start);
                for line_match in scan_analysis(&synthetic, "param_size") {
                    let rule = &line_match.rule.rule;
                    if reported.rules.contains(&(line, rule.id.as_str()))
                        || reported
                            .categories
                            .contains(&(line, rule.category.as_str()))
                        || added
                            .iter()
                            .any(|(kept_line, kept): &(usize, LineMatch<'_>)| {
                                *kept_line == line && kept.rule.rule.id == rule.id
                            })
                        || out
                            .iter()
                            .any(|(kept_line, kept): &(usize, LineMatch<'_>)| {
                                *kept_line == line && kept.rule.rule.id == rule.id
                            })
                    {
                        continue;
                    }
                    let line_start = starts.get(line).copied().unwrap_or(0);
                    let start = call.call_span.start.saturating_sub(line_start);
                    let end = call.call_span.end.saturating_sub(line_start).max(start);
                    let column = lines
                        .get(line)
                        .copied()
                        .unwrap_or("")
                        .get(..start)
                        .unwrap_or("")
                        .chars()
                        .count()
                        + 1;
                    let excerpt: String = text
                        .get(call.call_span.clone())
                        .unwrap_or("")
                        .chars()
                        .take(80)
                        .collect();
                    out.push((
                        line,
                        crate::rules::LineMatch {
                            rule: line_match.rule,
                            column,
                            span: (start, end),
                            value: (start, end),
                            excerpt,
                            secret: None,
                            secret_bytes: None,
                            named_by: None,
                        },
                    ));
                }
            }
        }
    }
    out
}

/// Rewrite a line by applying non-overlapping, sorted edits.
fn apply_edits(line: &str, edits: &[(Range<usize>, String)]) -> String {
    let mut out = String::with_capacity(line.len() + 64);
    let mut position = 0;
    for (span, target) in edits {
        if let Some(chunk) = line.get(position..span.start) {
            out.push_str(chunk);
        }
        out.push_str(target);
        position = span.end;
    }
    if let Some(chunk) = line.get(position..) {
        out.push_str(chunk);
    }
    out
}

/// Map a byte offset of the rewritten line back to the original:
/// inside a replaced region it maps to the edit's start, elsewhere
/// it shifts back by the length difference of the edits before it.
fn map_back(edits: &[(Range<usize>, String)], offset: usize) -> usize {
    let mut delta: isize = 0;
    for (span, target) in edits {
        let resolved_start = span.start as isize + delta;
        let resolved_end = resolved_start + target.len() as isize;
        if (offset as isize) < resolved_start {
            return offset.saturating_sub_signed(delta);
        }
        if (offset as isize) < resolved_end {
            return span.start;
        }
        delta += target.len() as isize - (span.end - span.start) as isize;
    }
    offset.saturating_sub_signed(delta)
}

/// The 0-based line index of a byte offset: the greatest line whose
/// start is at or before the offset.
fn line_index(starts: &[usize], offset: usize) -> usize {
    starts
        .binary_search_by(|start| start.cmp(&offset))
        .unwrap_or_else(|index| index.saturating_sub(1))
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
/// Crate-visible for the token-prototype module, which runs its
/// own walk over the same parse.
pub(crate) fn parse(grammar: Grammar, text: &str, timeout: Duration) -> Option<Tree> {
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

    /// A one-line code sample per grammar, each with a string, a
    /// comment, a plain call and a literal initializer: the node
    /// kinds of the embedded queries are exercised on real parses,
    /// so a grammar bump that renames a kind fails here, not in
    /// the field.
    const SAMPLES: &[(Grammar, &str)] = &[
        (Grammar::Python, "s = \"a\"\nsample(1)\n# comment\n"),
        (
            Grammar::Javascript,
            "const s = \"a\"; // comment\nsample(1);\n",
        ),
        (
            Grammar::Typescript,
            "const s: string = \"a\"; // comment\nsample(1);\n",
        ),
        (
            Grammar::Java,
            "class A { String s = \"a\"; void f() { sample(1); } }\n// comment\n",
        ),
        (Grammar::Kotlin, "val s = \"a\"\nsample(1)\n// comment\n"),
        (
            Grammar::Go,
            "package main\n\nvar s = \"a\"\nsample(1)\n\n// comment\n",
        ),
        (
            Grammar::Rust,
            "fn f() { let s = \"a\"; sample(1); }\n// comment\n",
        ),
        (
            Grammar::CSharp,
            "class A { string s = \"a\"; void F() { Sample(1); } }\n// comment\n",
        ),
        (
            Grammar::C,
            "int main() { char *s = \"a\"; sample(1); }\n// comment\n",
        ),
        (
            Grammar::Cpp,
            "int main() { char *s = \"a\"; sample(1); }\n// comment\n",
        ),
        (Grammar::Php, "<?php\n$s = \"a\";\nsample(1);\n// comment\n"),
        (Grammar::Ruby, "s = \"a\"\nsample(1)\n# comment\n"),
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
            assert!(
                names.contains("call.name"),
                "grammar {grammar:?} captures no plain call name"
            );
            assert!(
                names.contains("call.args.node"),
                "grammar {grammar:?} captures no plain call arguments"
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
