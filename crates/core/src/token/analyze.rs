//! The findings of one parsed file: the algorithm tokens (part 1)
//! and the three semantic facts - PRNG seeding, key size, IV binding
//! (docs/arbitration-token-semantics.md, section 2) - with the
//! precision controls of the arbitration's section 4 folded in as
//! data: F1 (string-position gating), F2 (guard functions), F3
//! (receiver-use duplicates). The findings deduplicate to one per
//! line per canonical algorithm and one per line per fact rule; a
//! fact finding takes precedence over a token finding of the same
//! category on the same line, and a PQC hybrid entry masks the
//! canonicals it names on the lines it fires on.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use super::fills::{Binding, Fills, Generator, invocation, receiver_of, top_level_args};
use super::table::{AlgorithmSpec, TokenTable, fold};
use super::walk::{CallFact, FileFacts, TokenSpan, column_of, line_index, line_starts, tokenize};
use super::{PqcState, Profile, Severity, TokenFinding};

/// The classical asymmetric algorithms the key-generation fact
/// binds, by the token that names them: the reference rows'
/// canonical names, whose `key_size` tables the fact reads.
const KEYGEN_ALGORITHMS: &[(&str, &str)] = &[
    ("rsa", "RSA"),
    ("ecdsa", "ECDSA"),
    ("ecdh", "ECDH"),
    ("ecc", "ECDSA"),
    ("ec", "ECDSA"),
    ("dh", "DH"),
    ("diffie", "DH"),
    ("dsa", "DSA"),
];

/// True when the algorithm/size pair is below the reference row's
/// classical security threshold under the profile: the default
/// profile reads `default_min_bits`, the rgs profile `rgs_min_bits`
/// (annex B1 of the French framework), the semantics fallback
/// covering the rows that carry no table (DSA).
fn key_short(algorithm: &str, size: u64, profile: Profile, table: &TokenTable) -> bool {
    match table.min_bits(algorithm, profile == Profile::Rgs) {
        Some(min_bits) => size < min_bits,
        None => false,
    }
}

/// The stable rule id of a token finding: `TOK-<CANONICAL>-<CATEGORY>`,
/// stable across spelling and API variants by construction.
pub(crate) fn rule_id(canonical: &str, category: &str) -> String {
    format!(
        "TOK-{}-{}",
        canonical.to_uppercase().replace(' ', "-"),
        category.to_uppercase()
    )
}

/// The title of a token finding, generated from the category and
/// the canonical name: the sourced reference table (see
/// `table.rs`) carries no titles, so the wording lives here.
pub(crate) fn title(category: &str, canonical: &str) -> String {
    match category {
        "broken-algorithm" => format!("Use of a broken algorithm: {canonical}"),
        "deprecated-algorithm" => format!("Use of a deprecated algorithm: {canonical}"),
        "weak-mode" => format!("Weak encryption mode in use: {canonical}"),
        "quantum-risk" => format!("Classical asymmetric cryptography in use: {canonical}"),
        "pqc-detected" => format!("Post-quantum algorithm detected: {canonical}"),
        "short-key" => format!("Key below the security threshold: {canonical}"),
        "insecure-randomness" => "PRNG seeded with a fixed or clock-derived value".to_string(),
        "weak-iv" => "Fixed or predictable IV/nonce".to_string(),
        other => format!("{other}: {canonical}"),
    }
}

/// Analyze one parsed file: the token layer and the three facts,
/// over the file's facts, under the scan's profile. The findings
/// carry the full report field set; the caller (the scan) builds
/// the report items, collapses them against the engine's own items
/// of the same line and category, and hashes the stable ids.
pub(crate) fn analyze(
    facts: &FileFacts,
    fills: &Fills,
    text: &str,
    table: &TokenTable,
    profile: Profile,
) -> Vec<TokenFinding> {
    let starts = line_starts(text);
    let mut out: Vec<TokenFinding> = Vec::new();
    let mut seen: HashSet<(usize, String)> = HashSet::new();
    let push = |out: &mut Vec<TokenFinding>,
                seen: &mut HashSet<(usize, String)>,
                line: usize,
                key: &str,
                spec: Option<&AlgorithmSpec>,
                rule_id: &str,
                title: &str,
                category: &str,
                algorithm: &str,
                severity: Severity,
                breakable_today: bool,
                span: Range<usize>|
     -> bool {
        let key_pair = (line, key.to_string());
        if !seen.insert(key_pair) {
            return false;
        }
        out.push(TokenFinding {
            line,
            column: column_of(text, &starts, span.start),
            span,
            rule_id: rule_id.to_string(),
            title: title.to_string(),
            severity,
            category: category.to_string(),
            algorithm: algorithm.to_string(),
            pqc: spec.map(|spec| spec.pqc).unwrap_or(PqcState::Na),
            recommendation: spec
                .map(|spec| spec.recommendation.clone())
                .unwrap_or_default(),
            cwe: spec.and_then(|spec| spec.cwe.clone()),
            referential: None,
            migration: spec.and_then(|spec| spec.migration.clone()),
            breakable_today,
            reference: spec.map(|spec| spec.reference.clone()),
            secret: None,
            birth_line: None,
        });
        true
    };

    // ---- Part 1: the algorithm tokens.
    // A PQC hybrid masks the classical canonicals it carries on
    // every line its own spellings match: a hybrid's classical
    // half (`X25519` in `X25519MLKEM768`) is the recommended
    // transition shape, not a standalone quantum-risk finding.
    let mut hybrid_masks: HashMap<usize, HashSet<String>> = HashMap::new();
    for token_span in &facts.tokens {
        for (spec_index, _, _) in &table.match_tokens(&token_span.tokens) {
            let masks = &table.specs[*spec_index].masks;
            if masks.is_empty() {
                continue;
            }
            let line = line_index(&starts, token_span.span.start);
            hybrid_masks
                .entry(line)
                .or_default()
                .extend(masks.iter().cloned());
        }
    }
    // The receiver bindings of F3: a declared name and the canonicals
    // its initializer names, so a receiver use that only repeats the
    // declaration's algorithm through the variable name collapses
    // onto the declaration's own detection.
    let decl_binds = declaration_bindings(facts, table);
    for token_span in &facts.tokens {
        let matches = table.match_tokens(&token_span.tokens);
        if matches.is_empty() {
            continue;
        }
        let line = line_index(&starts, token_span.span.start);
        // F2 - a guard function: an identifier naming both a guard
        // verb and the algorithm (`checkRsaStrength`) checks the
        // algorithm, it does not use it.
        let guard = token_span.tokens.iter().any(|token| table.is_guard(token));
        // F1 - a compound naming a URL or a path (`md5_index_url`)
        // names a location, not a use of the algorithm.
        let path_shaped = token_span
            .tokens
            .iter()
            .any(|token| table.is_path_word(token));
        // F1 - the pure-spelling rule of the string gate: the
        // matches consume the string's whole token list, so the
        // string IS the spelling (`RS256`, `DESede`, `sha-1`), not a
        // compound that merely contains it (`content_md5`, a URL);
        // and a string with a `/` is a path - an import path, a URL -
        // never a pure spelling.
        let pure = if token_span.is_string {
            let consumed: HashSet<usize> = matches
                .iter()
                .flat_map(|(_, matched, start)| {
                    let length = matched.split(' ').count().max(1);
                    (*start..*start + length).collect::<Vec<usize>>()
                })
                .collect();
            !token_span.is_path
                && (0..token_span.tokens.len()).all(|index| consumed.contains(&index))
        } else {
            true
        };
        for (spec_index, spelling, _) in &matches {
            let spec = &table.specs[*spec_index];
            if guard || path_shaped {
                continue;
            }
            // The strict profile drops ambiguous spellings entirely
            // (arbitration section 6): the measured effect is that
            // the `ec`-family noise disappears, with the small
            // `ec`-family true positives lost with them.
            let ambiguous = spec.is_ambiguous(spelling);
            if ambiguous && profile == Profile::Strict {
                continue;
            }
            // Ambiguous spellings need a crypto-context signal: a
            // context token in the same identifier, in the enclosing
            // call's token set, or anywhere in the file. The
            // `local_only` spellings - short words whose file-level
            // signal is noise (`ec` next to an `elliptic` import,
            // `rsa` next to a `modulus` hint) - take their signal
            // from the entry's stricter `string_context` list
            // instead, and only locally: the same identifier or the
            // same call.
            if ambiguous {
                let local_only = spec.local_only.iter().any(|a| fold(a) == fold(spelling));
                let context: Vec<String> = if local_only {
                    spec.string_context.iter().map(|t| fold(t)).collect()
                } else {
                    spec.context_tokens.iter().map(|t| fold(t)).collect()
                };
                let node_signal = token_span.tokens.iter().any(|t| context.contains(t));
                let call_signal = token_span
                    .call
                    .and_then(|index| facts.calls.get(index))
                    .map(|call| call.tokens.iter().any(|t| context.contains(t)))
                    .unwrap_or(false);
                let file_signal =
                    !local_only && facts.all_tokens.iter().any(|t| context.contains(t));
                if !node_signal && !call_signal && !file_signal {
                    continue;
                }
            }
            // F1 - a string token that is not a pure spelling fires
            // only with a signal from the entry's stricter
            // `string_context` list: the same string, or the
            // enclosing call's tokens. Column names, URL and path
            // strings carry algorithm-shaped words without any
            // crypto context, and words like `crypto` or `sign` are
            // deliberately absent from the list: they name the
            // documentation strings of exactly the APIs the
            // algorithm words describe.
            if token_span.is_string && !pure {
                let context: Vec<String> = spec.string_context.iter().map(|t| fold(t)).collect();
                let node_signal = token_span.tokens.iter().any(|t| context.contains(t));
                let call_signal = token_span
                    .call
                    .and_then(|index| facts.calls.get(index))
                    .map(|call| call.tokens.iter().any(|t| context.contains(t)))
                    .unwrap_or(false);
                if !node_signal && !call_signal {
                    continue;
                }
            }
            // F3 - a receiver use whose declaration already names
            // the same canonical through its initializer
            // (`mlDsa.initialize(...)` after
            // `mlDsa = KeyPairGenerator.getInstance("ML-DSA-65")`)
            // duplicates the declaration's detection: the use line
            // stays silent, the declaration line keeps the finding.
            if receiver_use_duplicates_declaration(
                token_span,
                spec.canonical.as_str(),
                &decl_binds,
                facts,
            ) {
                continue;
            }
            if hybrid_masks
                .get(&line)
                .is_some_and(|masked| masked.contains(&spec.canonical))
            {
                continue;
            }
            // `SHA1PRNG` is listed with `java.util.Random` in the
            // reference; it is its own generator in a report.
            let sha1prng_name = spelling.replace(' ', "").eq_ignore_ascii_case("sha1prng");
            let name = if sha1prng_name {
                "SHA1PRNG"
            } else {
                spec.canonical.as_str()
            };
            let rule = rule_id(name, &spec.category);
            let title = title(&spec.category, name);
            let pushed = push(
                &mut out,
                &mut seen,
                line,
                &spec.canonical,
                Some(spec),
                &rule,
                &title,
                &spec.category,
                name,
                spec.severity,
                spec.category == "short-key",
                token_span.span.clone(),
            );
            if pushed
                && sha1prng_name
                && let Some(finding) = out.last_mut()
            {
                finding.title = "Legacy pseudo-random generator: SHA1PRNG".to_string();
                finding.recommendation = "SHA1PRNG is a legacy, provider-specific generator; use SecureRandom's default or a DRBG.".to_string();
                finding.reference = None;
            }
        }
    }

    // ---- The facts.
    let mut fact_slots: Vec<(usize, String)> = Vec::new();
    let mut fact_findings: Vec<TokenFinding> = Vec::new();

    // (a) PRNG seeding.
    for call in &facts.calls {
        let raw = text.get(call.span.clone()).unwrap_or("");
        let sha1prng = fills.fixes_a_sha1prng(raw, call.span.start);
        let fixed = !sha1prng && fills.seeds_a_secure_random(raw, call.span.start);
        let (kind, severity, advice) = if sha1prng {
            (
                Some("seeded SHA1PRNG"),
                Severity::High,
                "A SHA1PRNG seeded before its first output is deterministic: the seed replaces its entropy. Never seed it with a fixed or clock-derived value.",
            )
        } else if fixed {
            (
                Some("constant-seeded SecureRandom"),
                Severity::Low,
                "A constant seed adds no entropy to a SecureRandom, and on SHA1PRNG-backed providers (the older Android default) it makes the output deterministic. Drop the setSeed call.",
            )
        } else {
            (
                seed_kind(call, table).filter(|_| {
                    (seed_argument(&call.args) || named_seed(call, text, fills).is_some())
                        && seeds_a_generator(call, fills)
                }),
                Severity::Medium,
                "A PRNG seeded with a fixed or clock-derived value is predictable; use the platform's cryptographic generator.",
            )
        };
        if let Some(kind) = kind {
            // A named seed is reported where it is declared, once,
            // whatever seeds from it.
            let span = named_seed(call, text, fills).unwrap_or_else(|| call.span.clone());
            let line = line_index(&starts, span.start);
            let used = Some(line_index(&starts, call.span.start)).filter(|used| *used != line);
            let rule = rule_id("PRNG", "insecure-randomness");
            let key = match used {
                Some(_) => rule.clone(),
                None => format!("{rule}:{kind}"),
            };
            if seen.insert((line, key)) {
                fact_slots.push((line, "insecure-randomness".to_string()));
                fact_findings.push(TokenFinding {
                    line,
                    column: column_of(text, &starts, span.start),
                    span,
                    rule_id: rule,
                    title: title("insecure-randomness", ""),
                    severity,
                    category: "insecure-randomness".to_string(),
                    algorithm: "random".to_string(),
                    pqc: PqcState::Na,
                    recommendation: advice.to_string(),
                    cwe: Some("CWE-338".to_string()),
                    referential: Some("NIST".to_string()),
                    migration: None,
                    breakable_today: false,
                    reference: None,
                    secret: None,
                    birth_line: used,
                });
            } else if let Some(used) = used
                && let Some(finding) = fact_findings.iter_mut().find(|finding| {
                    finding.line == line && finding.category == "insecure-randomness"
                })
            {
                finding.birth_line.get_or_insert(used);
                // One item for every use: the worst of them speaks.
                if severity > finding.severity {
                    finding.severity = severity;
                    finding.recommendation = advice.to_string();
                }
            }
        }
    }

    // (b) Key size.
    let bindings = keygen_bindings(facts);
    for call in &facts.calls {
        if let Some((algorithm, size, size_span)) =
            keygen_size(call, &call.tokens, table, &bindings)
        {
            let line = line_index(
                &starts,
                size_span.map(|s| s.start).unwrap_or(call.span.start),
            );
            let short = key_short(&algorithm, size, profile, table);
            let (category, severity) = if short {
                ("short-key", Severity::High)
            } else {
                ("quantum-risk", Severity::Info)
            };
            let rule = rule_id(&algorithm, category);
            let key = format!("{rule}:{size}");
            if seen.insert((line, key)) {
                fact_slots.push((line, category.to_string()));
                let spec = table
                    .specs
                    .iter()
                    .find(|spec| spec.canonical == algorithm && spec.category == "quantum-risk");
                fact_findings.push(TokenFinding {
                    line,
                    column: column_of(text, &starts, call.span.start),
                    span: call.span.clone(),
                    rule_id: rule,
                    title: title(category, &algorithm),
                    severity,
                    category: category.to_string(),
                    algorithm: algorithm.clone(),
                    pqc: PqcState::Vulnerable,
                    recommendation: if short {
                        format!("The key is {size} bits, below the security threshold; use at least the standard size for {algorithm}.")
                    } else {
                        spec.map(|s| s.recommendation.clone())
                            .unwrap_or_else(|| format!("{algorithm} is breakable by a quantum computer; plan the migration."))
                    },
                    cwe: Some("CWE-326".to_string()),
                    referential: Some("NIST".to_string()),
                    migration: spec.and_then(|s| s.migration.clone()),
                    breakable_today: short,
                    reference: table.reference_of(&algorithm),
            secret: None,
            birth_line: None,
                });
            }
        }
    }

    // (c) IV binding: the assignment targets (an iv/nonce-named
    // variable bound to a fixed value), then the call arguments (an
    // iv/nonce keyword argument bound to a literal, an IV-named call
    // receiving a fixed value, and a literal or constant argument in
    // a mode-named cipher call).
    // The finding sits where the value is introduced: the
    // declaration when the IV is a name bound in this file, the call
    // or the assignment when the value is written there
    // (docs/arbitration-anchoring.md).
    let mut iv_lines: Vec<(usize, Range<usize>, Option<usize>)> = Vec::new();
    let mut anchor = |expr: Option<&str>, site: &Range<usize>| {
        let span = expr
            .and_then(|expr| introduced_at(expr, site.start, facts, fills))
            .unwrap_or_else(|| site.clone());
        let line = line_index(&starts, span.start);
        let used = Some(line_index(&starts, site.start)).filter(|used| *used != line);
        iv_lines.push((line, span, used));
    };
    for assign in &facts.assigns {
        if let Some(value) = iv_binding(assign, facts, fills) {
            anchor(Some(&value), &assign.span);
        }
    }
    let weak_consts = weak_constants(facts);
    for call in &facts.calls {
        let raw = text.get(call.span.clone()).unwrap_or("");
        if let Some(value) = iv_call_binding(call, raw, facts, &weak_consts, fills) {
            anchor(value.as_deref(), &call.span);
        }
    }
    iv_lines.sort_by_key(|(line, _, _)| *line);
    iv_lines.dedup_by(|a, b| a.0 == b.0);
    for (line, span, used) in iv_lines {
        let rule = rule_id("IV", "weak-iv");
        if seen.insert((line, rule.clone())) {
            fact_slots.push((line, "weak-iv".to_string()));
            fact_findings.push(TokenFinding {
                line,
                column: column_of(text, &starts, span.start),
                span,
                rule_id: rule,
                title: title("weak-iv", ""),
                severity: Severity::High,
                category: "weak-iv".to_string(),
                algorithm: "IV".to_string(),
                pqc: PqcState::Na,
                recommendation: "The IV or nonce is fixed or derived from the key; use a fresh random nonce per encryption.".to_string(),
                cwe: Some("CWE-1204".to_string()),
                referential: Some("NIST".to_string()),
                migration: None,
                breakable_today: false,
                reference: None,
            secret: None,
            birth_line: used,
            });
        }
    }

    // A fact finding takes precedence over a token finding of the
    // same category on the same line: the fact names the mechanism.
    out.retain(|finding| !fact_slots.contains(&(finding.line, finding.category.clone())));
    out.extend(fact_findings);
    out.sort_by(|a, b| {
        (a.line, a.column, a.rule_id.as_str()).cmp(&(b.line, b.column, b.rule_id.as_str()))
    });
    out
}

/// F3 - true when the token span is an identifier used as a call
/// receiver whose declaration's initializer names the same canonical
/// algorithm: the use only repeats the declaration's detection
/// through the variable name (`mlDsa.initialize(...)` after
/// `mlDsa = KeyPairGenerator.getInstance("ML-DSA-65")`), and the
/// declaration line already carries the finding.
fn receiver_use_duplicates_declaration(
    span: &TokenSpan,
    canonical: &str,
    decl_binds: &[(String, Range<usize>, Vec<String>)],
    facts: &FileFacts,
) -> bool {
    // The identifier must be the receiver of a method call: the
    // enclosing call's callee starts with the identifier and a
    // separator (`mlDsa.initialize`, `ml_dsa->init`).
    let Some(call) = span.call.and_then(|index| facts.calls.get(index)) else {
        return false;
    };
    let callee = fold(&call.callee);
    let name = span
        .tokens
        .iter()
        .map(|t| t.as_str())
        .collect::<Vec<_>>()
        .join("");
    if name.is_empty() || !callee.starts_with(&name) {
        return false;
    }
    let after = &callee[name.len()..];
    if !after.starts_with('.') && !after.starts_with("->") && !after.starts_with("::") {
        return false;
    }
    decl_binds.iter().any(|(bound, decl_span, canonicals)| {
        bound == &name
            && canonicals
                .iter()
                .any(|bound_canonical| bound_canonical == canonical)
            && decl_span.end <= span.span.start
    })
}

/// F3 - the declaration bindings: for every assignment, the declared
/// name and the canonical algorithms its initializer (the right
/// side) names, with the declaration's span. A use of the name
/// later in the file can then collapse onto the declaration's
/// detection of the same canonical.
fn declaration_bindings(
    facts: &FileFacts,
    table: &TokenTable,
) -> Vec<(String, Range<usize>, Vec<String>)> {
    let mut out = Vec::new();
    for assign in &facts.assigns {
        let Some((left, right)) = split_assignment(&assign.text) else {
            continue;
        };
        let name = target_name(&left);
        if name.is_empty() {
            continue;
        }
        let matches = table.match_tokens(&tokenize(&right));
        if matches.is_empty() {
            continue;
        }
        let mut canonicals: Vec<String> = Vec::new();
        for (spec_index, _, _) in &matches {
            let canonical = table.specs[*spec_index].canonical.clone();
            if !canonicals.contains(&canonical) {
                canonicals.push(canonical);
            }
        }
        out.push((name, assign.span.clone(), canonicals));
    }
    out
}

/// The kind of seeding a call names, if any: the table's `all_of`
/// token sets with their `none_of` exclusions. A constructor entry
/// (`new Random(n)`, `Random.new(n)`, `Random(n)`) fires only in a
/// constructor shape: the `new` token in the set, or a callee whose
/// last segment is exactly one of the entry's tokens - so
/// `mbedtls_ctr_drbg_random(...)`, a CSPRNG callback that merely
/// carries the token, stays silent.
fn seed_kind(call: &CallFact, table: &TokenTable) -> Option<&'static str> {
    // The callee names the operation: an argument merely carrying
    // the token (`randombytes_buf(seed, 32)`) is not seeding.
    let callee_tokens = tokenize(&call.callee);
    let set: HashSet<&str> = callee_tokens
        .iter()
        .map(|t| t.as_str())
        .collect::<HashSet<_>>();
    for spec in &table.seed_calls {
        if spec.all_of.iter().all(|token| set.contains(token.as_str()))
            && spec
                .none_of
                .iter()
                .all(|token| !set.contains(token.as_str()))
        {
            if spec.constructor {
                let callee_last = fold(call.callee.rsplit('.').next().unwrap_or(""));
                if !set.contains("new")
                    && !spec.all_of.iter().any(|token| fold(token) == callee_last)
                {
                    continue;
                }
            }
            // The table's seed entries are unordered; the kind is the
            // entry's first marker token, stable for the excerpt.
            return Some(match spec.all_of.first().map(|t| fold(t)).as_deref() {
                Some("seed") => "seeded PRNG",
                Some("srand") => "seeded rand()",
                Some("random") => "seeded Random",
                Some("mt19937") => "mt19937",
                Some("new") => "seeded source",
                _ => "seeded PRNG",
            });
        }
    }
    None
}

/// False when a method-style seeding call cannot make anything
/// predictable: a cryptographic or system generator (the seed only
/// supplements its entropy, per the JCA `SecureRandom.setSeed`
/// documentation, or is ignored), or a `setSeed` on an object nothing
/// identifies as a generator (a world, a map, a noise function).
fn seeds_a_generator(call: &CallFact, fills: &Fills) -> bool {
    let method = fold(call.callee.rsplit(['.', ':', '>']).next().unwrap_or(""));
    let method = method.replace('_', "");
    if !matches!(method.as_str(), "seed" | "setseed" | "reseed") {
        return true;
    }
    let receiver = receiver_of(&call.callee);
    match fills.generator(receiver, call.span.start) {
        Generator::Secure => false,
        Generator::Weak => true,
        Generator::Unknown => {
            method != "setseed"
                || tokenize(receiver).iter().any(|t| {
                    ["random", "rand", "rng", "prng", "rnd", "generator"].contains(&t.as_str())
                })
        }
    }
}

/// Where the seed a seeding call names was declared: its first
/// argument, bound in this file to a fixed or clock-derived value. A
/// named clock reading moves only off a call that does nothing but
/// seed: a generator built from it is reported where it is built.
fn named_seed(call: &CallFact, text: &str, fills: &Fills) -> Option<Range<usize>> {
    // A chain (`new SecureRandom().setSeed(SEED)`) seeds in its last
    // call, not in the one its fact names first.
    let chained = text
        .get(call.span.clone())
        .filter(|raw| raw.contains(").setSeed("))
        .and_then(|raw| invocation(raw, call.span.start))
        .filter(|last| last.callee.ends_with("setSeed"));
    let args = split_args(chained.as_ref().map_or(&call.args, |last| last.args));
    // `setSeed` says what its argument is, whatever the name; another
    // `seed(x)` may be any function of the file.
    let method = fold(call.callee.rsplit(['.', ':', '>']).next().unwrap_or(""));
    let set_seed = chained.is_some() || method == "setseed";
    let (span, clock) =
        fills.seed_introduction(args.first()?.0.trim(), call.span.start, set_seed)?;
    (!clock || chained.is_some() || only_seeds(call)).then_some(span)
}

/// True for `srand(x)`, `random.seed(x)`, `rng.setSeed(x)`.
fn only_seeds(call: &CallFact) -> bool {
    let method = fold(call.callee.rsplit(['.', ':', '>']).next().unwrap_or(""));
    matches!(method.as_str(), "srand" | "srandom" | "seed" | "setseed")
}

/// A line whose randomness was introduced on another one: a call that
/// only seeds from a named value, or a call on a generator object.
pub(crate) struct UseSite {
    /// The 0-based line of the call.
    pub line: usize,
    /// What the line says of that value or object.
    pub mask: String,
    /// The generator's declaration line, which must hold a finding
    /// before the use gives its own up. None for a seeding call, whose
    /// finding is the seed's.
    pub declared: Option<usize>,
}

pub(crate) fn use_sites(facts: &FileFacts, text: &str, fills: &Fills) -> Vec<UseSite> {
    let starts = line_starts(text);
    let mut out = Vec::new();
    for call in &facts.calls {
        let at = call.span.start;
        let line = line_index(&starts, at);
        if only_seeds(call) {
            if named_seed(call, text, fills)
                .is_some_and(|span| line_index(&starts, span.start) != line)
                && let Some(raw) = text.get(call.span.clone())
            {
                out.push(UseSite {
                    line,
                    mask: raw.lines().next().unwrap_or("").to_string(),
                    declared: None,
                });
            }
            continue;
        }
        let receiver = receiver_of(&call.callee);
        if let Some(span) = fills.weak_generator(receiver, at) {
            let declared = line_index(&starts, span.start);
            if declared != line {
                out.push(UseSite {
                    line,
                    mask: receiver.to_string(),
                    declared: Some(declared),
                });
            }
        }
    }
    out
}

/// True when the call's argument list holds a seeding argument: an
/// integer literal, or a clock-derived expression.
fn seed_argument(args: &str) -> bool {
    split_args(args)
        .iter()
        .any(|(arg, _)| int_literal(arg.trim()).is_some() || is_clock(arg.trim()))
}

/// Split an argument list on top-level commas, respecting quotes,
/// braces and nesting. Each argument comes with its byte offset
/// within the list, so a fact can anchor on the argument's line.
fn split_args(args: &str) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut start = args.len();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    for (index, ch) in args.char_indices() {
        if current.trim().is_empty() {
            start = index;
        }
        if let Some(q) = quote {
            current.push(ch);
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' | '`' => {
                quote = Some(ch);
                current.push(ch);
            }
            '(' | '[' | '{' => {
                depth += 1;
                current.push(ch);
            }
            ')' | ']' | '}' => {
                depth -= 1;
                current.push(ch);
            }
            ',' if depth == 0 => {
                out.push((current.clone(), start));
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        out.push((current, start));
    }
    out
}

/// The file-absolute span of an argument, from its offset within the
/// call's argument list.
fn arg_span(call: &CallFact, offset: usize, length: usize) -> Range<usize> {
    let start = call.span.start + call.open + 1 + offset;
    start..start + length
}

/// An integer literal, decimal or 0x-prefixed.
fn int_literal(raw: &str) -> Option<u64> {
    let raw = raw.trim().replace('_', "");
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok();
    }
    raw.parse::<u64>().ok()
}

/// A clock-derived expression: the clock names of the ten buckets.
pub(crate) fn is_clock(raw: &str) -> bool {
    let folded = fold(raw);
    [
        "currenttimemillis",
        "nanotime",
        "systemtime",
        "instant",
        "time(null)",
        "time(0)",
        "gettickcount",
        "clock()",
        "monotonic",
        "time.now",
        "datetime.now",
        "date.now",
    ]
    .iter()
    .any(|needle| folded.contains(needle))
        || (folded.contains("now()") && !folded.starts_with("known"))
}

/// The binding table of keygen receiver declarations: a variable
/// declared from an initializer naming an asymmetric algorithm
/// (`generator = KeyPairGenerator.getInstance("RSA")`) binds the
/// variable's name to that algorithm, so a later size-setter call on
/// the same receiver (`generator.initialize(1024)`) is a key
/// generation for it.
fn keygen_bindings(facts: &FileFacts) -> HashMap<String, &'static str> {
    let mut bindings: HashMap<String, &'static str> = HashMap::new();
    let mut order: Vec<(usize, String, &'static str)> = Vec::new();
    for assign in &facts.assigns {
        let Some((left, right)) = split_assignment(&assign.text) else {
            continue;
        };
        let name = target_name(&left);
        if name.is_empty() {
            continue;
        }
        let right_tokens = tokenize(&right);
        for (token, algorithm) in KEYGEN_ALGORITHMS {
            if right_tokens.iter().any(|t| t == token) {
                order.push((assign.span.start, name.to_string(), algorithm));
                break;
            }
        }
    }
    // The last declaration before a use wins (shadowing); the map is
    // built in source order so a later entry overwrites an earlier.
    order.sort_by_key(|(start, _, _)| *start);
    for (_, name, algorithm) in order {
        bindings.insert(name, algorithm);
    }
    bindings
}

/// The last dot-segment of a name, folded.
fn last_segment(left: &str) -> String {
    fold(left.rsplit('.').next().unwrap_or("").trim())
}

/// The declared name of an assignment target: the last
/// identifier-shaped word of the left side, after its last dot
/// segment - `KeyPairGenerator generator` names `generator`,
/// `generator :` names `generator`, `des.IV` names `IV`.
fn target_name(left: &str) -> String {
    let dotted = last_segment(left);
    dotted
        .split_whitespace()
        .filter(|word| {
            word.chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        })
        .map(fold)
        .next_back()
        .unwrap_or_default()
}

/// The key-generation fact of a call: the token set (or the
/// receiver's declaration binding) names a classical asymmetric
/// algorithm AND a key-generation marker (or the call is a
/// constructor naming the algorithm), and an integer argument sits
/// in the key-size range - as a plain argument or as a named one
/// (`modulusLength: 1024`, `'private_key_bits' => 2048`,
/// `key_size=1024`). The DSA parameter names (`L1024N160`) carry
/// their size in the tokens themselves.
fn keygen_size(
    call: &CallFact,
    call_token_set: &[String],
    table: &TokenTable,
    bindings: &HashMap<String, &'static str>,
) -> Option<(String, u64, Option<Range<usize>>)> {
    let set: HashSet<&str> = call_token_set
        .iter()
        .map(|t| t.as_str())
        .collect::<HashSet<_>>();
    let mut algorithm: Option<&'static str> = None;
    for (token, name) in KEYGEN_ALGORITHMS {
        if set.contains(token) {
            algorithm = Some(name);
            break;
        }
    }
    // No algorithm token in the call: the receiver's declaration may
    // bind one (`generator.initialize(1024)` after
    // `generator = KeyPairGenerator.getInstance("RSA")`). The
    // receiver is the callee's part before the last dot.
    let algorithm = algorithm.or_else(|| {
        let receiver = fold(
            call.callee
                .rsplit_once('.')
                .map(|(before, _)| before)
                .unwrap_or(""),
        );
        bindings.get(&receiver).copied()
    })?;
    let marker = table.key_ops.iter().any(|m| set.contains(m.as_str()));
    let is_constructor = set.contains("new") || call.callee.contains("New(");
    if !marker && !is_constructor {
        return None;
    }
    // The DSA parameter-set tokens (L1024N160) carry the size.
    for window in call_token_set.windows(2) {
        let (l, n) = (window[0].as_str(), window[1].as_str());
        if let Some(digits) = l.strip_prefix('l')
            && l.len() > 1
            && digits.bytes().all(|b| b.is_ascii_digit())
            && let Some(rest) = n.strip_prefix('n')
            && n.len() > 1
            && rest.bytes().all(|b| b.is_ascii_digit())
            && let Ok(size) = digits.parse::<u64>()
        {
            return Some((algorithm.to_string(), size, None));
        }
    }
    // The size: a plain integer argument, then a named one. The
    // finding anchors on the size's own line, where the label sits
    // for a multi-line call.
    for (arg, offset) in split_args(&call.args) {
        let trimmed = arg.trim();
        if let Some(size) = int_literal(trimmed)
            && (384..=16384).contains(&size)
        {
            let lead = trimmed.len() - trimmed.trim_start().len();
            let span = Some(arg_span(call, offset + lead, trimmed.len()));
            return Some((algorithm.to_string(), size, span));
        }
    }
    for (arg, offset) in split_args(&call.args) {
        if let Some((name, value, value_offset)) = named_int(&arg)
            && (384..=16384).contains(&value)
        {
            let name_tokens = tokenize(&name);
            let size_name = ["modulus", "bits", "size", "keysize", "length"]
                .iter()
                .any(|needle| name_tokens.iter().any(|t| t == needle));
            if size_name {
                let span = Some(arg_span(
                    call,
                    offset + value_offset,
                    value.to_string().len(),
                ));
                return Some((algorithm.to_string(), value, span));
            }
        }
    }
    None
}

/// A named integer of an argument: `modulusLength: 1024`,
/// `'private_key_bits' => 2048`, `key_size=1024`. Returns the name,
/// the value, and the value's offset within the argument.
fn named_int(arg: &str) -> Option<(String, u64, usize)> {
    let trimmed = arg.trim();
    for (index, _) in trimmed.match_indices([':', '=']) {
        let next = trimmed.as_bytes().get(index + 1).copied();
        let prev = if index > 0 {
            trimmed.as_bytes()[index - 1]
        } else {
            b' '
        };
        // Skip `=>` (php arrays are `=>`, handled), `==`, `>=`.
        if next == Some(b'=') || prev == b'>' || prev == b'=' || prev == b'<' {
            continue;
        }
        let name = trimmed[..index]
            .trim()
            .trim_matches(['\'', '"'])
            .to_string();
        // The value may carry trailing context (`1024 }`); the first
        // digit run is the number.
        let value = trimmed[index + 1..].trim();
        let skipped = value.len() - value.trim_start_matches([' ', '{']).len();
        let digits: String = value
            .chars()
            .skip_while(|c| !c.is_ascii_digit())
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if let Some(size) = int_literal(&digits) {
            return Some((
                name,
                size,
                index + 1 + skipped + (value.len() - digits.len() - skipped),
            ));
        }
    }
    None
}

/// True when an assignment binds an iv/nonce-named target to a fixed
/// value: a literal, an array initializer, an alloc-like fill, a
/// slice of a key, or an identifier that resolves to a constant
/// literal in the file. Returns the bound value.
fn iv_binding(
    assign: &super::walk::AssignFact,
    facts: &FileFacts,
    fills: &Fills,
) -> Option<String> {
    let (left, right) = split_assignment(&assign.text)?;
    let left_tokens = tokenize(&left);
    if !left_tokens.iter().any(|t| t == "iv" || t == "nonce") {
        return None;
    }
    // `IV_LENGTH`, `nonce_size`...: the target names a property of
    // the IV, not an IV.
    if left_tokens
        .iter()
        .any(|t| matches!(t.as_str(), "length" | "size" | "len" | "count" | "num"))
    {
        return None;
    }
    let right = right.trim();
    if right.is_empty() {
        return None;
    }
    // `NONCE_BYTES = 12`: an integer under a size-shaped name.
    if int_literal(right.trim_end_matches(';')).is_some()
        && left_tokens
            .iter()
            .any(|t| matches!(t.as_str(), "bytes" | "bits" | "sz"))
    {
        return None;
    }
    // A buffer a random fill, a read or a runtime copy overwrites
    // before its use never ships the value declared here.
    if fills.overwrites_declaration(&left, assign.span.start) {
        return None;
    }
    // A mutable binding initialized to zeros is a placeholder the
    // code fills on the following lines (`let mut nonce = [0u8; 12];`
    // then the CSPRNG fill): a fixed IV is never rebound, so the
    // zeros the declaration shows are not the IV that ships.
    if left.contains("mut") && is_zero_fill(right) {
        return None;
    }
    // A literal whose own tokens name an IV or nonce
    // (`"<CSP_NONCE_SENTINEL>"`, `"{{nonce}}"`) is a placeholder
    // the middleware replaces, not fixed bytes: the healthy corpus
    // carries the CSP sentinel, and a fixed IV value never echoes
    // the word itself.
    let right_tokens = tokenize(right);
    if is_literal_value(right) && right_tokens.iter().any(|t| t == "iv" || t == "nonce") {
        return None;
    }
    if is_weak_iv_value(right, facts) {
        return Some(right.to_string());
    }
    None
}

/// Where the fixed IV an expression names was introduced: the
/// declaration of the name, when its right side is itself fixed.
fn introduced_at(expr: &str, at: usize, facts: &FileFacts, fills: &Fills) -> Option<Range<usize>> {
    let (span, value) = fills.introduction(unwrapped(expr), at)?;
    let value = unwrapped(value);
    let fixed = !has_runtime_part(value)
        && (is_weak_iv_value(value, facts)
            || value.starts_with("make([]byte")
            || value.starts_with("new byte["));
    fixed.then_some(span)
}

/// The map of constant names bound to fixed values: what an
/// iv/nonce-named argument resolves through. A constant is weak by
/// the same value rule as a direct binding.
fn weak_constants(facts: &FileFacts) -> HashMap<String, bool> {
    let mut map: HashMap<String, bool> = HashMap::new();
    for assign in &facts.assigns {
        let Some((left, right)) = split_assignment(&assign.text) else {
            continue;
        };
        let name = target_name(&left);
        if name.is_empty() || right.trim().is_empty() {
            continue;
        }
        let weak = is_weak_iv_value(right.trim(), facts);
        // A length or size property is not an IV even when weak.
        let left_tokens = tokenize(&left);
        let property = left_tokens
            .iter()
            .any(|t| matches!(t.as_str(), "length" | "size" | "len" | "count" | "num"));
        if !property {
            map.insert(name, weak);
        }
    }
    map
}

/// Where a call that takes a key and an IV takes the IV.
#[derive(Clone, Copy)]
enum IvSlot {
    /// This positional argument, per the API's documented signature.
    Position(usize),
    /// The `iv` entry of an options object.
    Option,
}

/// The IV slot of a known API, by the callee of its invocation.
fn iv_slot(callee: &str) -> Option<IvSlot> {
    let method = callee
        .trim_end()
        .rsplit(|c: char| !(c.is_alphanumeric() || c == '_'))
        .next()
        .unwrap_or("");
    let receiver = receiver_of(callee);
    let owner = receiver
        .rsplit(|c: char| !(c.is_alphanumeric() || c == '_'))
        .next()
        .unwrap_or("");
    let position = match method {
        "IvParameterSpec" => 0,
        "CBC" | "CFB" | "CFB8" | "OFB" | "CTR" | "GCM" if owner == "modes" => 0,
        "GCMParameterSpec" | "CreateEncryptor" | "CreateDecryptor" | "new_from_slices" => 1,
        "NewCBCEncrypter" | "NewCBCDecrypter" | "NewCFBEncrypter" | "NewCFBDecrypter"
        | "NewOFB" | "NewCTR" => 1,
        "createCipheriv" | "createDecipheriv" => 2,
        "new" if matches!(owner, "AES" | "DES" | "DES3" | "Blowfish" | "CAST" | "ARC2") => 2,
        "EVP_EncryptInit"
        | "EVP_DecryptInit"
        | "EVP_CipherInit"
        | "EVP_EncryptInit_ex2"
        | "EVP_DecryptInit_ex2"
        | "EVP_CipherInit_ex2"
        | "mbedtls_aes_crypt_cbc" => 3,
        "EVP_EncryptInit_ex" | "EVP_DecryptInit_ex" | "EVP_CipherInit_ex" | "openssl_encrypt"
        | "openssl_decrypt" | "AES_cbc_encrypt" => 4,
        "encrypt" | "decrypt" if receiver.starts_with("CryptoJS.") => return Some(IvSlot::Option),
        _ => return None,
    };
    Some(IvSlot::Position(position))
}

/// A named argument: `iv=x`, `iv: x`.
fn named_argument(arg: &str) -> Option<(&str, &str)> {
    let arg = arg.trim();
    let end = arg.find(|c: char| !(c.is_alphanumeric() || c == '_'))?;
    let (name, rest) = arg.split_at(end);
    let rest = rest.trim_start();
    let value = rest.strip_prefix('=').or_else(|| rest.strip_prefix(':'))?;
    (!name.is_empty() && !value.starts_with(['=', ':'])).then(|| (name, value.trim()))
}

fn names_an_iv(name: &str) -> bool {
    matches!(
        fold(name).as_str(),
        "iv" | "nonce" | "rgbiv" | "initialization_vector"
    )
}

/// The expression behind C casts, a reference and Go's `[]byte(..)`.
fn unwrapped(mut value: &str) -> &str {
    loop {
        value = value.trim().trim_end_matches(';').trim_start_matches('&');
        if let Some(inner) = value
            .strip_prefix("[]byte(")
            .and_then(|rest| rest.strip_suffix(')'))
        {
            value = inner;
            continue;
        }
        if let Some((cast, rest)) = value.strip_prefix('(').and_then(|r| r.split_once(')'))
            && !rest.trim().is_empty()
            && cast
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '_' | ' ' | '*'))
        {
            value = rest;
            continue;
        }
        return value;
    }
}

/// True when the value mixes in something computed at run time: a
/// concatenation with a non-literal part, or an interpolation.
fn has_runtime_part(value: &str) -> bool {
    let interpolated = (value.starts_with(['`', '"']) && value.contains("${"))
        || ((value.starts_with("f\"") || value.starts_with("f'")) && value.contains('{'));
    if interpolated {
        return true;
    }
    let mut quote: Option<char> = None;
    let mut depth = 0i32;
    let mut parts = vec![0usize];
    for (index, ch) in value.char_indices() {
        match (quote, ch) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'' | '`') => quote = Some(ch),
            (None, '(' | '[' | '{') => depth += 1,
            (None, ')' | ']' | '}') => depth -= 1,
            (None, '+') if depth == 0 => parts.push(index + 1),
            _ => {}
        }
    }
    parts.len() > 1
        && parts
            .iter()
            .any(|&at| !is_literal_value(value[at..].split('+').next().unwrap_or("")))
}

/// True when what sits in an IV position is fixed in the code: a
/// literal, a constant allocation, or a name bound to one.
fn fixed_iv(
    arg: &str,
    at: usize,
    facts: &FileFacts,
    weak_consts: &HashMap<String, bool>,
    fills: &Fills,
) -> bool {
    let value = unwrapped(arg);
    // A bare integer is a size or a null pointer, not IV bytes.
    if value.is_empty() || fills.filled_before(value, at) || int_literal(value).is_some() {
        return false;
    }
    if has_runtime_part(value) {
        return false;
    }
    if is_weak_iv_value(value, &FileFacts::empty()) {
        return true;
    }
    let name = ["$", "this.", "self."]
        .iter()
        .find_map(|prefix| value.strip_prefix(prefix))
        .unwrap_or(value);
    let name = name.rsplit("::").next().unwrap_or(name);
    if name.is_empty() || !name.chars().all(|c| c.is_alphanumeric() || c == '_') {
        return false;
    }
    match fills.binding(name, at) {
        Binding::Value(bound) => {
            let bound = unwrapped(bound);
            !has_runtime_part(bound) && is_weak_iv_value(bound, facts)
        }
        Binding::Parameter => false,
        Binding::Unseen => weak_consts.get(&fold(name)).copied().unwrap_or(false),
    }
}

/// The IV fact of a call. An API known to take a key and an IV is
/// judged on its IV argument alone. Otherwise: an iv/nonce keyword
/// argument bound to a literal (`iv=b"0011"`), an IV-named call
/// receiving a fixed value, or a literal or constant argument in a
/// call that names a cipher and a mode. A finding returns the
/// argument sitting in the IV position, or None where the call alone
/// does not say which argument is the IV: the finding then stays at
/// the call, whatever the argument is bound to.
fn iv_call_binding(
    call: &CallFact,
    raw: &str,
    facts: &FileFacts,
    weak_consts: &HashMap<String, bool>,
    fills: &Fills,
) -> Option<Option<String>> {
    let at = call.span.start;
    let fixed = |arg: &str| fixed_iv(arg, at, facts, weak_consts, fills);
    // A named argument speaks for itself only through a literal: a
    // name there is reported where it is bound.
    let literal = |value: &str| is_weak_iv_value(value, &FileFacts::empty());
    // The iv/nonce name is the callee's; an argument merely carrying
    // the token is not an IV-named call.
    let callee_iv = tokenize(&call.callee)
        .iter()
        .any(|t| t == "iv" || t == "nonce");
    let arg_fixed = |arg: &str| -> bool {
        let trimmed = arg.trim();
        // A buffer filled before this call is no fixed value.
        if fills.filled_before(trimmed, at) {
            return false;
        }
        // A string naming a mode is the algorithm name argument
        // (`'aes-256-gcm'`), not a fixed IV.
        let arg_tokens = tokenize(trimmed);
        if ["cbc", "gcm", "ecb", "cfb", "ofb"]
            .iter()
            .any(|m| arg_tokens.iter().any(|t| t == m))
        {
            return false;
        }
        // A bare integer is a size (the AesGcm tag length), not a
        // fixed IV: the value must be literal bytes or a constant.
        if int_literal(trimmed).is_some() {
            return false;
        }
        if is_weak_iv_value(trimmed, &FileFacts::empty()) {
            return true;
        }
        // An identifier resolving to a weak constant.
        let identifier = trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$');
        let name = last_segment(trimmed);
        identifier && !name.is_empty() && weak_consts.get(&name).copied().unwrap_or(false)
    };
    // A call naming a cipher and a mode.
    let mode = ["cbc", "ecb", "cfb", "ofb", "gcm"]
        .iter()
        .any(|m| call.tokens.iter().any(|t| t == m));
    let cipher = [
        "des", "des3", "3des", "blowfish", "aes", "rc4", "cast5", "bf", "bfish",
    ]
    .iter()
    .any(|m| call.tokens.iter().any(|t| t == m));
    let mode_cipher = mode && cipher;
    let invoked = invocation(raw, at);
    // `createCipheriv` splits into no `iv` token of its own.
    let says_iv = callee_iv
        || invoked.as_ref().is_some_and(|invoked| {
            ["createCipheriv", "createDecipheriv"]
                .iter()
                .any(|name| invoked.callee.ends_with(name))
        });
    // On the IV argument of a known API: any fixed value when the
    // API's own name says IV; elsewhere what the forms above report
    // there, plus a literal or a constant under a name that says
    // nothing of an IV, an iv/nonce-named constant being reported
    // where it is declared.
    let at_position = |arg: &str| {
        let value = unwrapped(arg);
        let declared_as_iv = !is_literal_value(value)
            && !value.contains('(')
            && tokenize(value).iter().any(|t| t == "iv" || t == "nonce");
        ((callee_iv || mode_cipher) && arg_fixed(arg))
            || ((says_iv || !declared_as_iv) && fixed(arg))
    };
    // Go's AEAD `Seal(dst, nonce, plaintext, data)` with a nonce
    // allocated, not filled on every path and touched by nothing else:
    // all zeros.
    if let Some(invoked) = &invoked
        && invoked.callee.ends_with(".Seal")
        && facts.all_tokens.contains("cipher")
    {
        let args = top_level_args(invoked.args);
        if args.len() == 4
            && matches!(fills.binding(args[1], at), Binding::Value(v) if v.starts_with("make([]byte"))
            && !fills.filled_before(args[1], at)
            && fills.untouched_before(args[1], at)
        {
            return Some(Some(args[1].to_string()));
        }
    }
    if let Some(invoked) = &invoked
        && let Some(slot) = iv_slot(invoked.callee)
    {
        let args = top_level_args(invoked.args);
        let named = args
            .iter()
            .filter_map(|arg| named_argument(arg))
            .find(|(name, _)| names_an_iv(name));
        if let Some((_, value)) = named {
            // PHP 8 named arguments of openssl: a constant under a
            // name that says nothing of an IV is judged here, where
            // no declaration rule reads it.
            let openssl = ["openssl_encrypt", "openssl_decrypt"]
                .iter()
                .any(|name| invoked.callee.ends_with(name));
            let says_nothing = !tokenize(value).iter().any(|t| t == "iv" || t == "nonce");
            return (literal(value) || (openssl && says_nothing && fixed(value)))
                .then(|| Some(value.to_string()));
        }
        return match slot {
            IvSlot::Position(position) => args
                .get(position)
                .filter(|arg| named_argument(arg).is_none() && at_position(arg))
                .map(|arg| Some(arg.to_string())),
            IvSlot::Option => args.iter().skip(2).find_map(|options| {
                let inner = options.trim_start_matches('{').trim_end_matches('}');
                top_level_args(inner)
                    .iter()
                    .filter_map(|entry| named_argument(entry))
                    .find(|(name, value)| names_an_iv(name) && literal(value))
                    .map(|(_, value)| Some(value.to_string()))
            }),
        };
    }
    // The head of a chain on a known API: the invocation itself is a
    // call of its own, and the text here is the rest of the chain.
    if iv_slot(&call.callee).is_some() {
        return None;
    }
    let args = split_args(&call.args);
    if args.is_empty() {
        return None;
    }
    // An iv/nonce keyword argument bound to a literal.
    for (arg, _) in &args {
        if let Some((name, value)) = named_argument(arg)
            && matches!(fold(name).as_str(), "iv" | "nonce")
            && literal(value)
        {
            return Some(Some(value.to_string()));
        }
    }
    // A name saying key is the key argument.
    let key_named = |arg: &str| {
        let arg = arg.trim();
        let tokens = tokenize(arg);
        arg.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
            && tokens
                .iter()
                .any(|t| matches!(t.as_str(), "key" | "secret"))
            && !tokens.iter().any(|t| t == "iv" || t == "nonce")
    };
    let other_fixed = |arg: &str| !key_named(arg) && arg_fixed(arg);
    // An IV-named call receiving a fixed value.
    if callee_iv && let Some((arg, _)) = args.iter().find(|(arg, _)| other_fixed(arg)) {
        return Some(Some(arg.clone()));
    }
    // A mode-named cipher call with a fixed argument beyond the
    // first (the first argument names the algorithm or the key).
    (mode_cipher && args.iter().skip(1).any(|(arg, _)| other_fixed(arg))).then_some(None)
}

/// Split an assignment's text on the first top-level `=`: the left
/// side and the right side. `:=` counts (Go), comparison operators do
/// not exist at this node kind.
fn split_assignment(raw: &str) -> Option<(String, String)> {
    let bytes: Vec<char> = raw.chars().collect();
    let mut quote: Option<char> = None;
    let mut depth = 0i32;
    for (index, ch) in bytes.iter().enumerate() {
        if let Some(q) = quote {
            if *ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' | '`' => quote = Some(*ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            '=' if depth == 0 => {
                let prev = if index > 0 { bytes[index - 1] } else { ' ' };
                let next = bytes.get(index + 1).copied().unwrap_or(' ');
                // `==`, `<=`, `>=`, `!=`, `+=`, `=>` are not assignments.
                if next == '='
                    || matches!(
                        prev,
                        '=' | '<' | '>' | '!' | '+' | '-' | '*' | '/' | '%' | '&' | '|' | '.'
                    )
                {
                    continue;
                }
                let left: String = bytes[..index].iter().collect();
                let right: String = bytes[index + 1..].iter().collect();
                return Some((left, right));
            }
            _ => {}
        }
    }
    None
}

/// True when the right side of an IV-named assignment is fixed: a
/// literal, an array initializer, an alloc-like fill, a slice of a
/// key, or a constant identifier resolving to a literal.
fn is_weak_iv_value(right: &str, facts: &FileFacts) -> bool {
    let trimmed = right.trim();
    // A direct literal: "abc", b"abc", 16.
    if is_literal_value(trimmed) {
        return true;
    }
    // An array or struct initializer with contents.
    let inner = trimmed
        .trim_start_matches(['[', '{'])
        .trim_end_matches([']', '}'])
        .trim();
    if (trimmed.starts_with('[') || trimmed.starts_with('{')) && !inner.is_empty() {
        return true;
    }
    // A `new Type[...] { literals }` initializer (C#): the literals
    // inside the braces are the fixed bytes.
    if trimmed.starts_with("new ") {
        if let Some(open) = trimmed.find('{').or_else(|| trimmed.find('[')) {
            let inner = trimmed[open..]
                .trim_start_matches(['{', '['])
                .trim_end_matches(['}', ']'])
                .trim();
            if !inner.is_empty()
                && inner.chars().all(|c| {
                    c.is_ascii_hexdigit() || matches!(c, ',' | ' ' | 'x' | 'X' | 'u' | '_')
                })
            {
                return true;
            }
        }
        return false;
    }
    // A call: alloc-like fills with an integer argument
    // (Buffer.alloc(16, 0), ByteArray(16), bytes(16), zeros(16)), the
    // Kotlin byte array constructor (byteArrayOf(0x00, ...)), or a
    // buffer conversion from a literal (Buffer.from('...')).
    if let Some(open) = trimmed.find('(') {
        let callee = tokenize(&trimmed[..open]);
        let args = split_args(trimmed[open + 1..].trim_end_matches(')'));
        let has_literal = args
            .iter()
            .any(|(arg, _)| int_literal(arg.trim()).is_some() || is_literal_value(arg.trim()));
        let alloc_marker = ["alloc", "fill", "zeros", "repeat"]
            .iter()
            .any(|m| callee.iter().any(|t| t == m));
        let exact_callee = matches!(
            callee.as_slice(),
            [t, ..] if t == "bytes" || t == "bytearray"
        ) || matches!(callee.as_slice(), [a, b] if a == "byte" && b == "array")
            || matches!(callee.as_slice(), [a, b, c] if a == "byte" && b == "array" && c == "of");
        let buffer_from = callee.iter().any(|t| t == "from")
            && callee.iter().any(|t| t == "buffer" || t == "bytes");
        // PHP's `str_pad('', n, byte)`: n times the padding.
        let padded_empty = matches!(callee.as_slice(), [a, b] if a == "str" && b == "pad")
            && args
                .first()
                .is_some_and(|(arg, _)| matches!(arg.trim(), "''" | "\"\""));
        if (alloc_marker || exact_callee || buffer_from || padded_empty) && has_literal {
            return true;
        }
        return false;
    }
    // A slice of a key: the value indexes into a key-named
    // identifier (`key[:16]`, `key.slice(0, 16)`); the bare key is
    // the key argument of a cipher call, not an IV.
    let right_tokens = tokenize(trimmed);
    if right_tokens.iter().any(|t| t == "key")
        && (trimmed.contains('[') || trimmed.contains("slice"))
    {
        return true;
    }
    // A constant identifier resolving to a literal in the file.
    if let Some(identifier) = trimmed.split(['[', '(', '.', ':']).next() {
        let identifier = identifier.trim();
        if !identifier.is_empty()
            && identifier
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            let folded = fold(identifier);
            for assign in &facts.assigns {
                if let Some((left, right)) = split_assignment(&assign.text)
                    && fold(left.trim()) == folded
                    && is_literal_value(right.trim())
                {
                    return true;
                }
            }
        }
    }
    false
}

/// True when the value is an array initializer of zeros: the Rust
/// repeat form `[0u8; 12]`, or a comma list of zero literals.
fn is_zero_fill(right: &str) -> bool {
    let trimmed = right
        .trim()
        .trim_end_matches(';')
        .trim_start_matches(['[', '{'])
        .trim_end_matches([']', '}']);
    if trimmed.is_empty() {
        return false;
    }
    if let Some((element, count)) = trimmed.split_once(';') {
        let count = count
            .trim()
            .trim_end_matches(|c: char| c.is_ascii_alphabetic());
        return zero_literal(element.trim())
            && !count.is_empty()
            && count.chars().all(|c| c.is_ascii_digit());
    }
    trimmed
        .split(',')
        .all(|element| zero_literal(element.trim()))
}

/// True when the literal is a zero: `0`, `00`, `0u8`, `0x00` - a
/// run of zeros with an optional integer-type suffix.
fn zero_literal(raw: &str) -> bool {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed.strip_prefix("0x") {
        return !hex.is_empty() && hex.chars().all(|c| c == '0');
    }
    let zeros: String = trimmed.chars().take_while(|c| *c == '0').collect();
    if zeros.is_empty() {
        return false;
    }
    let suffix = &trimmed[zeros.len()..];
    suffix.is_empty()
        || (suffix
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
            && suffix.chars().all(|c| c.is_ascii_alphanumeric()))
}

/// True when the text is a string or integer literal.
fn is_literal_value(raw: &str) -> bool {
    let trimmed = raw.trim().trim_end_matches(';');
    let body = trimmed
        .strip_prefix('b')
        .or_else(|| trimmed.strip_prefix('r'))
        .or_else(|| trimmed.strip_prefix('f'))
        .or_else(|| trimmed.strip_prefix('B'))
        .unwrap_or(trimmed);
    if body.starts_with('"') || body.starts_with('\'') || body.starts_with('`') {
        return body.len() >= 2;
    }
    if int_literal(body).is_some() {
        return true;
    }
    // A byte-array literal: {0x00, ...} without spaces issues.
    trimmed.starts_with('{') || trimmed.starts_with('[')
}
