//! The sink-provenance findings of one parsed file: the API
//! signature rows assign a role to each argument of a call
//! (docs/arbitration-sink-provenance.md), the name roles and secret
//! families assign one to a declaration or getter, the provenance
//! classifier says what the value is born from, and the fact table
//! maps `role x provenance` to a category. The findings reuse the
//! token layer's report shape, with `SINK-` rule ids, so the scan
//! builds them into items through the same contract and the
//! measurement splits them by prefix.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use super::provenance::{
    arg_identifier, args_are_list, byte_array_of, covers, int_literal, leading_literal,
    split_args, split_assignment, Classifier, Decl, Kind, Registry, Value,
};
use super::table::ApiTable;
use crate::models::{PqcState, Severity};
use crate::rules::Profile;
use crate::token::walk::{line_index, line_starts, tokenize, FileFacts};
use crate::token::{TokenFinding, TokenTable};
use crate::tree::{discriminate::Discrimination, Grammar};

/// The ecosystem of a grammar: how the table's rows address the ten
/// buckets.
pub(crate) fn ecosystem_of(grammar: Grammar) -> &'static str {
    match grammar {
        Grammar::Python => "py",
        Grammar::Javascript | Grammar::Typescript => "node",
        Grammar::Java => "java",
        Grammar::Kotlin => "kt",
        Grammar::Go => "go",
        Grammar::Rust => "rs",
        Grammar::CSharp => "dotnet",
        Grammar::C | Grammar::Cpp => "c",
        Grammar::Php => "php",
        Grammar::Ruby => "rb",
    }
}

/// Analyze one parsed file and return the sink findings.
pub(crate) fn analyze(
    grammar: Grammar,
    facts: &FileFacts,
    text: &str,
    discrimination: &Discrimination,
    table: &'static ApiTable,
    profile: Profile,
) -> Vec<TokenFinding> {
    let ecosystem = ecosystem_of(grammar);
    let starts = line_starts(text);
    let mut out: Vec<TokenFinding> = Vec::new();
    let mut seen: HashSet<(usize, String)> = HashSet::new();
    let mut registry = Registry::new(facts);
    // The alias uses of the file, both as span-target pairs (for the
    // call-level callee sets) and as name-target pairs (for the
    // classifier's nested calls).
    let alias_pairs: Vec<(Range<usize>, String)> = discrimination
        .alias_uses()
        .iter()
        .map(|(span, target)| (span.clone(), target.clone()))
        .collect();
    let aliases: Vec<(String, String)> = alias_pairs
        .iter()
        .filter_map(|(span, target)| {
            let name = text.get(span.clone()).unwrap_or("").to_string();
            if name.is_empty() {
                None
            } else {
                Some((name, target.clone()))
            }
        })
        .collect();

    // ---- Pass 0: the non-crypto generator marks.
    // A constructor of the Random family (without `secure`/`crypto`)
    // marks its name as a generator instance; a generator call marks
    // its identifier arguments as holding its output.
    let mut prng_filled: HashMap<String, usize> = HashMap::new();
    let instances: Vec<String> = registry
        .decls
        .iter()
        .filter(|(_, decls)| {
            let Some(decl) = decls.last() else { return false };
            // The declaration's right side must BE a Random-family
            // constructor: its last callee token is `random`, without
            // `secure` or `crypto` - `RandomNumberGenerator.GetBytes`
            // and `SecureRandom` stay out.
            let value = decl.value.trim();
            let Some(open) = value.find('(') else { return false };
            let tokens = tokenize(&value[..open]);
            let last = tokens.last().cloned().unwrap_or_default();
            let set: HashSet<&str> = tokens.iter().map(|t| t.as_str()).collect();
            last == "random" && !set.contains("secure") && !set.contains("crypto")
        })
        .map(|(name, _)| name.clone())
        .collect();
    for name in &instances {
        if let Some(decl) = registry
            .decls
            .get_mut(name)
            .and_then(|decls| decls.last_mut())
        {
            decl.prng_instance = true;
        }
    }
    for call in &facts.calls {
        let callee_set = call_token_set(&call.callee, &call.span, call.open, &alias_pairs);
        for row in &table.prngs {
            if !prng_matches(row, ecosystem, &callee_set) {
                continue;
            }
            for (arg, offset) in split_args(&call.args) {
                if let Some(name) = arg_identifier(&arg) {
                    let folded = crate::token::table::fold(name);
                    prng_filled.insert(
                        folded,
                        call.span.start + call.open + 1 + offset,
                    );
                }
            }
            break;
        }
    }
    for (name, offset) in &prng_filled {
        // The generator fills the declaration the code can see at the
        // fill site, not a later shadow: mark the last declaration
        // at or before the fill offset.
        if let Some(decls) = registry.decls.get_mut(name) {
            for decl in decls.iter_mut().rev() {
                if decl.span.start <= *offset {
                    decl.prng_filled = Some(*offset);
                    break;
                }
            }
        }
    }
    // A runtime fill from a secure or unknown source (a read, a
    // randombytes, a fill) overwrites the initializer of its
    // identifier arguments: the declared value never ships, so the
    // name carries no static provenance. The non-crypto generator
    // marks above take precedence (a generator fill is a fact, not a
    // neutralization).
    let mut secure_filled: Vec<(String, usize)> = Vec::new();
    for call in &facts.calls {
        let callee_set = call_token_set(&call.callee, &call.span, call.open, &alias_pairs);
        let is_prng = table
            .prngs
            .iter()
            .any(|row| prng_matches(row, ecosystem, &callee_set));
        if is_prng {
            continue;
        }
        if !args_are_list(&call.args) {
            // A chained invocation's fact carries the rest of the
            // chain as its args: a fill on a temporary receiver -
            // `SystemRandom::new().fill(&mut nonce)` - hides there
            // and has no fact of its own.
            secure_filled.extend(chained_fill_marks(
                &call.args,
                call.span.start + call.open + 1,
            ));
            continue;
        }
        let fills = ["read", "fill", "rand", "randombytes", "nextbytes", "urandom"]
            .iter()
            .any(|marker| callee_set.iter().any(|t| t == marker));
        if !fills {
            continue;
        }
        // Only the buffer argument - the first identifier - is the
        // fill's destination; the other arguments (a size, a seed)
        // are inputs the fill does not overwrite.
        for (arg, offset) in split_args(&call.args) {
            if let Some(name) = arg_identifier(&arg) {
                secure_filled.push((
                    crate::token::table::fold(name),
                    call.span.start + call.open + 1 + offset,
                ));
                break;
            }
        }
    }
    for (name, offset) in &secure_filled {
        if let Some(decls) = registry.decls.get_mut(name) {
            for decl in decls.iter_mut().rev() {
                if decl.span.start <= *offset {
                    // A non-crypto generator fill is a fact; only a
                    // secure fill neutralizes.
                    if decl.prng_filled.is_none() {
                        decl.secure_filled = true;
                    }
                    break;
                }
            }
        }
    }
    let registry = &registry;

    // ---- Pass 1: the API call sinks.
    for call in &facts.calls {
        // A chained invocation's fact carries the rest of the chain
        // as its args; the invocation itself is recorded separately
        // with its real arguments, so skip the chain fact.
        if !args_are_list(&call.args) {
            continue;
        }
        let callee_set = call_token_set(&call.callee, &call.span, call.open, &alias_pairs);
        for row in &table.calls {
            if !row.ecosystems.iter().any(|e| e == ecosystem) {
                continue;
            }
            if !covers(&row.callee, &callee_set) {
                continue;
            }
            if row
                .callee_none
                .iter()
                .any(|token| callee_set.iter().any(|t| t == token))
            {
                continue;
            }
            // The receiver condition: the receiver's own tokens or
            // the tokens of its declaration's initializer must carry
            // the row's.
            if !row.receiver.is_empty() || !row.receiver_from.is_empty() {
                let receiver = receiver_of(&call.callee);
                let mut receiver_tokens = tokenize(&receiver);
                if let Some(decl) = registry.get(&receiver) {
                    receiver_tokens.extend(tokenize(&decl.value));
                }
                let ok = |required: &[String]| {
                    required
                        .iter()
                        .all(|token| receiver_tokens.iter().any(|t| t == token))
                };
                if !row.receiver.is_empty() && !ok(&row.receiver) {
                    continue;
                }
                if !row.receiver_from.is_empty() && !ok(&row.receiver_from) {
                    continue;
                }
            }
            let args = split_args(&call.args);
            // The key scope of this call: an identifier sitting in a
            // key-role position makes its name key-shaped for the
            // slice classification of the other arguments.
            let mut key_scope: HashSet<String> = HashSet::new();
            for (position, (arg, _)) in args.iter().enumerate() {
                if row.args.get(position).map(String::as_str) == Some("key")
                    && let Some(name) = arg_identifier(arg) {
                        key_scope.insert(crate::token::table::fold(name));
                    }
            }
            let classifier = Classifier {
                registry,
                table,
                ecosystem,
                key_scope,
                aliases: &aliases,
            };
            for (position, (arg, offset)) in args.iter().enumerate() {
                let lead = arg.len() - arg.trim_start().len();
                let arg_offset = call.span.start + call.open + 1 + offset + lead;
                let trimmed = arg.trim();
                if let Some(role) = row.args.get(position).map(String::as_str) {
                    let value = classifier.classify(
                        arg_identifier(trimmed).unwrap_or(trimmed),
                        arg_offset,
                    );
                    emit_role_fact(
                        role,
                        &value,
                        trimmed,
                        arg_offset,
                        table,
                        profile,
                        &starts,
                        text,
                        &callee_set,
                        &mut out,
                        &mut seen,
                    );
                }
                for (name, role) in &row.kwargs {
                    for (value_text, value_offset) in named_values_of(trimmed, name) {
                        let value_offset = arg_offset + value_offset;
                        let value = classifier.classify(&value_text, value_offset);
                        emit_role_fact(
                            role,
                            &value,
                            &value_text,
                            value_offset,
                            table,
                            profile,
                            &starts,
                            text,
                            &callee_set,
                            &mut out,
                            &mut seen,
                        );
                    }
                }
            }
        }
    }

    // ---- Pass 2: the property setters.
    for assign in &facts.assigns {
        let Some((left, right)) = split_assignment(&assign.text) else {
            continue;
        };
        let Some((receiver, property)) = left.split_once('.') else {
            continue;
        };
        let property = property.trim().trim_end_matches('=').trim();
        let property_tokens = tokenize(property);
        let Some(property_token) = property_tokens.first() else { continue };
        let receiver_tokens = tokenize(receiver.trim());
        for row in &table.setters {
            if !row.ecosystems.iter().any(|e| e == ecosystem) {
                continue;
            }
            if row.property != *property_token {
                continue;
            }
            // The row's receiver list names alternatives: the
            // assignment's receiver is one object whose tokens carry
            // one of the listed names (`aes`, `cipher`, `des`...).
            if !row
                .receiver
                .iter()
                .any(|token| receiver_tokens.iter().any(|t| t == token))
            {
                continue;
            }
            let value = Classifier {
                registry,
                table,
                ecosystem,
                key_scope: HashSet::new(),
                aliases: &aliases,
            }
            .classify(right.trim(), assign.span.start);
            emit_role_fact(
                &row.role,
                &value,
                right.trim(),
                assign.span.start,
                table,
                profile,
                &starts,
                text,
                &[],
                &mut out,
                &mut seen,
            );
        }
    }

    // ---- Pass 3: the name roles at declarations, and the secret
    // families. Both read the same registry, anchored at the
    // declaration's line.
    for (name, decls) in &registry.decls {
        let Some(decl) = decls.last() else { continue };
        if decl.secure_filled {
            // A runtime fill from a secure or unknown source
            // overwrote the initializer: the declared value never
            // ships, so the name carries no static provenance.
            continue;
        }
        let name_tokens = tokenize(name);
        let classifier = Classifier {
            registry,
            table,
            ecosystem,
            key_scope: HashSet::new(),
            aliases: &aliases,
        };
        for role_row in &table.name_roles {
            if role_row.exclude.iter().any(|t| name_tokens.iter().any(|n| n == t)) {
                continue;
            }
            if !role_row.names.iter().any(|t| name_tokens.iter().any(|n| n == t)) {
                continue;
            }
            let value = classifier.classify(&decl.value, decl.span.start);
            if value.kind == Kind::Unknown {
                continue;
            }
            // A mutable binding initialized to zeros is a placeholder
            // the code fills on the following lines (the CSPRNG fill):
            // the zeros the declaration shows never ship.
            if decl.mutable && value.kind == Kind::ZeroBuffer {
                continue;
            }
            if let Some(fact) = table.fact_of(&role_row.role, value.kind.name()) {
                let birth = value.birth.unwrap_or(decl.span.start);
                push_fact(
                    fact,
                    &value,
                    birth,
                    &starts,
                    text,
                    &role_subject(&role_row.role),
                    &mut out,
                    &mut seen,
                );
            }
        }
        for family in &table.secret_families {
            let has_name = family
                .names
                .iter()
                .any(|t| name_tokens.iter().any(|n| n == t));
            if !has_name {
                continue;
            }
            if !family.with.is_empty()
                && !family.with.iter().any(|t| name_tokens.iter().any(|n| n == t))
            {
                continue;
            }
            // A map literal: one finding per entry's value literal,
            // anchored at the entry's line.
            if family.provenance.iter().any(|p| p == "map-literal") {
                let trimmed = decl.value.trim();
                if trimmed.starts_with(['{', '[']) {
                    for (literal, offset) in map_entries(&decl.value) {
                        if !family_gate(family, &literal) {
                            continue;
                        }
                        push_secret(
                            &family.family,
                            literal.len() as u32,
                            decl.span.start + decl.value_offset + offset,
                            &starts,
                            text,
                            &mut out,
                            &mut seen,
                        );
                    }
                }
            }
            let value = classifier.classify(&decl.value, decl.span.start);
            if !family.provenance.iter().any(|p| p == value.kind.name()) {
                continue;
            }
            let passes = match &value.literal {
                Some(literal) => family_gate(family, literal),
                None => value.kind == Kind::ByteArray && value.length >= family.min_length,
            };
            if !passes {
                continue;
            }
            // The finding anchors on the declaration's line, the
            // line that names the slot - the same anchor discipline
            // the engine's own secret-binding analysis uses.
            push_secret(
                &family.family,
                value.length,
                decl.span.start,
                &starts,
                text,
                &mut out,
                &mut seen,
            );
        }
    }

    // ---- Pass 4: the getters. An iv/nonce-named getter whose
    // returned expression holds a weak value anchors the finding at
    // the returned expression's line; an id-named getter that
    // consumes non-crypto randomness, a clock or a counter anchors
    // where the randomness enters.
    for getter in discrimination.plain_getters() {
        let Some(name) = text.get(getter.name.clone()) else { continue };
        let Some(expr) = text.get(getter.expr.clone()) else { continue };
        let name_tokens = tokenize(name);
        let classifier = Classifier {
            registry,
            table,
            ecosystem,
            key_scope: HashSet::new(),
            aliases: &aliases,
        };
        for role_row in &table.name_roles {
            if role_row.exclude.iter().any(|t| name_tokens.iter().any(|n| n == t)) {
                continue;
            }
            // A getter RETURNS the material its name ends with:
            // `fresh_nonce`, `ReusedIV`, `legacySessionToken`. A role
            // token buried mid-name (`decryptFixedNonceAes`, which
            // returns the plaintext) names an operation, not the
            // returned value.
            if role_row
                .names
                .iter()
                .all(|t| name_tokens.last().map(|last| last != t).unwrap_or(true))
            {
                continue;
            }
            if role_row.role == "id" {
                let mut candidates: Vec<usize> = Vec::new();
                for word in expr.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                    if word.is_empty() || !word.chars().next().is_some_and(char::is_alphabetic) {
                        continue;
                    }
                    let value = classifier.classify(word, getter.expr.start);
                    if matches!(value.kind, Kind::PrngOutput | Kind::Clock | Kind::Counter) {
                        candidates.push(value.birth.unwrap_or(getter.expr.start));
                    }
                }
                for call in &facts.calls {
                    if !getter.expr.contains(&call.span.start) {
                        continue;
                    }
                    let callee_set =
                        call_token_set(&call.callee, &call.span, call.open, &alias_pairs);
                    if table
                        .prngs
                        .iter()
                        .any(|row| prng_matches(row, ecosystem, &callee_set))
                    {
                        candidates.push(call.span.start);
                    }
                }
                if let Some(&earliest) = candidates.iter().min()
                    && let Some(fact) = table.fact_of("id", "prng-output") {
                        let value = Value {
                            kind: Kind::PrngOutput,
                            ..Value::unknown()
                        };
                        push_fact(
                            fact,
                            &value,
                            earliest,
                            &starts,
                            text,
                            "identifier",
                            &mut out,
                            &mut seen,
                        );
                    }
            } else {
                let value = classifier.classify(expr, getter.expr.start);
                if value.kind == Kind::Unknown {
                    continue;
                }
                if let Some(fact) = table.fact_of(&role_row.role, value.kind.name()) {
                    let birth = value.birth.unwrap_or(getter.expr.start);
                    push_fact(
                        fact,
                        &value,
                        birth,
                        &starts,
                        text,
                        &role_subject(&role_row.role),
                        &mut out,
                        &mut seen,
                    );
                }
            }
        }
    }

    out.sort_by(|a, b| {
        (a.line, a.column, a.rule_id.as_str()).cmp(&(b.line, b.column, b.rule_id.as_str()))
    });
    out
}

/// The callee's tokens, with the alias targets resolved inside it.
/// A multiset: a row spelling a token twice needs the callee to
/// carry it twice.
fn call_token_set(
    callee: &str,
    call_span: &Range<usize>,
    open: usize,
    alias_pairs: &[(Range<usize>, String)],
) -> Vec<String> {
    let mut tokens: Vec<String> = tokenize(callee);
    let callee_span = call_span.start..call_span.start + open;
    for (span, target) in alias_pairs {
        if span.start >= callee_span.start && span.end <= callee_span.end {
            tokens.extend(tokenize(target));
        }
    }
    tokens
}

/// A prng row matches when its callee tokens are covered and none of
/// its exclusion tokens appear: the C `rand` row excludes `bytes` so
/// OpenSSL's `RAND_bytes` - a cryptographic generator - stays out.
fn prng_matches(row: &super::table::PrngRow, ecosystem: &str, callee_set: &[String]) -> bool {
    row.ecosystems.iter().any(|e| e == ecosystem)
        && covers(&row.callee, callee_set)
        && !row
            .callee_none
            .iter()
            .any(|token| callee_set.iter().any(|t| t == token))
}

/// The identifiers a chain text fills with a runtime value: the
/// `.fill(&mut nonce)` of `SystemRandom::new().fill(&mut nonce)`.
/// A fill-shaped inner call is a word carrying a fill marker right
/// before a paren; only its first identifier argument is the fill's
/// destination. `args_start` is the byte offset of the text's start.
fn chained_fill_marks(args: &str, args_start: usize) -> Vec<(String, usize)> {
    const MARKERS: &[&str] = &["read", "fill", "rand", "randombytes", "nextbytes", "urandom"];
    let chars: Vec<(usize, char)> = args.char_indices().collect();
    let mut marks = Vec::new();
    let mut index = 0usize;
    while index < chars.len() {
        let (offset, ch) = chars[index];
        match ch {
            '(' => {
                let mut start = index;
                while start > 0
                    && (chars[start - 1].1.is_ascii_alphanumeric()
                        || matches!(chars[start - 1].1, '_' | ':' | '.' | '>'))
                {
                    start -= 1;
                }
                let word: String = chars[start..index].iter().map(|(_, c)| *c).collect();
                let tokens = tokenize(&word);
                let is_fill = MARKERS.iter().any(|m| tokens.iter().any(|t| t == m));
                // The matching close paren, skipping quoted regions.
                let mut depth = 1i32;
                let mut quote: Option<char> = None;
                let mut close = None;
                for (scan, (_, c)) in chars.iter().enumerate().skip(index + 1) {
                    if let Some(q) = quote {
                        if *c == q {
                            quote = None;
                        }
                        continue;
                    }
                    match c {
                        '"' | '\'' => quote = Some(*c),
                        '(' => depth += 1,
                        ')' => {
                            depth -= 1;
                            if depth == 0 {
                                close = Some(scan);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                let Some(close) = close else { break };
                if is_fill {
                    let inner = &args[offset + 1..chars[close].0];
                    for (arg, arg_offset) in split_args(inner) {
                        if let Some(name) = arg_identifier(&arg) {
                            let lead = arg.len() - arg.trim_start().len();
                            marks.push((
                                crate::token::table::fold(name),
                                args_start + offset + 1 + arg_offset + lead,
                            ));
                            break;
                        }
                    }
                }
                index = close + 1;
            }
            '"' | '\'' | '`' => {
                let quote = ch;
                index += 1;
                while index < chars.len() && chars[index].1 != quote {
                    index += 1;
                }
                index += 1;
            }
            _ => index += 1,
        }
    }
    marks
}

/// The receiver of a callee: the text before the last separator.
fn receiver_of(callee: &str) -> String {
    callee
        .rsplit_once('.')
        .or_else(|| callee.rsplit_once("::"))
        .or_else(|| callee.rsplit_once("->"))
        .map(|(before, _)| before)
        .unwrap_or("")
        .to_string()
}

/// The named values of an argument for a keyword role: a keyword form
/// (`iv=kek[:8]`, `iv: bytes`) or an array entry
/// (`'private_key_bits' => 2048`), with the value's offset within the
/// argument.
fn named_values_of(arg: &str, name: &str) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let folded = crate::token::table::fold(name);
    let trimmed = arg.trim();
    let head: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if crate::token::table::fold(&head) == folded {
        let rest = trimmed[head.len()..].trim_start();
        if let Some(value) = rest.strip_prefix('=').or_else(|| rest.strip_prefix(':')) {
            let lead = value.len() - value.trim_start().len();
            out.push((
                value[lead..].to_string(),
                head.len() + (trimmed.len() - rest.len()) + lead,
            ));
            return out;
        }
    }
    let mut search = 0usize;
    while let Some(position) = trimmed[search..].find(['"', '\'']) {
        let absolute = search + position;
        let rest = &trimmed[absolute..];
        let Some((key, consumed, _)) = leading_literal(rest) else {
            search = absolute + 1;
            continue;
        };
        let after = trimmed[absolute + consumed..].trim_start();
        let separator = after
            .strip_prefix("=>")
            .map(|_| 2)
            .or_else(|| after.strip_prefix(':').map(|_| 1));
        if let Some(separator) = separator
            && crate::token::table::fold(&key) == folded
        {
            let value_text = after[separator..].trim_start();
            let end = value_text.find([',', ']', '}']).unwrap_or(value_text.len());
            out.push((
                value_text[..end].trim().to_string(),
                absolute
                    + consumed
                    + (trimmed.len() - after.len())
                    + separator
                    + (value_text.len() - value_text.trim_start().len()),
            ));
        }
        search = absolute + consumed;
    }
    out
}

/// The string-literal entry values of a map declaration, with their
/// byte offsets within the declaration's text. An environment
/// fallback's literal is the fallback.
fn map_entries(value: &str) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let mut search = 0usize;
    while let Some(position) = value[search..].find([':', '=']) {
        let absolute = search + position;
        let separator_len = if value[absolute..].starts_with("=>") { 2 } else { 1 };
        let value_start = absolute + separator_len;
        let region = &value[value_start..];
        let end = region.find([',', '}', ']']).unwrap_or(region.len());
        let region = &region[..end];
        // The fallback form: `env.X || "literal"` - the literal is the
        // fallback, the hardcoded default material.
        let (candidate, within) = match region.rsplit_once("||") {
            Some((_, fallback)) => {
                let _lead = fallback.len() - fallback.trim_start().len();
                (fallback.trim_start(), region.len() - fallback.trim_start().len())
            }
            None => {
                let lead = region.len() - region.trim_start().len();
                (region.trim_start(), lead)
            }
        };
        let _ = within;
        if let Some((literal, _, _)) = leading_literal(candidate) {
            out.push((literal, value_start + (region.len() - candidate.len())));
        }
        search = value_start + end.max(1);
    }
    out
}

/// Emit the fact of one role-bearing value, if the fact table maps
/// the pair.
#[allow(clippy::too_many_arguments)]
fn emit_role_fact(
    role: &str,
    value: &Value,
    raw: &str,
    arg_offset: usize,
    table: &'static ApiTable,
    profile: Profile,
    starts: &[usize],
    text: &str,
    callee_tokens: &[String],
    out: &mut Vec<TokenFinding>,
    seen: &mut HashSet<(usize, String)>,
) {
    if value.kind == Kind::Unknown {
        return;
    }
    let Some(fact) = table.fact_of(role, value.kind.name()) else {
        return;
    };
    match role {
        "key" | "salt" => {
            let length = value.length;
            if matches!(
                value.kind,
                Kind::Literal | Kind::ConvertedLiteral | Kind::DecodedLiteral | Kind::MapElement
            ) && length < 8
            {
                return;
            }
            if value.kind == Kind::ByteArray && length < 8 {
                return;
            }
            let birth = value.birth.unwrap_or(arg_offset);
            push_secret_arg(fact, birth, starts, text, role, out, seen);
        }
        "key_size" => {
            let Some(int) = value.int else { return };
            let algorithm = algorithm_of_size(callee_tokens, raw);
            let Some(algorithm) = algorithm else { return };
            let Some(min_bits) = TokenTable::shared().min_bits(&algorithm, profile == Profile::Rgs)
            else {
                return;
            };
            if int >= min_bits {
                return;
            }
            let birth = value.birth.unwrap_or(arg_offset);
            push_key_size(fact, &algorithm, int, birth, starts, text, out, seen);
        }
        "algorithm" => {
            let Some(literal) = &value.literal else { return };
            let Some(canonical) = table.algorithm_names.get(literal) else { return };
            let specs = &TokenTable::shared().specs;
            let Some(spec) = specs
                .iter()
                .find(|spec| &spec.canonical == canonical)
            else {
                return;
            };
            let line = line_index(starts, arg_offset);
            let rule = format!(
                "SINK-{}-{}",
                canonical.to_uppercase().replace(' ', "-"),
                spec.category.to_uppercase()
            );
            if seen.insert((line, rule.clone())) {
                out.push(TokenFinding {
                    line,
                    column: column_of(text, starts, arg_offset),
                    span: arg_offset..arg_offset + raw.len(),
                    rule_id: rule,
                    title: crate::token::title(&spec.category, &spec.canonical),
                    severity: spec.severity,
                    category: spec.category.clone(),
                    algorithm: spec.canonical.clone(),
                    pqc: spec.pqc,
                    recommendation: spec.recommendation.clone(),
                    cwe: spec.cwe.clone(),
                    referential: None,
                    migration: spec.migration.clone(),
                    breakable_today: spec.category == "short-key",
                    reference: Some(spec.reference.clone()),
                });
            }
        }
        _ => {
            let anchor = if fact.anchor == "source" {
                arg_offset
            } else {
                value.birth.unwrap_or(arg_offset)
            };
            push_fact(fact, value, anchor, starts, text, &role_subject(role), out, seen);
        }
    }
}

/// The algorithm a key-size argument belongs to: the tokens of the
/// call's callee (`EVP_PKEY_CTX_set_rsa_keygen_bits`), or the tokens
/// of the constant's name (`kTicketRsaBits`).
fn algorithm_of_size(callee_tokens: &[String], raw: &str) -> Option<String> {
    let mut tokens: Vec<&str> = callee_tokens.iter().map(String::as_str).collect();
    let raw_tokens = tokenize(raw);
    tokens.extend(raw_tokens.iter().map(String::as_str));
    for (token, algorithm) in [
        ("rsa", "RSA"),
        ("dsa", "DSA"),
        ("dh", "DH"),
        ("ecdh", "ECDH"),
        ("ecdsa", "ECDSA"),
        ("ecc", "ECDSA"),
    ] {
        if tokens.contains(&token) {
            return Some(algorithm.to_string());
        }
    }
    None
}

/// The subject a role names in the report.
fn role_subject(role: &str) -> String {
    match role {
        "iv" | "nonce" => "IV".to_string(),
        "seed" => "PRNG".to_string(),
        "id" => "identifier".to_string(),
        other => other.to_string(),
    }
}

/// The family value gate: length, word chains and the shape
/// requirement.
fn family_gate(family: &super::table::SecretFamily, literal: &str) -> bool {
    if literal.chars().count() < family.min_length as usize {
        return false;
    }
    // A word chain is a label - unless the family requires a
    // generated digit run: `data-protection-key-0000000000001` is
    // generated material that happens to read as words.
    if !family.accept_word_chains
        && is_word_chain(literal)
        && family.require.as_deref() != Some("digits")
    {
        return false;
    }
    match family.require.as_deref() {
        Some("jwt-compact") => literal.starts_with("eyJ"),
        Some("digits") => {
            let chars: Vec<char> = literal.chars().collect();
            chars
                .windows(4)
                .any(|w| w.iter().all(|c| c.is_ascii_digit()))
        }
        _ => true,
    }
}

/// A chain of plain words joined by dashes or underscores, each all
/// lowercase or all uppercase, with no digit anywhere: the engine's
/// label heuristic, widened to the SCREAMING_SNAKE names of
/// configuration constants (`LIBM_SEED`, an environment variable
/// name, is a label, not material).
pub(crate) fn is_word_chain(value: &str) -> bool {
    if !value.contains('-') && !value.contains('_') {
        return false;
    }
    value.split(['-', '_']).filter(|segment| !segment.is_empty()).all(|segment| {
        segment.chars().all(|c| c.is_ascii_lowercase())
            || segment.chars().all(|c| c.is_ascii_uppercase())
    })
}

/// Push a generic fact finding.
#[allow(clippy::too_many_arguments)]
fn push_fact(
    fact: &super::table::FactRow,
    value: &Value,
    anchor: usize,
    starts: &[usize],
    text: &str,
    subject: &str,
    out: &mut Vec<TokenFinding>,
    seen: &mut HashSet<(usize, String)>,
) {
    // An integer in an IV or nonce position is a length or an
    // offset, not the IV material: `TransformFinalBlock(payload, 0,
    // len)` and a `fresh_nonce` getter returning a status code must
    // not read as a zero IV. `GCMParameterSpec(128, iv)` is caught on
    // its iv position.
    if matches!(fact.role.as_str(), "iv" | "nonce") && value.int.is_some() {
        return;
    }
    let line = line_index(starts, anchor);
    let rule = format!(
        "SINK-{}-{}",
        subject.to_uppercase().replace(' ', "-"),
        fact.category.to_uppercase()
    );
    if !seen.insert((line, rule.clone())) {
        return;
    }
    let (title, recommendation) = match fact.category.as_str() {
        "weak-iv" => (
            "Fixed or predictable IV/nonce".to_string(),
            "The IV or nonce is fixed, zero-filled or derived from the key; use a fresh random nonce per encryption.".to_string(),
        ),
        "insecure-randomness" if value.kind == Kind::PrngOutput => (
            "Non-cryptographic randomness used for an identifier or token".to_string(),
            "The identifier or token is derived from a non-cryptographic generator, a clock or a counter; use the platform's cryptographic generator.".to_string(),
        ),
        "insecure-randomness" => (
            "PRNG seeded with a fixed or clock-derived value".to_string(),
            "The randomness is predictable (a fixed seed, a clock or a counter); use the platform's cryptographic generator.".to_string(),
        ),
        other => (format!("{other}: {subject}"), format!("The {other} finding names the material; move it to a secret manager or derive it.")),
    };
    out.push(TokenFinding {
        line,
        column: column_of(text, starts, anchor),
        span: anchor..anchor + value_len(value),
        rule_id: rule,
        title,
        severity: fact.severity,
        category: fact.category.clone(),
        algorithm: subject.to_string(),
        pqc: PqcState::Na,
        recommendation,
        cwe: Some(fact.cwe.clone()),
        referential: Some("NIST".to_string()),
        migration: None,
        breakable_today: false,
        reference: None,
    });
}

/// Push a hardcoded-secret finding for a secret family.
fn push_secret(
    family: &str,
    length: u32,
    anchor: usize,
    starts: &[usize],
    text: &str,
    out: &mut Vec<TokenFinding>,
    seen: &mut HashSet<(usize, String)>,
) {
    push_secret_arg(
        &super::table::FactRow {
            role: "key".to_string(),
            provenance: Vec::new(),
            category: "hardcoded-secret".to_string(),
            severity: Severity::Critical,
            cwe: "CWE-798".to_string(),
            anchor: "birth".to_string(),
        },
        anchor,
        starts,
        text,
        family,
        out,
        seen,
    );
    let _ = length;
}

/// Push a hardcoded-secret finding at an anchor with a subject.
fn push_secret_arg(
    fact: &super::table::FactRow,
    anchor: usize,
    starts: &[usize],
    text: &str,
    subject: &str,
    out: &mut Vec<TokenFinding>,
    seen: &mut HashSet<(usize, String)>,
) {
    let line = line_index(starts, anchor);
    let rule = format!(
        "SINK-{}-{}",
        subject.to_uppercase().replace(' ', "-"),
        fact.category.to_uppercase()
    );
    if !seen.insert((line, rule.clone())) {
        return;
    }
    out.push(TokenFinding {
        line,
        column: column_of(text, starts, anchor),
        span: anchor..anchor + 40,
        rule_id: rule,
        title: format!("Hardcoded cryptographic material: {subject}"),
        severity: fact.severity,
        category: fact.category.clone(),
        algorithm: "Symmetric key".to_string(),
        pqc: PqcState::Na,
        recommendation: "The material is hardcoded in the source. Move it to a secret manager or an environment variable and rotate the value.".to_string(),
        cwe: Some(fact.cwe.clone()),
        referential: Some("NIST".to_string()),
        migration: None,
        breakable_today: false,
        reference: None,
    });
}

/// Push a short-key finding for a key size below the threshold.
#[allow(clippy::too_many_arguments)]
fn push_key_size(
    fact: &super::table::FactRow,
    algorithm: &str,
    bits: u64,
    anchor: usize,
    starts: &[usize],
    text: &str,
    out: &mut Vec<TokenFinding>,
    seen: &mut HashSet<(usize, String)>,
) {
    let line = line_index(starts, anchor);
    let rule = format!("SINK-{}-SHORT-KEY", algorithm.to_uppercase());
    if !seen.insert((line, rule.clone())) {
        return;
    }
    out.push(TokenFinding {
        line,
        column: column_of(text, starts, anchor),
        span: anchor..anchor + 24,
        rule_id: rule,
        title: crate::token::title("short-key", algorithm),
        severity: fact.severity,
        category: fact.category.clone(),
        algorithm: algorithm.to_string(),
        pqc: PqcState::Vulnerable,
        recommendation: format!(
            "The key is {bits} bits, below the security threshold; use at least the standard size for {algorithm}."
        ),
        cwe: Some(fact.cwe.clone()),
        referential: Some("NIST".to_string()),
        migration: TokenTable::shared()
            .specs
            .iter()
            .find(|spec| spec.canonical == algorithm && spec.category == "quantum-risk")
            .and_then(|spec| spec.migration.clone()),
        breakable_today: true,
        reference: TokenTable::shared().reference_of(algorithm),
    });
}

/// The evidence span length of a value: the literal's length when
/// known, a fixed window otherwise.
fn value_len(value: &Value) -> usize {
    value
        .literal
        .as_ref()
        .map(|literal| literal.len())
        .unwrap_or(40)
        .clamp(8, 80)
}

/// The 1-based column of a byte offset.
fn column_of(text: &str, starts: &[usize], offset: usize) -> u32 {
    let line = line_index(starts, offset);
    let start = starts.get(line).copied().unwrap_or(0);
    text.get(start..offset.min(text.len()))
        .map(|prefix| prefix.chars().count() as u32 + 1)
        .unwrap_or(1)
}

/// Keep the byte-array helper linked in for the family gates; the
/// registry classification delegates to it.
#[allow(dead_code)]
fn _unused(value: &str) -> Option<(u32, bool)> {
    byte_array_of(value)
}

/// Keep the integer helper linked in for the key-size gates.
#[allow(dead_code)]
fn _unused_int(raw: &str) -> Option<u64> {
    int_literal(raw)
}

/// Keep the declaration type linked in for the registry.
#[allow(dead_code)]
fn _unused_decl(decl: &Decl) -> &str {
    &decl.value
}
