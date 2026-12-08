//! The sink-provenance findings of one parsed file: the API
//! signature rows assign a role to each argument of a call
//! (docs/arbitration-sink-provenance.md), the name roles and secret
//! families assign one to a declaration or getter, the provenance
//! classifier says what the value is born from, and the fact table
//! maps `role x provenance` to a category. The findings reuse the
//! token layer's report shape, with `SINK-` rule ids, so the scan
//! builds them into items through the same contract and the
//! measurement splits them by prefix.
//!
//! A hardcoded-secret finding carries secret evidence - (kind,
//! length), never an excerpt - and the scan hashes a redacted
//! context into its stable id, exactly like the engine's own secret
//! rules.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use super::provenance::{
    Classifier, Decl, Kind, Registry, Value, arg_identifier, args_are_list, byte_array_of,
    comment_end, covers, int_literal, leading_literal, split_args_opts, split_assignment,
};
use super::table::ApiTable;
use crate::models::{PqcState, Severity};
use crate::rules::Profile;
use crate::token::fills::{Fills, Generator, receiver_of as method_receiver};
use crate::token::walk::{FileFacts, line_index, line_starts, tokenize};
use crate::token::{SecretMaterial, TokenFinding, TokenTable};
use crate::tree::{Grammar, discriminate::Discrimination};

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

/// True when the ecosystem reads `//` as a comment: in Python it is
/// floor division and in Ruby an empty regex, so the argument
/// scanners of those two keep the bytes.
fn line_comments(ecosystem: &str) -> bool {
    !matches!(ecosystem, "py" | "rb")
}

/// The argument list of a call, split with the ecosystem's comment
/// shapes.
fn call_args(ecosystem: &str, args: &str) -> Vec<(String, usize)> {
    split_args_opts(args, line_comments(ecosystem))
}

/// Analyze one parsed file and return the sink findings.
pub(crate) fn analyze(
    grammar: Grammar,
    facts: &FileFacts,
    fills: &Fills,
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
    // A constructor of the Random family (without `secure`,
    // `crypto`, `secrets` or `system` - `secrets.SystemRandom()` is a
    // cryptographic generator) marks its name as a generator
    // instance; a generator call marks its identifier arguments as
    // holding its output.
    let mut prng_filled: HashMap<String, usize> = HashMap::new();
    for decl in registry.decls.values_mut().flatten() {
        // The declaration's right side must BE a Random-family
        // constructor: its last callee token is `random`, without a
        // secure or system word - `SecureRandom`,
        // `secrets.SystemRandom` and `RandomNumberGenerator` stay
        // out.
        let value = decl.value.trim();
        let Some(open) = value.find('(') else {
            continue;
        };
        let tokens = tokenize(&value[..open]);
        decl.prng_instance = tokens.last().is_some_and(|last| last == "random")
            && !tokens
                .iter()
                .any(|t| matches!(t.as_str(), "secure" | "crypto" | "secrets" | "system"));
    }
    for call in &facts.calls {
        // A constructor reads its argument, it does not fill it:
        // `random.Random(SEED)` leaves the seed what it was.
        if call.callee.rsplit(['.', ':', ' ']).next() == Some("Random") {
            continue;
        }
        let callee_set = call_token_set(&call.callee, &call.span, call.open, &alias_pairs);
        for row in &table.prngs {
            if !prng_matches(row, ecosystem, &callee_set) {
                continue;
            }
            for (arg, offset) in call_args(ecosystem, &call.args) {
                if let Some(name) = arg_identifier(&arg) {
                    prng_filled.insert(name.to_string(), call.args_start + offset);
                }
            }
            break;
        }
    }
    for (name, offset) in &prng_filled {
        // The generator fills the declarations the code can see at
        // the fill site: every one of the name, at or before the
        // fill, in the visible scope (the walk records a `byte[] buf`
        // declaration twice, statement and declarator). A
        // declaration of the same name in a sibling function is not
        // filled.
        let Some(scope) = registry.visible_scope(name, *offset) else {
            continue;
        };
        if let Some(decls) = registry.decls.get_mut(name) {
            for decl in decls.iter_mut() {
                if decl.span.start <= *offset && decl.scope == scope {
                    decl.prng_filled = Some(*offset);
                }
            }
        }
    }
    // A runtime fill from a secure or unknown source (a read, a
    // CSPRNG call, a copy into the buffer) overwrites the initializer
    // of the buffer it writes: the declared value never ships, so
    // the name carries no static provenance. The non-crypto generator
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
                call.args_start,
                line_comments(ecosystem),
            ));
            continue;
        }
        // The writing calls: a read-style fill (any buffer argument
        // becomes unknown) or a copy/encoder with a known destination
        // position. `io.ReadFull(r, nonce)`, `rnd.nextBytes(buf)`,
        // `rng.GetBytes(buf)`, `crypto.randomFillSync(buf)`,
        // `copy(iv, blob)`, `binary.PutUint64(nonce[4:], v)`,
        // `System.arraycopy(src, 0, dst, 0, n)`.
        let Some(shape) = write_shape(ecosystem, &callee_set) else {
            continue;
        };
        let args = call_args(ecosystem, &call.args);
        let is_fill = matches!(shape, WriteShape::Fill);
        let positions: Vec<usize> = match shape {
            WriteShape::Fill => (0..args.len()).collect(),
            WriteShape::Positions(positions) => positions,
        };
        for position in positions {
            let Some((arg, offset)) = args.get(position) else {
                continue;
            };
            if let Some(name) = arg_root(arg) {
                secure_filled.push((name.to_string(), call.args_start + offset));
            }
        }
        // A read-style fill also neutralizes the root identifier of
        // EVERY argument: the reader, the size and the buffer all
        // stop carrying their declared initializer.
        if is_fill {
            for (arg, offset) in &args {
                if let Some(name) = arg_root(arg) {
                    secure_filled.push((name.to_string(), call.args_start + offset));
                }
            }
        }
    }
    for (name, offset) in &secure_filled {
        // Same visibility rule as the generator marks above.
        let Some(scope) = registry.visible_scope(name, *offset) else {
            continue;
        };
        if let Some(decls) = registry.decls.get_mut(name) {
            for decl in decls.iter_mut() {
                // A non-crypto generator fill is a fact; only a
                // secure fill neutralizes.
                if decl.span.start <= *offset && decl.scope == scope && decl.prng_filled.is_none() {
                    decl.secure_filled = true;
                }
            }
        }
    }
    // The shared write recognition also covers the fill APIs the
    // shapes above do not spell (`getRandomValues`,
    // `randombytes_buf`).
    for (name, decls) in &mut registry.decls {
        for decl in decls.iter_mut() {
            if decl.prng_filled.is_none() && fills.overwrites_declaration(name, decl.span.start) {
                decl.secure_filled = true;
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
            // Seeding a cryptographic generator only supplements its
            // entropy: nothing becomes predictable. A SHA1PRNG with
            // no output yet is the exception: the seed replaces its.
            if row.args.iter().any(|role| role == "seed")
                && fills.generator(method_receiver(&call.callee), call.span.start)
                    == Generator::Secure
                && !fills.unused_sha1prng(method_receiver(&call.callee), call.span.start)
            {
                continue;
            }
            // The receiver condition: the receiver's own tokens or
            // the tokens of its declaration's initializer must carry
            // the row's.
            if !row.receiver.is_empty() || !row.receiver_from.is_empty() {
                let receiver = receiver_of(&call.callee);
                let mut receiver_tokens = tokenize(&receiver);
                if let Some(decl) = registry.get_at(&receiver, call.span.start) {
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
            let args = call_args(ecosystem, &call.args);
            // The key scope of this call: an identifier sitting in a
            // key-role position makes its name key-shaped for the
            // slice classification of the other arguments.
            let mut key_scope: HashSet<String> = HashSet::new();
            for (position, (arg, _)) in args.iter().enumerate() {
                if row.args.get(position).map(String::as_str) == Some("key")
                    && let Some(name) = arg_identifier(arg)
                {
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
            // The absolute offset of each argument: the walk's
            // argument text is trimmed of the newline and
            // indentation that follow the opening parenthesis, so
            // the base is the fact's own `args_start`, never
            // `span.start + open + 1` - and `split_args` already
            // points at each argument's first non-space byte.
            for (position, (arg, offset)) in args.iter().enumerate() {
                let arg_offset = call.args_start + offset;
                let trimmed = arg.trim();
                if let Some(role) = row.args.get(position).map(String::as_str) {
                    let value =
                        classifier.classify(arg_identifier(trimmed).unwrap_or(trimmed), arg_offset);
                    emit_role_fact(
                        role,
                        &value,
                        &registry.material.take(),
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
                            &registry.material.take(),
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
        // The whole property name must match the row: `key` does not
        // match `key_alias`, an unrelated property of an unrelated
        // object.
        let property_tokens = tokenize(property);
        let receiver_tokens = tokenize(receiver.trim());
        for row in &table.setters {
            if !row.ecosystems.iter().any(|e| e == ecosystem) {
                continue;
            }
            if row.property.len() != property_tokens.len()
                || row
                    .property
                    .iter()
                    .zip(&property_tokens)
                    .any(|(a, b)| a != b)
            {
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
            let right = right.trim().trim_end_matches(';');
            let value_offset = assign.span.start + assign.text.rfind(right).unwrap_or(0);
            emit_role_fact(
                &row.role,
                &value,
                &registry.material.take(),
                right,
                value_offset,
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

    // The names whose content reaches a crypto call, computed once
    // and only when a family asks.
    let sunk: std::cell::OnceCell<HashSet<&str>> = std::cell::OnceCell::new();
    let reaches_sink = |name: &str| {
        sunk.get_or_init(|| sink_names(facts, registry, table, ecosystem, &alias_pairs))
            .contains(name)
    };

    // ---- Pass 3: the name roles at declarations, and the secret
    // families. Both read the same registry, and every declaration
    // of a name is evaluated on its own: a top-level secret is not
    // lost because a later function reassigns the name.
    for (name, decls) in &registry.decls {
        for decl in decls {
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
                if role_row
                    .exclude
                    .iter()
                    .any(|t| name_tokens.iter().any(|n| n == t))
                {
                    continue;
                }
                if !role_row
                    .names
                    .iter()
                    .any(|t| name_tokens.iter().any(|n| n == t))
                {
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
                        None,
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
                if family
                    .exclude
                    .iter()
                    .any(|t| name_tokens.iter().any(|n| n == t))
                {
                    continue;
                }
                if !family.with.is_empty()
                    && !family
                        .with
                        .iter()
                        .any(|t| name_tokens.iter().any(|n| n == t))
                {
                    continue;
                }
                // A map literal: one finding per entry's value
                // literal, anchored at the entry's line.
                if family.provenance.iter().any(|p| p == "map-literal") {
                    let trimmed = decl.value.trim();
                    if trimmed.starts_with(['{', '[']) {
                        for (literal, offset) in map_entries(&decl.value) {
                            if !family_gate(family, &literal, false, || reaches_sink(name)) {
                                continue;
                            }
                            let at = decl.span.start + decl.value_offset + offset;
                            push_secret(
                                &family.family,
                                literal.len() as u32,
                                secret_ranges(
                                    text,
                                    std::slice::from_ref(&(at..at + literal.len() + 2)),
                                ),
                                at,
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
                    Some(literal) => {
                        family_gate(family, literal, value.kind == Kind::DecodedLiteral, || {
                            reaches_sink(name)
                        })
                    }
                    None => value.kind == Kind::ByteArray && value.length >= family.min_length,
                };
                if !passes {
                    continue;
                }
                // The finding anchors on the declaration's line, the
                // line that names the slot - the same anchor
                // discipline the engine's own secret-binding
                // analysis uses.
                let start = decl.span.start + decl.value_offset;
                let mut regions = registry.material.take();
                regions.push(start..start + decl.value.len());
                push_secret(
                    &family.family,
                    value.length,
                    secret_ranges(text, &regions),
                    decl.span.start,
                    &starts,
                    text,
                    &mut out,
                    &mut seen,
                );
            }
        }
    }

    // ---- Pass 4: the getters. An iv/nonce-named getter whose
    // returned expression holds a weak value anchors the finding at
    // the returned expression's line; an id-named getter that
    // consumes non-crypto randomness, a clock or a counter anchors
    // where the randomness enters.
    for getter in discrimination.plain_getters() {
        let Some(name) = text.get(getter.name.clone()) else {
            continue;
        };
        let Some(expr) = text.get(getter.expr.clone()) else {
            continue;
        };
        let name_tokens = tokenize(name);
        let classifier = Classifier {
            registry,
            table,
            ecosystem,
            key_scope: HashSet::new(),
            aliases: &aliases,
        };
        for role_row in &table.name_roles {
            if role_row
                .exclude
                .iter()
                .any(|t| name_tokens.iter().any(|n| n == t))
            {
                continue;
            }
            // A getter RETURNS the material its name ends with:
            // `next_nonce`, `staticIv`, `buildApiToken`. A role
            // token buried mid-name (`openWithNonceBox`, which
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
                    && let Some(fact) = table.fact_of("id", "prng-output")
                {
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
                        None,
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
                        None,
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

/// The shape of a writing call: a read-style fill (every identifier
/// argument is a buffer the call overwrites) or a copy/encoder with
/// a known destination position.
enum WriteShape {
    Fill,
    Positions(Vec<usize>),
}

/// True when the callee's tokens contain a token sequence in order:
/// `nextBytes` splits into next+bytes, `GetBytes` into get+bytes,
/// and a bare-token match never sees the compound spellings.
fn contains_seq(tokens: &[String], seq: &[&str]) -> bool {
    if seq.len() > tokens.len() {
        return false;
    }
    tokens
        .windows(seq.len())
        .any(|window| window.iter().zip(seq).all(|(t, s)| t == s))
}

/// The writing calls of the ten buckets: the read-style fills, the
/// copy families and the binary encoders. A buffer a writing call
/// fills never ships its declared initializer, so its provenance
/// turns unknown; `Arrays.copyOf` (a reading call that RETURNS a
/// copy) is deliberately absent.
fn write_shape(ecosystem: &str, callee_set: &[String]) -> Option<WriteShape> {
    const FILLS: &[&[&str]] = &[
        &["read"],
        &["read", "full"],
        &["readall"],
        &["fill"],
        &["rand"],
        &["random", "bytes"],
        &["next", "bytes"],
        &["get", "bytes"],
        &["urandom"],
    ];
    // `Encoding.UTF8.GetBytes(secret)` converts its argument: the
    // one `GetBytes` that writes nothing.
    let encoder = callee_set.iter().any(|t| {
        matches!(
            t.as_str(),
            "encoding" | "utf" | "utf8" | "ascii" | "unicode"
        )
    });
    if !encoder && FILLS.iter().any(|seq| contains_seq(callee_set, seq)) {
        return Some(WriteShape::Fill);
    }
    // Go copy(dst, src): the builtin, destination first.
    if ecosystem == "go" && callee_set.len() == 1 && callee_set[0] == "copy" {
        return Some(WriteShape::Positions(vec![0]));
    }
    // System.arraycopy(src, srcPos, dest, destPos, length).
    if contains_seq(callee_set, &["arraycopy"]) {
        return Some(WriteShape::Positions(vec![2]));
    }
    // Array.Copy(source, destination, length).
    if contains_seq(callee_set, &["array", "copy"]) {
        return Some(WriteShape::Positions(vec![1]));
    }
    // Buffer.BlockCopy(src, srcOfs, dst, dstOfs, count).
    if contains_seq(callee_set, &["block", "copy"]) {
        return Some(WriteShape::Positions(vec![2]));
    }
    // binary.BigEndian.PutUint64(buf, v): the encoding/binary put
    // family, gated on the package's own tokens so a hash map's
    // `put(key, value)` never reads as an encoder.
    if callee_set.iter().any(|t| t == "put")
        && callee_set
            .iter()
            .any(|t| matches!(t.as_str(), "endian" | "uint" | "varint"))
    {
        return Some(WriteShape::Positions(vec![0]));
    }
    None
}

/// The root identifier of an argument: the declared name a writing
/// call fills, through decorations and indexing (`&mut nonce`,
/// `nonce[4:]`, `dst.bytes`).
fn arg_root(raw: &str) -> Option<&str> {
    let mut rest = raw.trim();
    while let Some(stripped) = rest
        .strip_prefix('&')
        .or_else(|| rest.strip_prefix('*'))
        .or_else(|| rest.strip_prefix("mut "))
        .or_else(|| rest.strip_prefix("ref "))
    {
        rest = stripped.trim_start();
    }
    let head = rest.split(['[', '(', '.']).next()?.trim();
    if super::provenance::is_identifier(head) {
        Some(head)
    } else {
        None
    }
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
/// before a paren; only its identifier arguments are the fill's
/// destinations. `args_start` is the byte offset of the text's
/// start.
fn chained_fill_marks(args: &str, args_start: usize, line_comments: bool) -> Vec<(String, usize)> {
    const FILLS: &[&[&str]] = &[
        &["read"],
        &["read", "full"],
        &["readall"],
        &["fill"],
        &["rand"],
        &["random", "bytes"],
        &["next", "bytes"],
        &["get", "bytes"],
        &["urandom"],
    ];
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
                let is_fill = FILLS.iter().any(|seq| contains_seq(&tokens, seq));
                // The matching close paren, skipping quoted regions
                // and comments.
                let mut depth = 1i32;
                let mut quote: Option<char> = None;
                let mut close = None;
                let mut scan = index + 1;
                while scan < chars.len() {
                    let (at, c) = chars[scan];
                    if let Some(q) = quote {
                        if c == q {
                            quote = None;
                        }
                        scan += 1;
                        continue;
                    }
                    match c {
                        '"' | '\'' | '`' => quote = Some(c),
                        '/' if comment_end(args, at, line_comments).is_some() => {
                            scan = comment_end(args, at, line_comments).unwrap_or(args.len());
                            continue;
                        }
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
                    scan += 1;
                }
                // No closing paren in the text: the fill is the
                // call's own last inner call and its closing paren is
                // the one the walk stripped - the inner list runs to
                // the text's end.
                let (inner_end, next) = match close {
                    Some(close) => (chars[close].0, close + 1),
                    None => (args.len(), chars.len()),
                };
                if is_fill {
                    let inner = &args[offset + 1..inner_end];
                    for (arg, arg_offset) in split_args_opts(inner, line_comments) {
                        if let Some(name) = arg_root(&arg) {
                            marks.push((name.to_string(), args_start + offset + 1 + arg_offset));
                        }
                    }
                }
                index = next;
            }
            '"' | '\'' | '`' => {
                let quote = ch;
                index += 1;
                while index < chars.len() && chars[index].1 != quote {
                    index += 1;
                }
                index += 1;
            }
            '/' if comment_end(args, offset, line_comments).is_some() => {
                index = comment_end(args, offset, line_comments).unwrap_or(args.len());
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
                (trimmed.len() - rest.len()) + lead,
            ));
            return out;
        }
    }
    let mut search = 0usize;
    while let Some(position) = trimmed
        .get(search..)
        .and_then(|rest| rest.find(['"', '\'']))
    {
        let absolute = search + position;
        let rest = trimmed.get(absolute..).unwrap_or("");
        let Some((key, consumed, _)) = leading_literal(rest) else {
            search = absolute + 1;
            continue;
        };
        let after = trimmed
            .get(absolute + consumed..)
            .unwrap_or("")
            .trim_start();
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
                trimmed.len() - value_text.len(),
            ));
        }
        search = absolute + consumed;
    }
    out
}

/// The string-literal entry values of a map declaration, with their
/// byte offsets within the declaration's text. An environment
/// fallback's literal is the fallback. The search window always
/// advances past the separator it read, never past the text's end:
/// a map value ending in the separator (`[x] + ?:`) must not
/// advance out of bounds.
fn map_entries(value: &str) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let mut search = 0usize;
    while search < value.len() {
        let Some(position) = value.get(search..).and_then(|rest| rest.find([':', '='])) else {
            break;
        };
        let absolute = search + position;
        let separator_len = if value[absolute..].starts_with("=>") {
            2
        } else {
            1
        };
        let value_start = absolute + separator_len;
        let region = value.get(value_start..).unwrap_or("");
        let end = region.find([',', '}', ']']).unwrap_or(region.len());
        let region = &region[..end];
        // The fallback form: `env.X || "literal"` - the literal is the
        // fallback, the hardcoded default material.
        let candidate = match region.rsplit_once("||") {
            Some((_, fallback)) => fallback.trim_start(),
            None => region.trim_start(),
        };
        if let Some((literal, _, _)) = leading_literal(candidate) {
            out.push((literal, value_start + (region.len() - candidate.len())));
        }
        // Past the separator's region, and always forward: the
        // next search starts after the value the loop just read (or
        // one byte past the separator when the region is empty),
        // clamped to the text's end.
        search = (value_start + end).max(search + 1).min(value.len());
        if search == value.len() {
            break;
        }
    }
    out
}

/// Emit the fact of one role-bearing value, if the fact table maps
/// the pair.
#[allow(clippy::too_many_arguments)]
fn emit_role_fact(
    role: &str,
    value: &Value,
    material: &[Range<usize>],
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
    // The line of the role-bearing site, for the duplicate collapse:
    // a birth-anchored finding whose value flows through a name also
    // names the line that consumes it.
    let source_line = line_index(starts, arg_offset);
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
            let mut regions = material.to_vec();
            regions.push(arg_offset..arg_offset + raw.len());
            push_secret_arg(
                fact,
                birth,
                starts,
                text,
                role,
                Some(source_line),
                value.length,
                secret_ranges(text, &regions),
                out,
                seen,
            );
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
            let Some(literal) = &value.literal else {
                return;
            };
            let Some(canonical) = table.algorithm_names.get(literal) else {
                return;
            };
            let specs = &TokenTable::shared().specs;
            let Some(spec) = specs.iter().find(|spec| &spec.canonical == canonical) else {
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
                    secret: None,
                    birth_line: None,
                });
            }
        }
        _ => {
            let anchor = if fact.anchor == "source" {
                arg_offset
            } else {
                value.birth.unwrap_or(arg_offset)
            };
            push_fact(
                fact,
                value,
                anchor,
                starts,
                text,
                &role_subject(role),
                Some(source_line),
                out,
                seen,
            );
        }
    }
}

/// The algorithm a key-size argument belongs to: the tokens of the
/// call's callee (`EVP_PKEY_CTX_set_rsa_keygen_bits`), the tokens of
/// the constant's name (`kArchiveRsaBits`), or the API's own default
/// (`openssl_pkey_new` generates an RSA key by default).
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
        ("pkey", "RSA"),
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

/// The callee words of the hash, MAC, derivation and seeding calls
/// the signature table gives no key, salt or seed position for.
const SINK_WORDS: &[&str] = &[
    "argon2", "blake2b", "blake2s", "blake3", "derive", "digest", "hash", "hashlib", "hkdf",
    "hmac", "kdf", "md5", "pbkdf2", "scrypt", "seed", "sha1", "sha224", "sha256", "sha3", "sha384",
    "sha512", "srand", "sum256", "sum512",
];

/// The names whose content reaches a crypto call: those in the
/// arguments of a hash, MAC, derivation or seeding call or of a key,
/// salt or seed position, and those an assignment feeds into one.
/// Names are matched by spelling, within the file.
fn sink_names<'a>(
    facts: &'a FileFacts,
    registry: &Registry,
    table: &ApiTable,
    ecosystem: &str,
    alias_pairs: &[(Range<usize>, String)],
) -> HashSet<&'a str> {
    fn words(code: &str) -> impl Iterator<Item = &str> {
        code.split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .filter(|word| !word.is_empty())
    }
    let mut names = HashSet::new();
    for call in &facts.calls {
        let callee_set = call_token_set(&call.callee, &call.span, call.open, alias_pairs);
        let mut tokens = callee_set.clone();
        // `md.update(..)`: the receiver's declaration names the hash.
        if let Some(decl) = registry.get_at(&receiver_of(&call.callee), call.span.start) {
            tokens.extend(tokenize(&decl.value));
        }
        let keyed = table.calls.iter().any(|row| {
            row.ecosystems.iter().any(|e| e == ecosystem)
                && covers(&row.callee, &callee_set)
                && row
                    .args
                    .iter()
                    .any(|role| matches!(role.as_str(), "key" | "salt" | "seed"))
        });
        if keyed || tokens.iter().any(|t| SINK_WORDS.contains(&t.as_str())) {
            names.extend(words(&call.args));
        }
    }
    // Backwards, so a chain of assignments is followed to its start.
    for assign in facts.assigns.iter().rev() {
        if let Some((left, right)) = assign.text.split_once('=')
            && words(left).any(|word| names.contains(word))
        {
            names.extend(words(right));
        }
    }
    names
}

/// The family value gate: length, label shapes and the shape
/// requirement. `decoded` is true when the code decodes the literal
/// (base64, hex, base32): the encoding itself says it is material. A
/// long run of letters has a label's shape, so only its use tells:
/// `reaches_sink` says whether it feeds a crypto call.
fn family_gate(
    family: &super::table::SecretFamily,
    literal: &str,
    decoded: bool,
    reaches_sink: impl FnOnce() -> bool,
) -> bool {
    if literal.chars().count() < family.min_length as usize {
        return false;
    }
    let label = !family.accept_word_chains && !decoded && is_label(literal);
    if label && !(is_letter_run(literal) && reaches_sink()) {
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

/// True when a literal names something instead of being material: the
/// engine's own reference shapes (URL, path, template, prose), or a
/// text made of words, versions, years and dates - `seed-v2-beta`,
/// `s3://bucket/archive`, `APP_SEED`, `org.example.seed2`.
/// Material carries at least eight characters of segments that are none
/// of those: an interleaved encoding, a generated digit run, symbols.
pub(crate) fn is_label(value: &str) -> bool {
    if value.contains("://")
        || value.contains(['<', '>', '{', '}', '(', ')', '[', ']'])
        || value.contains("%s")
        || value.contains("%d")
        || value.starts_with('/')
        || value.starts_with("./")
        || value.starts_with('~')
        || value.contains(char::is_whitespace)
    {
        return true;
    }
    let irregular: usize = value
        .split(['-', '_', '.', '/', ':'])
        .filter(|segment| !is_word_segment(segment))
        .map(|segment| segment.chars().count())
        .sum();
    irregular < 8
}

/// Twelve letters or more with nothing between them: a passphrase and
/// a glued label look alike.
fn is_letter_run(value: &str) -> bool {
    value.len() >= 12 && value.chars().all(|c| c.is_ascii_alphabetic())
}

/// A word, a number or a versioned word: letters in a word casing
/// with at most one group of up to four digits before or after them
/// (`beta`, `Catalog`, `v2`, `sha256`, `2024`), or a calendar date.
fn is_word_segment(segment: &str) -> bool {
    if segment.chars().all(|c| c.is_ascii_digit()) {
        return segment.len() <= 4 || is_date(segment);
    }
    let letters = segment.trim_matches(|c: char| c.is_ascii_digit());
    let digits = segment.len() - letters.len();
    let both_ends = segment.starts_with(|c: char| c.is_ascii_digit())
        && segment.ends_with(|c: char| c.is_ascii_digit());
    digits <= 4
        && !both_ends
        && letters.chars().all(|c| c.is_ascii_alphabetic())
        && is_word_casing(letters)
}

/// All lowercase, all uppercase, or capitalized humps.
fn is_word_casing(letters: &str) -> bool {
    letters.chars().all(|c| c.is_ascii_lowercase())
        || letters.chars().all(|c| c.is_ascii_uppercase())
        || letters
            .as_bytes()
            .windows(2)
            .all(|w| !w[0].is_ascii_uppercase() || w[1].is_ascii_lowercase())
}

/// `YYYYMMDD` with a plausible year, month and day.
fn is_date(digits: &str) -> bool {
    let part = |range: Range<usize>| digits.get(range).and_then(|p| p.parse::<u32>().ok());
    digits.len() == 8
        && part(0..4).is_some_and(|year| (1970..2100).contains(&year))
        && part(4..6).is_some_and(|month| (1..=12).contains(&month))
        && part(6..8).is_some_and(|day| (1..=31).contains(&day))
}

/// Push a generic fact finding. `source_line` is the line of the
/// role-bearing site when it differs from the anchor: the scan's
/// duplicate collapse reads it, so a birth-anchored finding and an
/// engine finding that name the same value keep one item.
#[allow(clippy::too_many_arguments)]
fn push_fact(
    fact: &super::table::FactRow,
    value: &Value,
    anchor: usize,
    starts: &[usize],
    text: &str,
    subject: &str,
    source_line: Option<usize>,
    out: &mut Vec<TokenFinding>,
    seen: &mut HashSet<(usize, String)>,
) {
    // An integer in an IV or nonce position is a length or an
    // offset, not the IV material: `TransformFinalBlock(payload, 0,
    // len)` and a `next_nonce` getter returning a status code must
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
    let birth_line = source_line.filter(|source| *source != line);
    out.push(TokenFinding {
        line,
        column: column_of(text, starts, anchor),
        span: window(text, anchor, value_len(value)),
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
        secret: None,
        birth_line,
    });
}

/// Push a hardcoded-secret finding for a secret family: the
/// evidence is (kind, length), never an excerpt.
#[allow(clippy::too_many_arguments)]
fn push_secret(
    family: &str,
    length: u32,
    ranges: Vec<Range<usize>>,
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
        None,
        length,
        ranges,
        out,
        seen,
    );
}

/// Push a hardcoded-secret finding at an anchor with a subject: the
/// evidence is the redacted (kind, length) pair - the literal never
/// reaches a report, an excerpt or a stable id.
#[allow(clippy::too_many_arguments)]
fn push_secret_arg(
    fact: &super::table::FactRow,
    anchor: usize,
    starts: &[usize],
    text: &str,
    subject: &str,
    source_line: Option<usize>,
    length: u32,
    ranges: Vec<Range<usize>>,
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
        // A second secret on the same line and rule is one finding,
        // but its bytes must be blanked all the same.
        if let Some(secret) = out
            .iter_mut()
            .find(|finding| finding.line == line && finding.rule_id == rule)
            .and_then(|finding| finding.secret.as_mut())
        {
            secret.ranges.extend(ranges);
        }
        return;
    }
    let birth_line = source_line.filter(|source| *source != line);
    out.push(TokenFinding {
        line,
        column: column_of(text, starts, anchor),
        span: window(text, anchor, 40),
        rule_id: rule,
        title: format!("Hardcoded cryptographic material: {subject}"),
        severity: fact.severity,
        category: fact.category.clone(),
        algorithm: match subject {
            "seed" => "Seed",
            "salt" => "Salt",
            _ => "Symmetric key",
        }
        .to_string(),
        pqc: PqcState::Na,
        recommendation: "The material is hardcoded in the source. Move it to a secret manager or an environment variable and rotate the value.".to_string(),
        cwe: Some(fact.cwe.clone()),
        referential: Some("NIST".to_string()),
        migration: None,
        breakable_today: false,
        reference: None,
        secret: Some(SecretMaterial {
            kind: format!("hardcoded-{subject}"),
            length,
            ranges,
        }),
        birth_line,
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
        span: window(text, anchor, 24),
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
        secret: None,
        birth_line: None,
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

/// The evidence window from an anchor: at most `length` bytes, cut at
/// the end of the text and on a character boundary.
fn window(text: &str, anchor: usize, length: usize) -> Range<usize> {
    let start = anchor.min(text.len());
    let mut end = start.saturating_add(length).min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    start..end.max(start)
}

/// The byte ranges of the material inside the regions it was read
/// from: the contents of their string literals, or, when none holds
/// one (a byte-array initializer), the regions themselves.
fn secret_ranges(text: &str, regions: &[Range<usize>]) -> Vec<Range<usize>> {
    /// Literals that name an encoding, not the material.
    const ENCODINGS: &[&str] = &["utf8", "utf-8", "UTF-8", "ascii", "base64", "base64url"];
    let mut out = Vec::new();
    for region in regions {
        let Some(slice) = text.get(region.clone()) else {
            continue;
        };
        let mut at = 0usize;
        while let Some(found) = slice[at..].find(['"', '\'', '`']) {
            let open = at + found;
            match leading_literal(&slice[open..]) {
                Some((content, end, _)) => {
                    if content.len() >= 4 && !ENCODINGS.contains(&content.as_str()) {
                        let start = region.start + open + 1;
                        out.push(start..start + content.len());
                    }
                    at = open + end;
                }
                None => at = open + 1,
            }
        }
    }
    if out.is_empty() {
        // The first region is the declaration the value came from,
        // when it was followed through a name.
        out.extend(regions.first().cloned());
    }
    out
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
