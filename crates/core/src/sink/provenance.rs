//! Value provenance: what a value is born from, read from the syntax
//! tree within one file (docs/arbitration-sink-provenance.md,
//! section 3 of the design). One level of in-file resolution, the
//! same depth the existing propagation analyses use: a bare
//! identifier resolves to its declaration's right side, a map
//! element to the literal it selects, a slice to the key-named value
//! it carves. Beyond that the provenance is unknown and the layer
//! stays silent.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use super::table::ApiTable;
use crate::token::walk::{tokenize, FileFacts};

/// The provenance kinds, in specificity order: the classifier tries
/// the narrow shapes before the broad ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Kind {
    /// A string, bytes or integer literal.
    Literal,
    /// A literal wrapped in an encoding conversion
    /// (`"key".getBytes()`, `Encoding.UTF8.GetBytes("key")`).
    ConvertedLiteral,
    /// A literal wrapped in a base64 or hex decode call
    /// (`Buffer.from("00", "hex")`, `base64.b64decode("...")`).
    DecodedLiteral,
    /// A byte-array initializer with contents.
    ByteArray,
    /// An element selected from a literal map by a constant key.
    MapElement,
    /// A slice or prefix of a value whose role is key.
    KeySlice,
    /// A buffer allocated zero-filled
    /// (`new byte[16]`, `make([]byte, 16)`, `[0u8; 12]`, `"\x00" * 8`).
    ZeroBuffer,
    /// The output of a non-cryptographic generator.
    PrngOutput,
    /// A clock value.
    Clock,
    /// Arithmetic over a clock, counter or generator value.
    Counter,
    /// Anything else.
    Unknown,
}

impl Kind {
    /// The name used by the fact table and the reports.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Kind::Literal => "literal",
            Kind::ConvertedLiteral => "converted-literal",
            Kind::DecodedLiteral => "decoded-literal",
            Kind::ByteArray => "byte-array",
            Kind::MapElement => "map-element",
            Kind::KeySlice => "key-slice",
            Kind::ZeroBuffer => "zero-buffer",
            Kind::PrngOutput => "prng-output",
            Kind::Clock => "clock",
            Kind::Counter => "counter",
            Kind::Unknown => "unknown",
        }
    }
}

/// One classified value: the kind, the literal it carries (for the
/// value gates), and where it is born - the byte offset of the
/// declaration, derivation or entry the weak material sits on, for
/// the birth anchoring.
#[derive(Debug, Clone)]
pub(crate) struct Value {
    pub kind: Kind,
    pub literal: Option<String>,
    /// The length of the material the literal carries.
    pub length: u32,
    /// The byte offset the value is born at, when it is born
    /// somewhere else than the expression itself.
    pub birth: Option<usize>,
    /// The resolved integer, when the value is one.
    pub int: Option<u64>,
}

impl Value {
    pub(crate) fn unknown() -> Self {
        Value {
            kind: Kind::Unknown,
            literal: None,
            length: 0,
            birth: None,
            int: None,
        }
    }
}

/// One declaration of the file: a name bound to a right side, with
/// its span (the birth anchor) and the flags the later passes set.
pub(crate) struct Decl {
    /// The right side's text.
    pub value: String,
    /// The offset of the right side within the assignment's text,
    /// so a finding can anchor on the line the material lives on.
    pub value_offset: usize,
    /// The whole assignment node's span.
    pub span: Range<usize>,
    /// True when the declaration is a mutable binding: a `mut` value
    /// initialized to zeros is a placeholder the code fills on the
    /// next lines, never the value that ships.
    pub mutable: bool,
    /// True when the right side is a non-crypto PRNG constructor:
    /// calls on the name are prng-output.
    pub prng_instance: bool,
    /// The offset of the non-crypto generator call whose output the
    /// name holds (`mrand.Read(buf)`).
    pub prng_filled: Option<usize>,
    /// True when a runtime fill overwrites the declared value with
    /// bytes from a secure or unknown source (`io.ReadFull(rand.Reader,
    /// nonce)`, `RAND_bytes(iv, n)`): the initializer never ships, so
    /// the name carries no static provenance.
    pub secure_filled: bool,
}

/// The declaration registry of one file: every name bound by an
/// assignment, in source order, later declarations shadowing earlier
/// ones for direct reads while the counter chain keeps the history.
pub(crate) struct Registry {
    pub decls: HashMap<String, Vec<Decl>>,
}

impl Registry {
    /// Build the registry from the walk's assignment facts. The name
    /// is the head of the declared identifier: the last word of the
    /// left side's part, before any array suffix, with the type
    /// colon of Rust and Kotlin consumed.
    pub(crate) fn new(facts: &FileFacts) -> Self {
        let mut decls: HashMap<String, Vec<Decl>> = HashMap::new();
        for assign in &facts.assigns {
            // A declaration without an initializer still declares: a
            // later runtime fill gives it its value, and a use must
            // resolve to it, not to an earlier same-named declaration.
            let (left, right) = split_assignment(&assign.text)
                .unwrap_or_else(|| (assign.text.clone(), String::new()));
            let right = right.trim().to_string();
            let value_offset = assign
                .text
                .find(right.as_str())
                .unwrap_or(assign.text.len());
            for name in declared_names(&left) {
                decls.entry(name).or_default().push(Decl {
                    value_offset,
                    value: right.clone(),
                    span: assign.span.clone(),
                    mutable: left.contains("mut"),
                    prng_instance: false,
                    prng_filled: None,
                    secure_filled: false,
                });
            }
        }
        Registry { decls }
    }

    /// The last declaration of a name at or before a byte offset: a
    /// use resolves to the declaration it can see, so two functions
    /// declaring the same name never shadow each other.
    pub(crate) fn get_at(&self, name: &str, offset: usize) -> Option<&Decl> {
        self.decls
            .get(&crate::token::table::fold(name))?
            .iter()
            .rev()
            .find(|decl| decl.span.start <= offset)
    }

    /// The last declaration of a name, whatever the position: for the
    /// passes that read a declaration as a whole (the family gates).
    pub(crate) fn get(&self, name: &str) -> Option<&Decl> {
        self.decls
            .get(&crate::token::table::fold(name))
            .and_then(|decls| decls.last())
    }
}

/// The declared names of an assignment's left side: each part of a
/// comma list, the head identifier before any array suffix, the word
/// before a type colon. `iv[kIvLen]` names `iv`, `block, err :=`
/// names `block` and `err`, `const BOARD_PSK:` names `BOARD_PSK`.
pub(crate) fn declared_names(left: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in split_top_level(left, ',') {
        let part = part.trim();
        let head = part.split(':').next().unwrap_or(part).trim();
        let Some(word) = head.split_whitespace().next_back() else {
            continue;
        };
        let name = word.split(['[', '(', '.']).next().unwrap_or(word);
        let name = name.trim();
        if name.is_empty() || name == "_" {
            continue;
        }
        if !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
        {
            continue;
        }
        let folded = crate::token::table::fold(name);
        if folded.is_empty() {
            continue;
        }
        out.push(folded);
    }
    out
}

/// The provenance classifier of one expression: the file's
/// registry, the table, the alias targets and the key scope of the
/// enclosing context.
pub(crate) struct Classifier<'a> {
    pub registry: &'a Registry,
    pub table: &'a ApiTable,
    /// The ecosystem of the file, for the generator row matching.
    pub ecosystem: &'a str,
    /// The names whose role in the current context is key.
    pub key_scope: HashSet<String>,
    /// The aliases of this file as text replacements: the alias name
    /// to its target, for the callee token sets of nested calls.
    pub aliases: &'a [(String, String)],
}

impl<'a> Classifier<'a> {
    /// Classify an expression text at a byte offset.
    pub(crate) fn classify(&self, raw: &str, offset: usize) -> Value {
        self.classize(raw, offset, 0, &mut HashSet::new())
    }

    fn classize(
        &self,
        raw: &str,
        offset: usize,
        depth: usize,
        visited: &mut HashSet<String>,
    ) -> Value {
        let mut trimmed = raw.trim();
        if trimmed.is_empty() || depth > 3 {
            return Value::unknown();
        }
        // A parenthesized group: unwrap it, and keep the value of
        // the group when a method tail follows
        // (`("\x00" * 8).b`, `(b"\0" * 12)`).
        let mut tail = "";
        if trimmed.starts_with('(')
            && let Some(close) = matching_paren(trimmed) {
                let inner = &trimmed[1..close];
                tail = trimmed[close + 1..].trim();
                trimmed = inner.trim();
                if trimmed.is_empty() {
                    return Value::unknown();
                }
            }
        let value = self.classify_inner(trimmed, offset, depth, visited);
        if value.kind != Kind::Unknown && !tail.is_empty() {
            // A conversion tail (`.b`, `.freeze`, `.to_s`) keeps the
            // kind; a decode tail changes the literal's bytes.
            let tail_tokens = tokenize(tail);
            if tail_tokens.iter().any(|t| {
                matches!(
                    t.as_str(),
                    "b" | "freeze" | "to_s" | "force_encoding" | "dup" | "clone" | "encode"
                )
            }) {
                return value;
            }
            return Value::unknown();
        }
        value
    }

    fn classify_inner(
        &self,
        trimmed: &str,
        offset: usize,
        depth: usize,
        visited: &mut HashSet<String>,
    ) -> Value {
        // A deref or reference operator carries the value through
        // (`*b"material"`, `&key`).
        let trimmed = trimmed.trim_start_matches(['*', '&']);
        // A bare identifier: resolve through the registry, the
        // generator marks first.
        if is_identifier(trimmed) {
            let folded = crate::token::table::fold(trimmed);
            if !visited.insert(folded.clone()) {
                return Value::unknown();
            }
            if let Some(decl) = self.registry.get_at(&folded, offset) {
                if decl.secure_filled {
                    // A runtime fill from a secure or unknown source
                    // overwrites the initializer: the declared value
                    // never ships.
                    return Value::unknown();
                }
                if decl.prng_instance {
                    return Value {
                        kind: Kind::PrngOutput,
                        literal: None,
                        length: 0,
                        birth: Some(decl.span.start),
                        int: None,
                    };
                }
                if let Some(filled) = decl.prng_filled {
                    return Value {
                        kind: Kind::PrngOutput,
                        literal: None,
                        length: 0,
                        birth: Some(filled),
                        int: None,
                    };
                }
                let mut value = self.classize(&decl.value, decl.span.start, depth + 1, visited);
                if value.kind == Kind::Unknown {
                    return Value::unknown();
                }
                value.birth.get_or_insert(decl.span.start);
                return value;
            }
            return Value::unknown();
        }
        // A clock value.
        if crate::token::analyze::is_clock(trimmed) {
            return Value {
                kind: Kind::Clock,
                literal: None,
                length: 0,
                birth: None,
                int: None,
            };
        }
        // A leading literal, with or without a trailing conversion:
        // `"key".getBytes()`, `b"key"`, `"key".b`. Checked before
        // the call branch so a literal head is never read as a
        // callee.
        if let Some((literal, end, bytes)) = leading_literal(trimmed) {
            let tail = trimmed[end..].trim();
            let converted = !tail.is_empty()
                && tail.starts_with('.')
                && tokenize(tail).iter().any(|t| {
                    [
                        "getbytes", "encode", "utf8", "tostring", "b", "encodeutf8",
                        "encode_", "encode",
                    ]
                    .contains(&t.as_str())
                });
            let _ = bytes;
            return Value {
                kind: if converted {
                    Kind::ConvertedLiteral
                } else {
                    Kind::Literal
                },
                literal: Some(literal.clone()),
                length: literal.len() as u32,
                birth: None,
                int: None,
            };
        }
        // An integer literal.
        if let Some(int) = int_literal(trimmed) {
            return Value {
                kind: Kind::Literal,
                literal: Some(trimmed.to_string()),
                length: 0,
                birth: None,
                int: Some(int),
            };
        }
        // A byte-array initializer or a zero repeat: `{0x51, ...}`,
        // `[0u8; 12]`, `"\x00" * 8`, `[]byte{...}`.
        if let Some((length, zero)) = byte_array_of(trimmed) {
            return Value {
                kind: if zero { Kind::ZeroBuffer } else { Kind::ByteArray },
                literal: None,
                length,
                birth: None,
                int: None,
            };
        }
        if is_zero_repeat(trimmed) {
            return Value {
                kind: Kind::ZeroBuffer,
                literal: None,
                length: 0,
                birth: None,
                int: None,
            };
        }
        // A key slice: checked before the generic call branch, so a
        // slice with a call inside its brackets still reads as a
        // slice (`key[:block.BlockSize()]`).
        if let Some(value) = self.key_slice_of(trimmed, offset) {
            return value;
        }
        // A call: an allocation, a decode, a conversion, a
        // generator, a slice or a map selection.
        if let Some(open) = find_open_paren(trimmed) {
            let callee = trimmed[..open].trim();
            let callee_tokens = self.callee_tokens(callee);
            let args = split_args(trimmed[open + 1..].trim_end_matches(')'));
            if self.is_prng_call(&callee_tokens, callee) {
                return Value {
                    kind: Kind::PrngOutput,
                    literal: None,
                    length: 0,
                    birth: None,
                    int: None,
                };
            }
            if self.is_zero_alloc(&callee_tokens, &args, trimmed) {
                return Value {
                    kind: Kind::ZeroBuffer,
                    literal: None,
                    length: 0,
                    birth: None,
                    int: None,
                };
            }
            // A byte-array call: the arguments are the bytes
            // (`byteArrayOf(0x00, ...)`, `bytes([1, 2])`).
            if let Some((length, zero)) = self.byte_array_call(&callee_tokens, &args) {
                return Value {
                    kind: if zero { Kind::ZeroBuffer } else { Kind::ByteArray },
                    literal: None,
                    length,
                    birth: None,
                    int: None,
                };
            }
            if is_decode(&callee_tokens, &args) {
                for (arg, _) in &args {
                    let arg = arg.trim();
                    if let Some((literal, _, _)) = leading_literal(arg) {
                        return Value {
                            kind: Kind::DecodedLiteral,
                            literal: Some(literal.clone()),
                            length: literal.len() as u32,
                            birth: None,
                            int: None,
                        };
                    }
                }
            }
            if is_conversion(&callee_tokens) {
                for (arg, _) in &args {
                    let arg = arg.trim();
                    if let Some((literal, _, _)) = leading_literal(arg) {
                        return Value {
                            kind: Kind::ConvertedLiteral,
                            literal: Some(literal.clone()),
                            length: literal.len() as u32,
                            birth: None,
                            int: None,
                        };
                    }
                }
            }
            if let Some(value) = self.map_element_of(&args, offset) {
                return value;
            }
            // A nested slice call: `X.slice(0, 16)`.
            if let Some(value) = self.key_slice_call(&callee_tokens, &args, offset) {
                return value;
            }
            // Arithmetic over a clock, counter or generator value.
            if self.is_counter(trimmed, offset, depth, visited) {
                return Value {
                    kind: Kind::Counter,
                    literal: None,
                    length: 0,
                    birth: None,
                    int: None,
                };
            }
            return Value::unknown();
        }
        // Arithmetic over a clock, counter or generator value
        // (`now & 0xffff`, `state % HINT`).
        if self.is_counter(trimmed, offset, depth, visited) {
            return Value {
                kind: Kind::Counter,
                literal: None,
                length: 0,
                birth: None,
                int: None,
            };
        }
        Value::unknown()
    }

    /// The tokens of a callee text plus the tokens of any alias
    /// target resolved inside it.
    fn callee_tokens(&self, callee: &str) -> Vec<String> {
        let mut tokens = tokenize(callee);
        for (name, target) in self.aliases {
            if callee.contains(name.as_str()) {
                tokens.extend(tokenize(target));
            }
        }
        tokens
    }

    /// True when the token set names a non-crypto generator of the
    /// file's ecosystem, or the receiver is a registered generator
    /// instance. Multiset: a row of two equal tokens needs the callee
    /// to carry the token twice (`random.random`, not
    /// `random.seed`).
    fn is_prng_call(&self, callee_tokens: &[String], callee: &str) -> bool {
        for row in &self.table.prngs {
            if row.ecosystems.iter().any(|e| e == self.ecosystem)
                && covers(&row.callee, callee_tokens)
            {
                return true;
            }
        }
        // A generator instance's method: the receiver is the callee's
        // first dot segment.
        if let Some((receiver, _)) = callee.split_once(['.', ':']) {
            let receiver = receiver.split("::").next().unwrap_or(receiver);
            if let Some(decl) = self.registry.get(receiver.trim())
                && decl.prng_instance
            {
                return true;
            }
        }
        false
    }

    /// True when the call allocates a zero-filled buffer.
    fn is_zero_alloc(
        &self,
        callee_tokens: &[String],
        args: &[(String, usize)],
        raw: &str,
    ) -> bool {
        let set: HashSet<&str> = callee_tokens.iter().map(|t| t.as_str()).collect();
        // Buffer.alloc(n) and alloc(n, 0): zero-filled by contract;
        // make([]byte, n): zero-initialized by the language; a fill
        // call: zero unless a value says otherwise; zeros(n).
        if set.contains("alloc") || set.contains("make") || set.contains("fill") {
            return true;
        }
        if set.contains("zeros") {
            return true;
        }
        // bytes(n), bytearray(n): the single-argument form sizes a
        // zero-filled buffer. The callee must be exactly the
        // constructor: `secrets.token_bytes(n)` and
        // `RandomNumberGenerator.GetBytes(n)` are secure generators,
        // not zero allocations.
        if callee_tokens.len() == 1
            && (set.contains("bytes") || set.contains("bytearray"))
            && args.len() == 1
        {
            return true;
        }
        // new byte[n]: the allocation without an initializer.
        if raw.trim_start().starts_with("new ")
            && raw.contains('[')
            && raw.contains("byte")
            && !raw.contains('{')
        {
            return true;
        }
        false
    }

    /// A byte-array call whose arguments are the bytes.
    fn byte_array_call(
        &self,
        callee_tokens: &[String],
        args: &[(String, usize)],
    ) -> Option<(u32, bool)> {
        let set: HashSet<&str> = callee_tokens.iter().map(|t| t.as_str()).collect();
        let is_byte_array = (set.contains("byte") && set.contains("array") && set.contains("of"))
            || (set.contains("bytes") && args.len() >= 2);
        if !is_byte_array {
            return None;
        }
        let inner = args
            .iter()
            .map(|(arg, _)| arg.trim())
            .collect::<Vec<_>>()
            .join(", ");
        byte_array_of(&format!("{{{inner}}}"))
    }

    /// The key-slice fact of an indexing expression: the root
    /// identifier is key-shaped or in key scope, and the expression
    /// slices, prefixes or copies it.
    fn key_slice_of(&self, raw: &str, offset: usize) -> Option<Value> {
        if !raw.contains('[') && !raw.contains("slice") && !raw.contains("take") {
            return None;
        }
        let root = raw
            .split(['[', '(', '.'])
            .next()
            .unwrap_or("")
            .trim();
        if root.is_empty() || !is_identifier(root) {
            return None;
        }
        if !self.is_key_name(root) {
            return None;
        }
        Some(Value {
            kind: Kind::KeySlice,
            literal: None,
            length: 0,
            birth: Some(offset),
            int: None,
        })
    }

    /// The key-slice fact of a call: slicing, prefixing or copying a
    /// key-named value (`key.slice(0, 16)`, `Arrays.copyOf(key, 16)`).
    fn key_slice_call(
        &self,
        callee_tokens: &[String],
        args: &[(String, usize)],
        offset: usize,
    ) -> Option<Value> {
        let is_slice_call = ["slice", "take", "head", "copyof", "copy"]
            .iter()
            .any(|m| callee_tokens.iter().any(|t| t == m));
        if !is_slice_call {
            return None;
        }
        for (arg, _) in args {
            let trimmed = arg.trim();
            let root = trimmed
                .split(['[', '(', '.'])
                .next()
                .unwrap_or("")
                .trim();
            if root.is_empty() || !is_identifier(root) {
                continue;
            }
            if self.is_key_name(root) {
                return Some(Value {
                    kind: Kind::KeySlice,
                    literal: None,
                    length: 0,
                    birth: Some(offset),
                    int: None,
                });
            }
        }
        None
    }

    /// The map-element fact of a call: selecting from a literal map
    /// by a constant key (`config["api_key"]`, `CHANNEL_KEYS.beta`).
    fn map_element_of(&self, args: &[(String, usize)], offset: usize) -> Option<Value> {
        for (arg, _) in args {
            let trimmed = arg.trim();
            if !trimmed.contains('[') && !trimmed.contains('.') {
                continue;
            }
            let root = trimmed
                .split(['[', '(', '.'])
                .next()
                .unwrap_or("")
                .trim();
            if root.is_empty() || !is_identifier(root) {
                continue;
            }
            let key = map_key_of(trimmed)?;
            let decl = self.registry.get_at(root, offset)?;
            if !decl.value.trim_start().starts_with(['{', '[']) {
                continue;
            }
            let (literal, entry_offset) = map_entry(&decl.value, &key)?;
            return Some(Value {
                kind: Kind::MapElement,
                literal: Some(literal.clone()),
                length: literal.len() as u32,
                birth: Some(decl.span.start + entry_offset),
                int: None,
            });
        }
        None
    }

    /// True when the name is key-shaped or in the current key scope.
    fn is_key_name(&self, name: &str) -> bool {
        if self.key_scope.contains(&crate::token::table::fold(name)) {
            return true;
        }
        let tokens = tokenize(name);
        ["key", "keys", "kek", "dek", "psk", "preshared", "secret"]
            .iter()
            .any(|k| tokens.iter().any(|t| t == k))
    }

    /// True when the expression is arithmetic over a value that
    /// resolves to a clock, counter or generator output. A
    /// self-referential update (`state = state.wrapping_mul(k)`)
    /// resolves through the declaration history: the last
    /// declaration of the name that does not update itself.
    fn is_counter(&self, raw: &str, offset: usize, depth: usize, visited: &mut HashSet<String>) -> bool {
        let trimmed = raw.trim();
        let has_op = ["+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>"]
            .iter()
            .any(|op| trimmed.contains(op));
        let has_arith_method = [
            "wrapping_mul", "wrapping_add", "wrapping_sub", "saturating_mul",
            "saturating_add", "saturating_sub", "checked_mul", "checked_add",
        ]
        .iter()
        .any(|m| trimmed.contains(m));
        if !has_op && !has_arith_method {
            return false;
        }
        let words: Vec<&str> = trimmed
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .filter(|word| {
                !word.is_empty()
                    && word.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            })
            .collect();
        words.iter().any(|word| {
            if ARITH_METHODS.contains(word) {
                return false;
            }
            self.word_resolves_weakly(word, offset, depth, visited)
        })
    }

    /// True when a word resolves to a clock, counter or generator
    /// value, directly or through its declaration history.
    fn word_resolves_weakly(
        &self,
        word: &str,
        offset: usize,
        depth: usize,
        visited: &mut HashSet<String>,
    ) -> bool {
        if crate::token::analyze::is_clock(word) {
            return true;
        }
        let folded = crate::token::table::fold(word);
        let Some(history) = self.registry.decls.get(&folded) else {
            return false;
        };
        if history.iter().any(|decl| decl.prng_filled.is_some()) {
            return true;
        }
        let _ = offset;
        // The last declaration that does not update the name itself:
        // the update preserves the kind, the origin declares it.
        for decl in history.iter().rev() {
            // A self-referential update (`state = state.wrapping_mul`)
            // preserves the kind: continue to the declaration that
            // gives it. A method-call use (`SystemTime::now()`) is
            // not a self-update of `now`.
            if decl.value.contains(word) && !decl.value.contains(&format!("{word}(")) {
                continue;
            }
            let mut inner = self.classize(&decl.value, decl.span.start, depth + 1, visited);
            if inner.kind == Kind::Unknown {
                // The declaration may itself be a bare identifier
                // aliasing a weak value.
                let alias = decl.value.trim();
                if is_identifier(alias) {
                    inner = self.classize(alias, decl.span.start, depth + 1, visited);
                }
            }
            return matches!(
                inner.kind,
                Kind::Clock | Kind::Counter | Kind::PrngOutput
            );
        }
        false
    }
}

/// True when a required token list is covered by a present one,
/// counting duplicates: a row spelling a token twice needs the
/// present list to carry it twice.
pub(crate) fn covers(required: &[String], present: &[String]) -> bool {
    for token in required {
        let needed = required.iter().filter(|t| *t == token).count();
        let present_count = present.iter().filter(|t| *t == token).count();
        if needed > present_count {
            return false;
        }
    }
    true
}

const ARITH_METHODS: &[&str] = &[
    "wrapping_mul", "wrapping_add", "wrapping_sub", "saturating_mul", "saturating_add",
    "saturating_sub", "checked_mul", "checked_add",
];

/// The offset of the first top-level `(` of an expression, or None.
fn find_open_paren(raw: &str) -> Option<usize> {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    for (index, ch) in raw.char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' | '`' => quote = Some(ch),
            '(' if depth == 0 => return Some(index),
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
    }
    None
}

/// The offset of the `)` closing the leading `(`, or None.
fn matching_paren(raw: &str) -> Option<usize> {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    for (index, ch) in raw.char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' | '`' => quote = Some(ch),
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
    }
    None
}

/// True when the text is a bare identifier (with `$` for PHP).
/// The identifier an argument names, when it is one: reference and
/// mutability decorations (`&mut nonce`, `*out`, `&key`) carry
/// through to the name they decorate.
pub(crate) fn arg_identifier(raw: &str) -> Option<&str> {
    let mut rest = raw.trim();
    while let Some(stripped) = rest
        .strip_prefix('&')
        .or_else(|| rest.strip_prefix('*'))
        .or_else(|| rest.strip_prefix("mut "))
        .or_else(|| rest.strip_prefix("ref "))
    {
        rest = stripped.trim_start();
    }
    if is_identifier(rest) {
        Some(rest)
    } else {
        None
    }
}

pub(crate) fn is_identifier(raw: &str) -> bool {
    !raw.is_empty()
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
        && raw.chars().next().is_some_and(|c| !c.is_ascii_digit())
}

/// An integer literal, decimal or 0x-prefixed, with digit separators
/// and integer-type suffixes.
pub(crate) fn int_literal(raw: &str) -> Option<u64> {
    let raw = raw.trim().trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let raw = raw.replace('_', "");
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok();
    }
    raw.parse::<u64>().ok()
}

/// A leading literal of the text: the content, the end offset and
/// whether it is byte material. Handles the prefix forms of the ten
/// buckets and the escape-carrying bodies.
pub(crate) fn leading_literal(raw: &str) -> Option<(String, usize, bool)> {
    let trimmed = raw.trim_start();
    let mut body = trimmed;
    let mut prefix_bytes = 0usize;
    while body
        .chars()
        .next()
        .is_some_and(|c| "brfuBRFU".contains(c))
        && body
            .chars()
            .nth(1)
            .is_some_and(|c| c == '"' || c == '\'' || c == '`')
    {
        prefix_bytes += 1;
        body = &body[1..];
    }
    let quote = body.chars().next()?;
    if quote != '"' && quote != '\'' && quote != '`' {
        return None;
    }
    let rest = &body[1..];
    let mut escaped = false;
    for (index, ch) in rest.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            _ if ch == quote => {
                let content = &rest[..index];
                let end = trimmed.len() - body.len() + 1 + index + 1;
                return Some((content.to_string(), end, prefix_bytes > 0));
            }
            _ => {}
        }
    }
    None
}

/// A byte-array initializer: `{0x51, ...}`, `[0x11u8; 32]`,
/// `[]byte{...}`, `[b"..."]`. Returns the byte length and whether
/// every byte is zero.
pub(crate) fn byte_array_of(raw: &str) -> Option<(u32, bool)> {
    let trimmed = raw.trim().trim_end_matches(';');
    // A C# `new byte[] { ... }` initializer: the `new <type>` head is
    // syntax, not content.
    let trimmed = if let Some(rest) = trimmed.strip_prefix("new ") {
        let cut = rest.find(['{', '[']).unwrap_or(0);
        &rest[cut..]
    } else {
        trimmed
    };
    // A repeat: `[element; count]`.
    if trimmed.starts_with('[') && trimmed.ends_with(']')
        && let Some((element, count)) = trimmed
            .trim_start_matches('[')
            .trim_end_matches(']')
            .split_once(';')
        {
            let count = count
                .trim()
                .trim_end_matches(|c: char| c.is_ascii_alphabetic())
                .trim();
            if let Some(count) = int_literal(count)
                && let Some(byte) = byte_element(element.trim())
            {
                return Some((count as u32, byte == 0));
            }
        }
    if !trimmed.starts_with(['{', '[']) {
        return None;
    }
    let inner = trimmed
        .trim_start_matches(|c: char| c.is_ascii_alphabetic() || c == '[' || c == ']')
        .trim()
        .trim_start_matches('{')
        .trim_start_matches('[')
        .trim_end_matches(['}', ']']);
    if inner.is_empty() {
        return None;
    }
    let mut length = 0u32;
    let mut zero = true;
    for element in inner.split(',') {
        let element = element.trim();
        if element.is_empty() {
            continue;
        }
        if let Some((literal, _, _)) = leading_literal(element) {
            // A quoted element is byte material only when it is
            // zero-shaped (`'\x00'`, `"0"`, `""`); a quoted word
            // (`["contenttypes.contenttype"]`) is a string list - a
            // label, not bytes.
            if literal
                .trim_start_matches('\\')
                .trim_start_matches(['x', 'u'])
                .trim_start_matches("0x")
                .chars()
                .any(|c| c != '0')
            {
                return None;
            }
            length += literal.len() as u32;
            if literal.chars().any(|c| c != '\0' && c != '0') {
                zero = false;
            }
            continue;
        }
        match byte_element(element) {
            Some(byte) => {
                length += 1;
                zero &= byte == 0;
            }
            None => return None,
        }
    }
    if length == 0 {
        return None;
    }
    Some((length, zero))
}

/// One byte element of an initializer: `0x51`, `51`, `0x11u8`, `0`.
/// The integer-type suffix of a Rust literal (`u8`, `i8`) is part of
/// the element, not of the number: the digit run is the value.
fn byte_element(raw: &str) -> Option<u8> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        let digits: String = hex.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
        return u8::from_str_radix(&digits, 16).ok();
    }
    let digits: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse::<u8>().ok()
}

/// A zero repeat: `"\x00" * 8`, `(b"\0" * 12)`.
fn is_zero_repeat(raw: &str) -> bool {
    if let Some((left, _)) = raw.split_once('*')
        && let Some((literal, _, _)) = leading_literal(left.trim()) {
            return literal.chars().all(|c| matches!(c, '\0' | '0'))
                || literal.contains("\\x00")
                || literal.contains("\\0");
        }
    false
}

/// True when the call converts an encoded literal to bytes: the
/// `getBytes`/`encode` family. The literal survives the conversion,
/// only its encoding changes.
fn is_conversion(callee_tokens: &[String]) -> bool {
    let joined: HashSet<&str> = callee_tokens.iter().map(|t| t.as_str()).collect();
    joined.contains("getbytes")
        || joined.contains("encodeutf8")
        || (joined.contains("encode") && !joined.contains("decode"))
        || (joined.contains("utf8") && joined.contains("get"))
        || (joined.contains("utf8") && joined.contains("bytes"))
}

/// True when the call decodes a base64 or hex literal: the literal's
/// bytes differ from what the code wrote. The encoding may sit in the
/// arguments (`Buffer.from(literal, "hex")`).
fn is_decode(callee_tokens: &[String], args: &[(String, usize)]) -> bool {
    let joined: HashSet<&str> = callee_tokens.iter().map(|t| t.as_str()).collect();
    let arg_encodings: HashSet<String> = args
        .iter()
        .filter_map(|(arg, _)| leading_literal(arg.trim()))
        .filter_map(|(literal, _, _)| {
            let folded = crate::token::table::fold(&literal);
            match folded.as_str() {
                "hex" | "base64" | "base64url" => Some(folded),
                _ => None,
            }
        })
        .collect();
    joined.contains("b64decode")
        || joined.contains("base64decode")
        // .NET Convert.FromBase64String(literal).
        || (joined.contains("from") && joined.contains("base64"))
        || joined.contains("unhexlify")
        || joined.contains("fromhex")
        || joined.contains("hex2bin")
        || joined.contains("unhex")
        || joined.contains("atob")
        || (joined.contains("base64") && joined.contains("decode"))
        || (joined.contains("from")
            && arg_encodings
                .iter()
                .any(|encoding| ["hex", "base64", "base64url"].contains(&encoding.as_str())))
        || (joined.contains("hex") && (joined.contains("decode") || joined.contains("parse")))
}

/// The key a map selection reads: the constant between the brackets
/// or after the dot (`CHANNEL_KEYS.beta`, `config["api_key"]`).
fn map_key_of(raw: &str) -> Option<String> {
    if let Some(open) = raw.find(['[', '.']) {
        let rest = &raw[open..];
        if rest.starts_with('[') {
            let inner = rest.trim_start_matches('[').split(']').next()?;
            if let Some((literal, _, _)) = leading_literal(inner.trim()) {
                return Some(literal);
            }
            if is_identifier(inner.trim()) {
                return Some(inner.trim().to_string());
            }
            return None;
        }
        if let Some(stripped) = rest.strip_prefix('.') {
            let field: String = stripped
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if field.is_empty() {
                return None;
            }
            return Some(field);
        }
    }
    None
}

/// The value literal a map declaration binds to a key, with the
/// offset of the literal within the declaration's text.
fn map_entry(value: &str, key: &str) -> Option<(String, usize)> {
    let folded_key = crate::token::table::fold(key);
    let mut search = 0usize;
    while let Some(position) = value[search..]
        .find(|c: char| c == '"' || c == '\'' || c == '_' || c.is_ascii_alphabetic())
    {
        let absolute = search + position;
        let rest = &value[absolute..];
        let (candidate, consumed) = if rest.starts_with('"') || rest.starts_with('\'') {
            match leading_literal(rest) {
                Some((literal, end, _)) => (literal, end),
                None => {
                    search = absolute + 1;
                    continue;
                }
            }
        } else {
            let word: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if word.is_empty() {
                search = absolute + 1;
                continue;
            }
            (word.clone(), word.len())
        };
        let after = value[absolute + consumed..].trim_start();
        let value_start = if let Some(tail) = after.strip_prefix("=>") {
            tail.len() - tail.trim_start().len() + 2
        } else if let Some(tail) = after.strip_prefix(':') {
            tail.len() - tail.trim_start().len() + 1
        } else {
            search = absolute + consumed;
            continue;
        };
        if crate::token::table::fold(&candidate) == folded_key {
            let value_text = value[absolute + consumed + value_start..].trim_start();
            if let Some((literal, _, _)) = leading_literal(value_text) {
                let offset = absolute
                    + consumed
                    + value_start
                    + (value_text.len() - value_text.trim_start().len());
                return Some((literal, offset));
            }
        }
        search = absolute + consumed;
    }
    None
}

/// Split an argument list on top-level commas, respecting quotes and
/// nesting. Each argument comes with its byte offset within the
/// list.
/// True when an args text is a real argument list. A closing paren
/// at depth zero means the walk captured a chained invocation -
/// `x.CreateEncryptor().TransformFinalBlock(...)` records the
/// callee with the rest of the chain as its "args" - and positional
/// roles must not read positions out of that.
pub(crate) fn args_are_list(args: &str) -> bool {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    for ch in args.chars() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' | '`' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

pub(crate) fn split_args(args: &str) -> Vec<(String, usize)> {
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

/// Split an assignment's text on the first top-level `=`: the left
/// side and the right side.
pub(crate) fn split_assignment(raw: &str) -> Option<(String, String)> {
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

/// Split on a top-level separator.
fn split_top_level(raw: &str, separator: char) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut start = 0usize;
    for (index, ch) in raw.char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' | '`' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            _ if ch == separator && depth == 0 => {
                out.push(&raw[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    out.push(&raw[start..]);
    out
}
