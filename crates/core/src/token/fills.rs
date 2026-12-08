//! Runtime writes into buffers, and what kind of generator a receiver
//! is. A buffer a random fill (or a read, or a copy of runtime data)
//! writes before its use never ships the value its declaration shows,
//! so it is not a constant IV. Shared by the engine's weak-IV rules,
//! the token layer and the sink layer.
//!
//! The recognition is by API name, per the documented signatures of
//! each platform's fill calls: which argument is the destination.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use super::analyze::is_clock;
use super::walk::{FileFacts, line_index, line_starts, tokenize};

/// What a receiver of a seeding or filling call is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Generator {
    /// A cryptographic or system generator.
    Secure,
    /// A non-cryptographic generator.
    Weak,
    /// Anything else.
    Unknown,
}

/// Most declarations or writes of one name a file is followed for:
/// beyond it (generated or minified code) nothing is neutralized, so
/// the cost stays linear and the findings stand.
const MAX_PER_NAME: usize = 64;

/// One declaration or assignment of a name, with the start of the
/// innermost function holding it.
struct Declared {
    span: Range<usize>,
    scope: Option<usize>,
    value: String,
}

/// One call as its own invocation: the last argument list of the
/// node's text, so a chain (`new SecureRandom().nextBytes(buf)`) reads
/// as its final method with the whole chain before it as receiver.
pub(crate) struct Invocation<'a> {
    pub(crate) callee: &'a str,
    pub(crate) args: &'a str,
    offset: usize,
}

/// What a name used at some offset is bound to.
pub(crate) enum Binding<'a> {
    /// The declaration the use sees.
    Value(&'a str),
    /// A parameter of an enclosing function.
    Parameter,
    /// No declaration the use is known to see.
    Unseen,
}

/// The writes of one file.
pub(crate) struct Fills {
    /// Where each buffer name is written, in file order.
    sites: HashMap<String, Vec<usize>>,
    declared: HashMap<String, Vec<Declared>>,
    scopes: Vec<(Range<usize>, Vec<String>)>,
    /// Where each name is an argument of a call that is no write: a
    /// buffer consumed before its fill still ships its initializer.
    consumed: HashMap<String, Vec<usize>>,
    /// Where each receiver produces output, in file order.
    outputs: HashMap<String, Vec<usize>>,
    /// The declarations a write neutralizes: (line, name).
    neutralized: HashSet<(usize, String)>,
    /// Names typed `SecureRandom` without an initializer.
    secure_typed: HashSet<String>,
    /// The names `math/rand` is imported under.
    math_rand: HashSet<String>,
}

impl Fills {
    pub(crate) fn new(facts: &FileFacts, text: &str) -> Self {
        let mut fills = Fills {
            sites: HashMap::new(),
            declared: HashMap::new(),
            scopes: facts
                .functions
                .iter()
                .map(|f| (f.span.clone(), f.params.clone()))
                .collect(),
            consumed: HashMap::new(),
            outputs: HashMap::new(),
            neutralized: HashSet::new(),
            secure_typed: secure_typed(text),
            math_rand: math_rand_names(text),
        };
        for assign in &facts.assigns {
            let Some((left, right)) = split_declaration(&assign.text) else {
                continue;
            };
            let name = declared_name(left);
            if name.is_empty() {
                continue;
            }
            let entry = Declared {
                span: assign.span.clone(),
                scope: fills.scope_of(assign.span.start),
                value: right.trim().trim_end_matches(';').to_string(),
            };
            fills
                .declared
                .entry(name.to_string())
                .or_default()
                .push(entry);
        }
        for call in &facts.calls {
            let Some(raw) = text.get(call.span.clone()) else {
                continue;
            };
            let Some(invocation) = invocation(raw, call.span.start) else {
                continue;
            };
            let method = last_segment(invocation.callee);
            if method.starts_with("next") || method == "generateseed" {
                let receiver = last_word(receiver_of(invocation.callee));
                if !receiver.is_empty() {
                    fills
                        .outputs
                        .entry(receiver.to_string())
                        .or_default()
                        .push(invocation.offset);
                }
            }
            let args = top_level_args(invocation.args);
            if args.iter().all(|arg| buffer_name(arg).is_none()) {
                continue;
            }
            match fills.written(&invocation, &args) {
                Some(position) => {
                    if let Some(name) = args.get(position).and_then(|arg| buffer_name(arg)) {
                        fills
                            .sites
                            .entry(name.to_string())
                            .or_default()
                            .push(invocation.offset);
                    }
                }
                None => {
                    // A length read or a constant overwrite consumes
                    // nothing.
                    if !matches!(method.as_str(), "len" | "sizeof" | "memset" | "fill") {
                        for name in args.iter().filter_map(|arg| buffer_name(arg)) {
                            fills
                                .consumed
                                .entry(name.to_string())
                                .or_default()
                                .push(invocation.offset);
                        }
                    }
                }
            }
        }
        for offsets in fills.sites.values_mut().chain(fills.consumed.values_mut()) {
            offsets.sort_unstable();
        }
        let starts = line_starts(text);
        let mut neutralized = HashSet::new();
        for name in fills.sites.keys() {
            for d in fills.declarations(name) {
                if fills.neutralizing_site(name, d).is_some() {
                    neutralized.insert((line_index(&starts, d.span.start), name.clone()));
                }
            }
        }
        fills.neutralized = neutralized;
        fills
    }

    /// The (name, offset) of every write, for the sink layer.
    #[cfg_attr(not(feature = "sink"), allow(dead_code))]
    pub(crate) fn sites(&self) -> impl Iterator<Item = (&str, usize)> {
        self.sites
            .iter()
            .flat_map(|(name, offsets)| offsets.iter().map(move |at| (name.as_str(), *at)))
    }

    /// True when the declaration or assignment starting at `offset`
    /// binds a name that a later write overwrites before any use.
    pub(crate) fn overwrites_declaration(&self, left: &str, offset: usize) -> bool {
        let name = declared_name(left);
        self.declarations(name)
            .iter()
            .filter(|d| d.span.start == offset)
            .any(|d| self.neutralizing_site(name, d).is_some())
    }

    /// True when the argument `arg`, used at `offset`, is a buffer a
    /// write filled before this use.
    pub(crate) fn filled_before(&self, arg: &str, offset: usize) -> bool {
        let Some(name) = buffer_name(arg) else {
            return false;
        };
        let scope = self.scope_of(offset);
        match self.declaration_at(name, offset) {
            Some(d) => self
                .neutralizing_site(name, d)
                .is_some_and(|site| site < offset || self.scope_of(site) != scope),
            // A parameter or an undeclared name: a write in the same
            // function, before the use.
            None => self
                .writes(name)
                .iter()
                .any(|&at| at < offset && self.scope_of(at) == scope),
        }
    }

    /// True when a line match quoting `excerpt` on `line` (0-based)
    /// names a declaration a write neutralizes.
    pub(crate) fn overwrites_on_line(&self, line: usize, excerpt: &str) -> bool {
        excerpt
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .any(|word| self.neutralized.contains(&(line, word.to_string())))
    }

    /// What the receiver of a call at `offset` is, from its own text
    /// and from the declaration of its name.
    pub(crate) fn generator(&self, receiver: &str, offset: usize) -> Generator {
        let receiver = receiver.trim();
        if receiver.is_empty() {
            return Generator::Unknown;
        }
        let direct = classify(receiver);
        if direct != Generator::Unknown {
            return direct;
        }
        let name = last_word(receiver);
        if name.is_empty() {
            return Generator::Unknown;
        }
        if let Some(d) = self.declaration_at(name, offset) {
            let class = classify(&d.value);
            if class != Generator::Unknown {
                return class;
            }
        }
        // A typed parameter or field without an initializer.
        if self.secure_typed.contains(name) {
            return Generator::Secure;
        }
        Generator::Unknown
    }

    /// What `name` is bound to for a use at `offset`.
    pub(crate) fn binding(&self, name: &str, offset: usize) -> Binding<'_> {
        if let Some(d) = self.declaration_at(name, offset) {
            return Binding::Value(&d.value);
        }
        let parameter = self
            .scopes
            .iter()
            .any(|(span, params)| span.contains(&offset) && params.iter().any(|p| p == name));
        if parameter {
            Binding::Parameter
        } else {
            Binding::Unseen
        }
    }

    /// True when the call text `raw` at `offset` seeds, with a value
    /// fixed in the code or read from the clock, a `SHA1PRNG`
    /// instance that has produced nothing yet. The SUN implementation
    /// then takes that seed as its whole seed, so the output repeats;
    /// every other `SecureRandom` only mixes a seed in.
    pub(crate) fn fixes_a_sha1prng(&self, raw: &str, offset: usize) -> bool {
        if !raw.contains("setSeed") {
            return false;
        }
        let Some(call) = invocation(raw, offset) else {
            return false;
        };
        let args = top_level_args(call.args);
        last_segment(call.callee) == "setseed"
            && args.len() == 1
            && self.unused_sha1prng(receiver_of(call.callee), offset)
            && self.constant_seed(args[0], offset, 0)
    }

    /// True when the receiver at `offset` is a `SHA1PRNG` instance
    /// with no output between its creation and this point.
    pub(crate) fn unused_sha1prng(&self, receiver: &str, offset: usize) -> bool {
        if is_sha1prng(receiver) {
            return true;
        }
        let name = last_word(receiver);
        let Some(d) = self.declaration_at(name, offset) else {
            return false;
        };
        if !is_sha1prng(&d.value) {
            return false;
        }
        let scope = self.scope_of(offset);
        let outputs = self.outputs.get(name).map_or(&[][..], Vec::as_slice);
        let from = outputs.partition_point(|&at| at < d.span.end);
        !outputs[from..]
            .iter()
            .take_while(|&&at| at < offset)
            .take(MAX_PER_NAME)
            .any(|&at| self.scope_of(at) == scope)
    }

    /// True when a seed argument is fixed in the code or read from
    /// the clock, directly or through one name.
    fn constant_seed(&self, arg: &str, offset: usize, depth: usize) -> bool {
        let arg = arg.trim().trim_end_matches(';').trim();
        if is_integer(arg) || is_clock(arg) || is_literal_bytes(arg) {
            return true;
        }
        let name = arg.strip_prefix("this.").unwrap_or(arg);
        let plain = !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_');
        if depth > 0 || !plain || self.filled_before(name, offset) {
            return false;
        }
        match self.binding(name, offset) {
            Binding::Value(value) => self.constant_seed(value, offset, depth + 1),
            _ => false,
        }
    }

    /// The destination argument of a writing invocation.
    fn written(&self, call: &Invocation<'_>, args: &[&str]) -> Option<usize> {
        let method = last_segment(call.callee);
        let receiver = receiver_of(call.callee);
        let receiver_tokens = tokenize(receiver);
        let has = |words: &[&str]| receiver_tokens.iter().any(|t| words.contains(&t.as_str()));
        let random_receiver = || {
            has(&[
                "random",
                "rng",
                "rand",
                "getrandom",
                "reader",
                "srng",
                "csprng",
            ]) || self.generator(receiver, call.offset) == Generator::Secure
        };
        // A non-cryptographic generator's output is no random fill:
        // the buffer stays predictable and the finding stands.
        let weak = || {
            self.generator(receiver, call.offset) == Generator::Weak
                || self.math_rand.contains(receiver.trim())
        };
        let position = match method.as_str() {
            "nextbytes" | "fillbytes" | "tryfillbytes" if !weak() => 0,
            "getbytes" | "getnonzerobytes" if random_receiver() && !weak() => 0,
            "fill" | "tryfill" if random_receiver() && !weak() => 0,
            "randomfill" | "randomfillsync" | "getrandomvalues" => 0,
            "randbytes" | "randprivbytes" | "randombytes" | "randombytesbuf" | "getrandom"
            | "arc4randombuf" => 0,
            "bcryptgenrandom" | "mbedtlsctrdrbgrandom" | "mbedtlshmacdrbgrandom" => 1,
            "cryptgenrandom" | "secrandomcopybytes" => 2,
            "read" | "readfully" | "readexact" | "readinto" | "readbytes" if !weak() => 0,
            "readfull" | "readatleast" => 1,
            "putuint16" | "putuint32" | "putuint64" | "putuvarint" | "putvarint" => 0,
            // A copy writes runtime data only when its source is not
            // itself a constant.
            "arraycopy" | "blockcopy" => return self.copy(args, 0, 2, call.offset),
            "copy" if receiver.ends_with("Array") => {
                return self.copy(args, 0, 1, call.offset);
            }
            "copy" if receiver.is_empty() => return self.copy(args, 1, 0, call.offset),
            "memcpy" | "memmove" => return self.copy(args, 1, 0, call.offset),
            _ => return None,
        };
        Some(position)
    }

    fn copy(&self, args: &[&str], source: usize, target: usize, offset: usize) -> Option<usize> {
        let from = args.get(source)?.trim();
        let constant = |value: &str| {
            let value = value.trim();
            value.starts_with(['"', '\'', '{', '['])
                || value.starts_with("b\"")
                || value.contains("new byte[] {")
                || value.contains("byte{")
        };
        if constant(from) {
            return None;
        }
        if let Some(name) = buffer_name(from)
            && self
                .declaration_at(name, offset)
                .is_some_and(|d| constant(&d.value))
        {
            return None;
        }
        Some(target)
    }

    /// The declarations of a name, none past the per-name bound.
    fn declarations(&self, name: &str) -> &[Declared] {
        self.declared
            .get(name)
            .filter(|list| list.len() <= MAX_PER_NAME)
            .map_or(&[], Vec::as_slice)
    }

    /// The writes of a name, none past the per-name bound.
    fn writes(&self, name: &str) -> &[usize] {
        self.sites
            .get(name)
            .filter(|list| list.len() <= MAX_PER_NAME)
            .map_or(&[], Vec::as_slice)
    }

    /// The first write that overwrites a declaration's value: later in
    /// the file, seeing this declaration, with no use of the name
    /// between the two in the writing function.
    fn neutralizing_site(&self, name: &str, d: &Declared) -> Option<usize> {
        let consumed = self.consumed.get(name).map_or(&[][..], Vec::as_slice);
        self.writes(name).iter().copied().find(|&site| {
            if site < d.span.end {
                return false;
            }
            // A declaration statement and its declarator are two
            // facts of one binding: any overlap is the same one.
            if self
                .declaration_at(name, site)
                .is_none_or(|seen| seen.span.start >= d.span.end || d.span.start >= seen.span.end)
            {
                return false;
            }
            let scope = self.scope_of(site);
            let from = consumed.partition_point(|&at| at < d.span.end);
            !consumed[from..]
                .iter()
                .take_while(|&&at| at < site)
                .any(|&at| self.scope_of(at) == scope)
        })
    }

    /// The declaration of `name` a use at `offset` sees: the nearest
    /// earlier one of the innermost enclosing scope that has one, a
    /// parameter shadowing everything outside its function.
    fn declaration_at(&self, name: &str, offset: usize) -> Option<&Declared> {
        let declared = self.declarations(name);
        if declared.is_empty() {
            return None;
        }
        let mut enclosing: Vec<&(Range<usize>, Vec<String>)> = self
            .scopes
            .iter()
            .filter(|(span, _)| span.contains(&offset))
            .collect();
        enclosing.sort_by_key(|(span, _)| span.end - span.start);
        for (span, params) in enclosing {
            let found = declared
                .iter()
                .filter(|d| d.span.start <= offset && d.scope == Some(span.start))
                .max_by_key(|d| d.span.start);
            if found.is_some() {
                return found;
            }
            if params.iter().any(|p| p == name) {
                return None;
            }
        }
        // File or class level: visible from every function.
        declared
            .iter()
            .filter(|d| d.scope.is_none())
            .max_by_key(|d| (d.span.start <= offset, d.span.start))
    }

    /// The start of the innermost function holding `offset`.
    fn scope_of(&self, offset: usize) -> Option<usize> {
        self.scopes
            .iter()
            .filter(|(span, _)| span.contains(&offset))
            .min_by_key(|(span, _)| span.end - span.start)
            .map(|(span, _)| span.start)
    }
}

/// True when the expression is `SecureRandom.getInstance("SHA1PRNG")`,
/// with no provider or the `SUN` one.
fn is_sha1prng(code: &str) -> bool {
    let code = code.trim().trim_end_matches(';').trim_end();
    if !code.contains("SecureRandom") || !code.ends_with(')') {
        return false;
    }
    let Some(call) = invocation(code, 0) else {
        return false;
    };
    let head: String = call.callee.split_whitespace().collect();
    if !head.ends_with("SecureRandom.getInstance") {
        return false;
    }
    let args = top_level_args(call.args);
    let named = |arg: &&str, name: &str| arg.trim_matches('"').eq_ignore_ascii_case(name);
    args.first().is_some_and(|a| named(a, "SHA1PRNG"))
        && (args.len() == 1 || (args.len() == 2 && named(&args[1], "SUN")))
}

/// An integer literal, signed, with an optional `L` suffix.
fn is_integer(raw: &str) -> bool {
    let raw = raw.trim().trim_start_matches('-').replace('_', "");
    let raw = raw.strip_suffix(['L', 'l']).unwrap_or(&raw);
    match raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        Some(hex) => !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit()),
        None => !raw.is_empty() && raw.chars().all(|c| c.is_ascii_digit()),
    }
}

/// Bytes written out in the code: a string literal, alone or turned
/// into bytes, or an array of literal elements.
fn is_literal_bytes(raw: &str) -> bool {
    if let Some(body) = raw.strip_prefix('"') {
        let Some(close) = body.find('"') else {
            return false;
        };
        let (content, rest) = (&body[..close], body[close + 1..].trim());
        let converted = [".getBytes(", ".toByteArray(", ".encodeToByteArray("]
            .iter()
            .any(|suffix| rest.starts_with(suffix))
            && rest.ends_with(')')
            && !rest.contains('+');
        return !content.contains('$') && (rest.is_empty() || converted);
    }
    let elements = if let Some(inner) = raw.strip_prefix("byteArrayOf(") {
        inner.strip_suffix(')')
    } else if raw.starts_with('{') || raw.starts_with("new byte[]") {
        raw.split_once('{')
            .and_then(|(_, inner)| inner.strip_suffix('}'))
    } else {
        None
    };
    elements.is_some_and(|list| {
        let elements = top_level_args(list);
        !elements.is_empty()
            && elements.iter().all(|element| {
                let element = element.trim_start_matches("(byte)").trim();
                let element = element.strip_suffix(".toByte()").unwrap_or(element);
                is_integer(element) || element.starts_with('\'')
            })
    })
}

/// The generator class a piece of code spells.
fn classify(code: &str) -> Generator {
    // The callee side only: arguments do not name the generator.
    let tokens = tokenize(code.split(['"', '\'']).next().unwrap_or(""));
    let joined = tokens.join("");
    if tokens
        .iter()
        .any(|t| matches!(t.as_str(), "secure" | "secrets" | "crypto" | "csprng"))
        || [
            "systemrandom",
            "osrng",
            "randomnumbergenerator",
            "rngcryptoserviceprovider",
            "getinstancestrong",
        ]
        .iter()
        .any(|name| joined.contains(name))
    {
        return Generator::Secure;
    }
    let code = code.trim();
    let constructed = code.contains('(') || code.starts_with("new ");
    let head = tokenize(code.split('(').next().unwrap_or(""));
    let weak = (constructed && head.last().is_some_and(|last| last == "random"))
        // The static non-cryptographic generators.
        || code == "Random"
        || [
            "threadlocalrandom",
            "randomshared",
            "randomdefault",
            "mt19937",
            "randnewsource",
        ]
        .iter()
        .any(|name| joined.contains(name));
    if weak {
        Generator::Weak
    } else {
        Generator::Unknown
    }
}

/// The names typed `SecureRandom`: `SecureRandom rng`,
/// `rng: SecureRandom`.
fn secure_typed(text: &str) -> HashSet<String> {
    let mut names = HashSet::new();
    for (at, matched) in text.match_indices("SecureRandom") {
        let after = text[at + matched.len()..].trim_start_matches([' ', '\t', '?']);
        let name: String = after
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty() {
            names.insert(name);
        }
        let before = text[..at].trim_end_matches([' ', '\t']);
        if let Some(head) = before.strip_suffix(':') {
            let name = last_word(head);
            if !name.is_empty() {
                names.insert(name.to_string());
            }
        }
    }
    names
}

/// The names a Go file imports `math/rand` under.
fn math_rand_names(text: &str) -> HashSet<String> {
    let mut names = HashSet::new();
    if !text.contains("\"math/rand") {
        return names;
    }
    for line in text.lines() {
        let line = line.trim().trim_start_matches("import ").trim();
        if let Some((alias, path)) = line.split_once('"')
            && path.starts_with("math/rand")
        {
            let alias = alias.trim();
            names.insert(if alias.is_empty() { "rand" } else { alias }.to_string());
        }
    }
    names
}

/// Split a declaration on its first top-level `=`.
fn split_declaration(raw: &str) -> Option<(&str, &str)> {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut previous = ' ';
    let mut chars = raw.char_indices().peekable();
    while let Some((index, ch)) = chars.next() {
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
            '=' if depth == 0 => {
                let next = chars.peek().map(|(_, c)| *c).unwrap_or(' ');
                if next != '=' && !"=<>!+-*/%&|.".contains(previous) {
                    return Some((&raw[..index], &raw[index + 1..]));
                }
            }
            _ => {}
        }
        previous = ch;
    }
    None
}

/// The name a declaration's left side binds: `byte[] iv`,
/// `val iv: ByteArray`, `iv :`, `unsigned char iv[16]`, `this.iv`.
fn declared_name(left: &str) -> &str {
    let mut head = left.trim();
    // A type annotation or Go's `:=`.
    if let Some(colon) = head.find(':')
        && !head[colon..].starts_with("::")
    {
        head = head[..colon].trim_end();
    }
    while head.ends_with(']') {
        match head.rfind('[') {
            Some(open) => head = head[..open].trim_end(),
            None => break,
        }
    }
    last_word(head)
}

/// The last identifier of an expression.
fn last_word(raw: &str) -> &str {
    raw.trim_end()
        .rsplit(|c: char| !(c.is_alphanumeric() || c == '_'))
        .next()
        .unwrap_or("")
}

/// The buffer an argument passes: a name, through reference
/// decorations, indexing and `this.`/`self.`/`@`.
fn buffer_name(arg: &str) -> Option<&str> {
    let mut rest = arg.trim();
    while let Some(stripped) = ["&", "*", "mut ", "ref ", "out ", "this.", "self.", "@"]
        .iter()
        .find_map(|prefix| rest.strip_prefix(prefix))
    {
        rest = stripped.trim_start();
    }
    let end = rest
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    let (name, tail) = rest.split_at(end);
    let starts_a_name = name
        .chars()
        .next()
        .is_some_and(|c| c.is_alphabetic() || c == '_');
    let tail = tail.trim_start();
    (starts_a_name && (tail.is_empty() || tail.starts_with('[') || tail.starts_with(".as_mut")))
        .then_some(name)
}

/// The method name of a callee, folded: lowercase, no underscores.
fn last_segment(callee: &str) -> String {
    last_word(callee).replace('_', "").to_ascii_lowercase()
}

/// The text before a callee's method name.
pub(crate) fn receiver_of(callee: &str) -> &str {
    let callee = callee.trim_end();
    let head = &callee[..callee.len() - last_word(callee).len()];
    let head = head.trim_end().trim_end_matches(['.', ':', '>', '-', '?']);
    head.strip_suffix("new").map_or(head, |rest| {
        if rest.is_empty() || rest.ends_with(char::is_whitespace) {
            rest.trim_end()
        } else {
            head
        }
    })
}

/// The final invocation of a call node's text.
pub(crate) fn invocation(raw: &str, start: usize) -> Option<Invocation<'_>> {
    let mut open: Vec<usize> = Vec::new();
    let mut last: Option<(usize, usize)> = None;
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
            '(' => open.push(index),
            ')' => {
                if let Some(at) = open.pop()
                    && open.is_empty()
                {
                    last = Some((at, index));
                }
            }
            _ => {}
        }
    }
    let (from, to) = last?;
    Some(Invocation {
        callee: raw[..from].trim_end(),
        args: &raw[from + 1..to],
        offset: start,
    })
}

/// An argument list split on its top-level commas.
pub(crate) fn top_level_args(args: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut from = 0usize;
    for (index, ch) in args.char_indices() {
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
            ',' if depth == 0 => {
                out.push(args[from..index].trim());
                from = index + 1;
            }
            _ => {}
        }
    }
    if !args[from..].trim().is_empty() {
        out.push(args[from..].trim());
    }
    out
}
