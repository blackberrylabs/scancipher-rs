//! The literal scrubber of the evidence excerpts, independent of
//! every feature: no `Evidence::Pattern` excerpt of a scanned file
//! carries the content of a string, byte or char literal, except a
//! literal that spells an algorithm, a mode, a padding, a curve or a
//! transformation.
//!
//! Why a spelling list and not the match span: a rule match or a
//! call span routinely covers the key beside the algorithm name
//! (`createCipheriv("aes-128-cbc", "<key>", iv)`), so a span cannot
//! say which literal the finding is about. [`is_spelling`] can: it
//! accepts the aliases of the sourced reference
//! (`data/algorithms.toml`), a short list of API names, and
//! well-formed transformation strings over a closed vocabulary
//! (separated parts, or glued the way real names glue: `HmacSHA1`,
//! `SHA256withRSA`, `AES256GCM`), and nothing else. Everything it does
//! not recognize is replaced, so an unknown spelling costs context. The
//! limit of the method: a secret that is itself a real algorithm name
//! (a password `salsa20`) cannot be told apart and stays visible.
//!
//! Where the literals are comes from a small lexer, not from the
//! excerpt alone: an excerpt may start or end inside a literal. The
//! excerpt is located back in the file and read against the lexing
//! of the whole file and of its own line; the union of both is
//! redacted. An excerpt that is not file text (a flattened
//! initializer or getter) is lexed on its own.

use std::collections::HashSet;
use std::ops::Range;
use std::sync::OnceLock;

use regex::Regex;

use crate::models::{CryptoItem, Evidence, Location};

/// What replaces the content of a literal in an excerpt.
pub const LITERAL_PLACEHOLDER: &str = "<literal>";

/// How far from a finding its excerpt is searched for, in bytes.
const WINDOW: usize = 16 * 1024;
/// Longest line re-lexed on its own: beyond it (minified code) the
/// whole-file lexing alone decides, to keep the cost linear.
const MAX_LINE_RELEX: usize = 64 * 1024;
/// Deepest nesting of interpolated strings followed; beyond it the
/// rest of the text counts as literal content.
const MAX_NESTING: u32 = 32;

/// Scrub every pattern excerpt of one file's items.
pub(crate) fn scrub_literals(items: &mut [CryptoItem], text: &str, language: &str) {
    if !items
        .iter()
        .any(|item| matches!(item.evidence, Some(Evidence::Pattern { .. })))
    {
        return;
    }
    let file = hidden_ranges(text, language);
    // Newlines become spaces, byte for byte: a flattened excerpt
    // (a multi-line call) is still found, and offsets still agree.
    let flat = flatten(text);
    let starts: Vec<usize> = std::iter::once(0)
        .chain(text.match_indices('\n').map(|(at, _)| at + 1))
        .collect();
    for item in items {
        let Location::Code { line, column, .. } = &item.location else {
            continue;
        };
        let (line, column) = (*line, *column);
        let Some(Evidence::Pattern { excerpt }) = &mut item.evidence else {
            continue;
        };
        if excerpt.is_empty() {
            continue;
        }
        let line_start = starts
            .get((line as usize).saturating_sub(1))
            .copied()
            .unwrap_or(0);
        let anchor = floor_boundary(&flat, line_start + (column as usize).saturating_sub(1));
        let mut hidden = Vec::new();
        let found = occurrences(&flat, &flatten(excerpt), anchor, &starts, line_start);
        for &at in &found {
            let span = at..at + excerpt.len();
            clip(&file, &span, excerpt, &mut hidden);
            let from = text[..at].rfind('\n').map_or(0, |newline| newline + 1);
            let to = text[span.end..]
                .find('\n')
                .map_or(text.len(), |newline| span.end + newline);
            if to - from <= MAX_LINE_RELEX {
                let local: Vec<Range<usize>> = hidden_ranges(&text[from..to], language)
                    .into_iter()
                    .map(|range| range.start + from..range.end + from)
                    .collect();
                clip(&local, &span, excerpt, &mut hidden);
            }
        }
        if found.is_empty() {
            let own = hidden_ranges(excerpt, language);
            clip(&own, &(0..excerpt.len()), excerpt, &mut hidden);
        }
        *excerpt = mask_number_lists(&replace_ranges(excerpt, hidden));
    }
}

fn flatten(text: &str) -> String {
    text.replace(['\n', '\r'], " ")
}

fn floor_boundary(text: &str, at: usize) -> usize {
    let mut at = at.min(text.len());
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// The occurrences of the excerpt nearest to the finding's line: a
/// truncated call can end above the line its finding anchors on.
fn occurrences(
    flat: &str,
    needle: &str,
    anchor: usize,
    starts: &[usize],
    line_start: usize,
) -> Vec<usize> {
    let from = floor_boundary(flat, anchor.saturating_sub(WINDOW));
    let to = floor_boundary(flat, anchor + needle.len() + WINDOW);
    let line_end = starts
        .get(starts.partition_point(|start| *start <= line_start))
        .copied()
        .unwrap_or(flat.len());
    let distance = |at: usize| {
        if at + needle.len() < line_start {
            line_start - (at + needle.len())
        } else {
            at.saturating_sub(line_end)
        }
    };
    let all: Vec<usize> = flat[from..to]
        .match_indices(needle)
        .map(|(at, _)| at + from)
        .collect();
    let Some(nearest) = all.iter().map(|at| distance(*at)).min() else {
        return Vec::new();
    };
    all.into_iter()
        .filter(|at| distance(*at) == nearest)
        .collect()
}

/// Add the parts of `ranges` visible in the excerpt placed at `span`,
/// in excerpt offsets.
fn clip(ranges: &[Range<usize>], span: &Range<usize>, excerpt: &str, out: &mut Vec<Range<usize>>) {
    let first = ranges.partition_point(|range| range.end <= span.start);
    for range in ranges[first..]
        .iter()
        .take_while(|range| range.start < span.end)
    {
        let start = range.start.max(span.start) - span.start;
        let end = range.end.min(span.end) - span.start;
        // An excerpt lying wholly inside a literal and spelling an
        // algorithm is the matched token itself.
        if start == 0 && end == excerpt.len() && is_spelling(excerpt) {
            continue;
        }
        if start < end {
            out.push(start..end);
        }
    }
}

fn replace_ranges(excerpt: &str, mut ranges: Vec<Range<usize>>) -> String {
    ranges.sort_unstable_by_key(|range| (range.start, range.end));
    let mut merged: Vec<Range<usize>> = Vec::new();
    for range in ranges {
        match merged.last_mut() {
            Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
            _ => merged.push(range),
        }
    }
    let mut out = String::new();
    let mut done = 0;
    for range in merged {
        // The lexer cuts at ASCII delimiters only; a bound that is
        // not a char boundary widens rather than panics.
        let start = floor_boundary(excerpt, range.start).max(done);
        let mut end = range.end.min(excerpt.len());
        while !excerpt.is_char_boundary(end) {
            end += 1;
        }
        out.push_str(&excerpt[done..start]);
        out.push_str(LITERAL_PLACEHOLDER);
        done = end.max(start);
    }
    out.push_str(&excerpt[done..]);
    out
}

/// A key written as a list of numbers (`[]byte{0x2b, 0x7e, ...}`) is
/// a byte literal too: four or more in a row are replaced.
fn mask_number_lists(excerpt: &str) -> String {
    static LIST: OnceLock<Regex> = OnceLock::new();
    let list = LIST.get_or_init(|| {
        let number =
            r"(?:\((?:byte|char)\)\s*)?-?\b(?:0[xX][0-9a-fA-F_]+|0[bB][01_]+|\d+)(?:[uU]8|[uU])?\b";
        Regex::new(&format!(r"{number}(?:\s*,\s*{number}){{3,}}(?:\s*,)?"))
            .expect("the number list pattern compiles")
    });
    list.replace_all(excerpt, LITERAL_PLACEHOLDER).into_owned()
}

/// The byte ranges of `text` an excerpt must not show: the contents
/// of the literals that spell no algorithm, and what follows a quote
/// inside a comment. Sorted and disjoint.
fn hidden_ranges(text: &str, language: &str) -> Vec<Range<usize>> {
    let mut lexer = Lexer {
        text: text.as_bytes(),
        source: text,
        language,
        out: Vec::new(),
    };
    lexer.code(0, false, 0);
    lexer.out
}

struct Lexer<'a> {
    text: &'a [u8],
    source: &'a str,
    language: &'a str,
    out: Vec<Range<usize>>,
}

/// How one quoted literal ends.
#[derive(Clone, Copy)]
struct Quoting {
    quote: u8,
    /// Number of closing quotes (3 for a triple-quoted string).
    count: usize,
    escapes: bool,
    /// C# verbatim: a doubled quote is a quote.
    doubled: bool,
    multiline: bool,
    /// The opener of an interpolation, empty when there is none.
    interpolation: &'static str,
}

impl Lexer<'_> {
    fn at(&self, at: usize) -> u8 {
        self.text.get(at).copied().unwrap_or(0)
    }

    fn starts(&self, at: usize, prefix: &str) -> bool {
        self.text
            .get(at..)
            .is_some_and(|rest| rest.starts_with(prefix.as_bytes()))
    }

    fn find(&self, from: usize, needle: &str) -> Option<usize> {
        self.source
            .get(from..)
            .and_then(|rest| rest.find(needle))
            .map(|at| at + from)
    }

    fn is(&self, languages: &[&str]) -> bool {
        languages.contains(&self.language)
    }

    /// Record a literal's content unless it spells an algorithm.
    fn literal(&mut self, start: usize, end: usize) {
        let end = end.min(self.text.len());
        if start < end && !self.source.get(start..end).is_some_and(is_spelling) {
            self.out.push(start..end);
        }
    }

    /// A comment from `from` to `end`: after its first quote, hide it,
    /// it may hold a commented-out literal.
    fn comment(&mut self, from: usize, end: usize) {
        if let Some(quote) = self.text[from..end]
            .iter()
            .position(|byte| matches!(byte, b'"' | b'\'' | b'`'))
        {
            let start = from + quote + 1;
            if start < end {
                self.out.push(start..end);
            }
        }
    }

    /// Lex code from `at`; inside an interpolation, stop after the
    /// brace that closes it. Returns where it stopped.
    fn code(&mut self, mut at: usize, interpolated: bool, depth: u32) -> usize {
        let slash = self.is(&["js", "java", "go", "rs", "cs", "c", "php", "kt"]);
        let hash = self.is(&["py", "rb", "php"]);
        let mut braces = 0u32;
        // The last significant byte, for the regex-literal guess.
        let mut previous = 0u8;
        while at < self.text.len() {
            let byte = self.text[at];
            if (slash && self.starts(at, "//")) || (hash && byte == b'#') {
                let end = self.find(at, "\n").unwrap_or(self.text.len());
                self.comment(at, end);
                at = end;
                continue;
            }
            if slash && self.starts(at, "/*") {
                let end = self.find(at + 2, "*/").unwrap_or(self.text.len());
                self.comment(at, end);
                at = (end + 2).min(self.text.len());
                continue;
            }
            if let Some(end) = self.special(at, previous, depth) {
                previous = b'"';
                at = end;
                continue;
            }
            match byte {
                b'"' | b'\'' | b'`' => {
                    if let Some(end) = self.quoted(at, depth) {
                        previous = b'"';
                        at = end;
                        continue;
                    }
                }
                b'{' => braces += 1,
                b'}' => {
                    if interpolated && braces == 0 {
                        return at + 1;
                    }
                    braces = braces.saturating_sub(1);
                }
                _ => {}
            }
            if !byte.is_ascii_whitespace() {
                previous = byte;
            }
            at += 1;
        }
        at
    }

    /// The literal forms that do not open on a quote character.
    fn special(&mut self, at: usize, previous: u8, depth: u32) -> Option<usize> {
        let byte = self.text[at];
        let word_before = at > 0 && {
            let before = self.text[at - 1];
            before.is_ascii_alphanumeric() || before == b'_'
        };
        // Rust raw strings: r"..", br#".."#.
        if self.language == "rs" && !word_before && matches!(byte, b'r' | b'b' | b'c') {
            let mut open = at + 1;
            if byte != b'r' {
                if self.at(open) != b'r' {
                    return None;
                }
                open += 1;
            }
            let hashes = self.text[open..]
                .iter()
                .take_while(|next| **next == b'#')
                .count();
            if self.at(open + hashes) == b'"' {
                let start = open + hashes + 1;
                let close = format!("\"{}", "#".repeat(hashes));
                return Some(self.until(start, &close));
            }
        }
        // C++ raw strings: R"delim(..)delim".
        if self.language == "c" && byte == b'R' && self.at(at + 1) == b'"' {
            let open = self.text[at + 2..]
                .iter()
                .take(17)
                .position(|next| *next == b'(')?;
            let delimiter = self.source.get(at + 2..at + 2 + open)?;
            let close = format!("){delimiter}\"");
            return Some(self.until(at + 3 + open, &close));
        }
        // Heredocs: everything up to the terminator is content.
        if self.is(&["php", "rb"]) && self.starts(at, "<<") {
            let mut name = at + 2;
            if self.language == "php" {
                if self.at(name) != b'<' {
                    return None;
                }
                name += 1;
                while self.at(name) == b' ' {
                    name += 1;
                }
            }
            let squiggle = matches!(self.at(name), b'~' | b'-');
            name += usize::from(squiggle);
            let quoted = matches!(self.at(name), b'"' | b'\'');
            name += usize::from(quoted);
            let length = self.text[name.min(self.text.len())..]
                .iter()
                .take_while(|next| next.is_ascii_alphanumeric() || **next == b'_')
                .count();
            let first = self.at(name);
            if length == 0
                || (self.language == "rb" && !squiggle && !quoted && !first.is_ascii_uppercase())
            {
                return None;
            }
            let terminator = self.source.get(name..name + length)?;
            let start = name + length + usize::from(quoted);
            let mut from = start;
            let end = loop {
                let Some(newline) = self.find(from, "\n") else {
                    break self.text.len();
                };
                from = newline + 1;
                if self.source.get(from..).is_some_and(|rest| {
                    rest.trim_start_matches([' ', '\t']).starts_with(terminator)
                }) {
                    break from;
                }
            };
            self.literal(start, end);
            return Some(end);
        }
        // Ruby percent literals: %q(..), %w[..], %(..).
        if self.language == "rb" && byte == b'%' && !word_before {
            let open = at + 1 + usize::from(b"qQwWiIxs".contains(&self.at(at + 1)));
            let close = match self.at(open) {
                b'(' => b')',
                b'[' => b']',
                b'{' => b'}',
                b'<' => b'>',
                b'|' => b'|',
                _ => return None,
            };
            let opening = self.at(open);
            let mut nested = 0u32;
            let mut end = open + 1;
            while end < self.text.len() {
                match self.text[end] {
                    b'\\' => end += 1,
                    next if next == close && nested == 0 => break,
                    next if next == close => nested -= 1,
                    next if next == opening => nested += 1,
                    _ => {}
                }
                end += 1;
            }
            self.literal(open + 1, end);
            return Some((end + 1).min(self.text.len()));
        }
        // Ruby character literals: ?" does not open a string.
        if self.language == "rb"
            && byte == b'?'
            && !word_before
            && matches!(self.at(at + 1), b'"' | b'\'' | b'`')
        {
            return Some(at + 2);
        }
        // Regex literals: a quote inside one does not open a string.
        if self.is(&["js", "rb"])
            && byte == b'/'
            && (previous == 0
                || b"(,=:[!&|?{};+-*%<>~^".contains(&previous)
                || self.follows_keyword(at))
            && depth < MAX_NESTING
        {
            let mut class = false;
            let mut end = at + 1;
            while end < self.text.len() && end - at < 512 {
                match self.text[end] {
                    b'\\' => end += 1,
                    b'\n' => return None,
                    b'[' => class = true,
                    b']' => class = false,
                    b'/' if !class => {
                        let body = &self.text[at + 1..end];
                        if body.iter().any(|b| matches!(b, b'"' | b'\'' | b'`')) {
                            self.literal(at + 1, end);
                        }
                        return Some(end + 1);
                    }
                    _ => {}
                }
                end += 1;
            }
        }
        None
    }

    /// True when the word before `at` is a keyword an expression
    /// follows (`return /x/`).
    fn follows_keyword(&self, at: usize) -> bool {
        let Some(before) = self.source.get(..at) else {
            return false;
        };
        let before = before.trim_end_matches([' ', '\t']);
        let word = before
            .bytes()
            .rev()
            .take_while(u8::is_ascii_alphabetic)
            .count();
        [
            "return", "typeof", "case", "yield", "await", "throw", "else", "and", "or", "not",
            "when", "if", "unless",
        ]
        .contains(&&before[before.len() - word..])
    }

    /// A single-line string that never closes means the quotes were
    /// paired wrong somewhere before: hide the line from its first
    /// quote.
    fn unterminated(&mut self, start: usize, end: usize) {
        let line = self.text[..start]
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |newline| newline + 1);
        let mut from = self.text[line..start]
            .iter()
            .position(|byte| matches!(byte, b'"' | b'\'' | b'`'))
            .map_or(start, |quote| line + quote + 1);
        while let Some(last) = self.out.last().filter(|last| last.end > from) {
            from = from.min(last.start);
            self.out.pop();
        }
        if from < end {
            self.out.push(from..end);
        }
    }

    /// A literal from `start` to the next `close`, without escapes.
    fn until(&mut self, start: usize, close: &str) -> usize {
        let end = self.find(start, close);
        self.literal(start, end.unwrap_or(self.text.len()));
        end.map_or(self.text.len(), |end| end + close.len())
    }

    /// A literal opening on the quote at `at`; None when the quote
    /// opens nothing in this language (a Rust lifetime).
    fn quoted(&mut self, at: usize, depth: u32) -> Option<usize> {
        let quote = self.text[at];
        // The prefix letters before the quote: f"", $@"".
        let prefix: Vec<u8> = self.text[..at]
            .iter()
            .rev()
            .take(3)
            .take_while(|byte| byte.is_ascii_alphabetic() || matches!(byte, b'@' | b'$'))
            .map(u8::to_ascii_lowercase)
            .collect();
        if quote == b'`' && !self.is(&["js", "go", "rb", "php", "kt", "config", "material"]) {
            return None;
        }
        if quote == b'\'' && self.is(&["java", "go", "rs", "cs", "c", "kt"]) {
            return self.character(at);
        }
        let verbatim = self.language == "cs" && quote == b'"' && prefix.contains(&b'@');
        let run = self.text[at..]
            .iter()
            .take_while(|byte| **byte == quote)
            .count();
        let triple = !verbatim
            && run >= 3
            && quote != b'`'
            && self.is(&["py", "java", "cs", "kt", "config"]);
        // An empty string.
        if !triple && !verbatim && run >= 2 {
            return Some(at + 2);
        }
        let count = match (triple, self.language) {
            (false, _) => 1,
            // C# raw strings close with as many quotes as they open.
            (true, "cs") => run,
            (true, _) => 3,
        };
        let interpolation = match (self.language, quote) {
            ("js", b'`') => "${",
            ("kt", b'"') => "${",
            ("rb", b'"' | b'`') => "#{",
            ("php", b'"') => "{$",
            ("py", _) if prefix.contains(&b'f') => "{",
            ("cs", b'"') if prefix.contains(&b'$') => "{",
            _ => "",
        };
        let quoting = Quoting {
            quote,
            count,
            escapes: !(verbatim
                || (self.language == "go" && quote == b'`')
                || (triple && self.is(&["cs", "kt"]))),
            doubled: verbatim,
            multiline: triple
                || verbatim
                || quote == b'`'
                || self.is(&["rs", "php", "rb", "config", "material"]),
            interpolation,
        };
        Some(self.string(at + count, quoting, depth))
    }

    /// The content from `start`; the code of an interpolation is
    /// lexed as code, the text around it is literal content.
    fn string(&mut self, mut start: usize, quoting: Quoting, depth: u32) -> usize {
        let mut at = start;
        while at < self.text.len() {
            let byte = self.text[at];
            if byte == b'\\' && quoting.escapes {
                at += 2;
                continue;
            }
            if byte == b'\n' && !quoting.multiline {
                self.unterminated(start, at);
                return at;
            }
            if byte == quoting.quote {
                if quoting.doubled && self.at(at + 1) == quoting.quote {
                    at += 2;
                    continue;
                }
                if (0..quoting.count).all(|next| self.at(at + next) == quoting.quote) {
                    self.literal(start, at);
                    return at + quoting.count;
                }
            }
            let opener = quoting.interpolation;
            if !opener.is_empty() && self.starts(at, opener) {
                // A doubled brace is a literal brace.
                if opener == "{" && self.at(at + 1) == b'{' {
                    at += 2;
                    continue;
                }
                if depth >= MAX_NESTING {
                    break;
                }
                self.literal(start, at);
                at = self.code(at + opener.find('{').unwrap_or(0) + 1, true, depth + 1);
                start = at;
                continue;
            }
            at += 1;
        }
        if quoting.multiline {
            self.literal(start, self.text.len());
        } else {
            self.unterminated(start, self.text.len());
        }
        self.text.len()
    }

    /// A char literal: one character or one escape.
    fn character(&mut self, at: usize) -> Option<usize> {
        let end = if self.at(at + 1) == b'\\' {
            (at + 3..(at + 12).min(self.text.len())).find(|end| self.text[*end] == b'\'')?
        } else {
            let first = self.source.get(at + 1..)?.chars().next()?;
            let end = at + 1 + first.len_utf8();
            (first != '\'' && self.at(end) == b'\'').then_some(end)?
        };
        self.literal(at + 1, end);
        Some(end + 1)
    }
}

/// Words that name an algorithm, a family, a mode or a protocol.
const NAMES: &[&str] = &[
    "aes",
    "des",
    "desede",
    "desx",
    "triple",
    "tripledes",
    "ede",
    "rc",
    "arcfour",
    "blowfish",
    "bf",
    "cast",
    "idea",
    "seed",
    "camellia",
    "aria",
    "twofish",
    "serpent",
    "skipjack",
    "chacha",
    "salsa",
    "poly",
    "md",
    "sha",
    "shake",
    "ripemd",
    "whirlpool",
    "blake",
    "tiger",
    "hmac",
    "cmac",
    "gmac",
    "kmac",
    "rsa",
    "rsassa",
    "rsaes",
    "dsa",
    "dss",
    "ecdsa",
    "eddsa",
    "ecdh",
    "ecdhe",
    "ecmqv",
    "ecies",
    "ec",
    "dh",
    "dhe",
    "ffdhe",
    "xdh",
    "ed",
    "curve",
    "secp",
    "sect",
    "prime",
    "brainpool",
    "frp",
    "nistp",
    "ml",
    "mlkem",
    "mldsa",
    "kem",
    "slh",
    "slhdsa",
    "falcon",
    "dilithium",
    "kyber",
    "sphincs",
    "frodo",
    "hqc",
    "mceliece",
    "sntrup",
    "ntru",
    "lms",
    "hss",
    "xmss",
    "pbkdf",
    "scrypt",
    "argon",
    "bcrypt",
    "hkdf",
    "cbc",
    "ecb",
    "gcm",
    "ccm",
    "ctr",
    "cfb",
    "ofb",
    "xts",
    "siv",
    "ocb",
    "eax",
    "oaep",
    "pss",
    "pkcs",
    "mgf",
    "tls",
    "tlsv",
    "ssl",
    "sslv",
    "ssh",
    "ntlm",
    "rs",
    "es",
    "ps",
    "hs",
    "mbedtls",
    "digest",
    "crypto",
    "pbe",
    "circl",
    "oqs",
    "liboqs",
];

/// Words that only complete a name (`withRSA`, `NoPadding`, `v1_5`).
const PARTS: &[&str] = &[
    "with", "and", "no", "none", "sign", "padding", "wrap", "prng", "dalek",
];

/// Letters that stand alone between digits (`secp256k1`, `v1_5`,
/// `P-256`); never glued to a word.
const LETTERS: &[&str] = &["h", "v", "r", "k", "t", "s", "p", "x"];

/// Sizes, versions and parameter sets that occur in names.
const NUMBERS: &[&str] = &[
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "10", "11", "12", "13", "15", "19", "20", "32",
    "40", "44", "48", "51", "56", "64", "65", "87", "96", "112", "128", "160", "163", "192", "224",
    "233", "239", "256", "283", "320", "384", "409", "448", "512", "521", "571", "640", "761",
    "768", "976", "1024", "1305", "1344", "2048", "3072", "4096", "6144", "8192", "19937", "25519",
    "348864", "460896", "6688128", "6960119", "8192128",
];

/// Spellings the rules match that the vocabulary does not compose:
/// API names and option names, never a value.
const API_SPELLINGS: &[&str] = &[
    "a51",
    "mt19937",
    "mt_rand",
    "srand",
    "uniqid",
    "fastrand",
    "mersenne twister",
    "random.next",
    "rsa.create",
    "private_key_bits",
    "private_key_type",
];

/// The aliases and canonical names of the sourced reference.
fn reference_spellings() -> &'static HashSet<String> {
    static SPELLINGS: OnceLock<HashSet<String>> = OnceLock::new();
    SPELLINGS.get_or_init(|| {
        let mut out = HashSet::new();
        let reference: toml::Value =
            toml::from_str(include_str!("../data/algorithms.toml")).expect("embedded reference");
        let rows = reference.get("algorithm").and_then(|rows| rows.as_array());
        for row in rows.into_iter().flatten() {
            let aliases = row
                .get("aliases")
                .and_then(|aliases| aliases.as_table())
                .into_iter()
                .flat_map(|table| table.iter())
                .filter_map(|(_, list)| list.as_array())
                .flatten();
            for name in row.get("canonical").into_iter().chain(aliases) {
                if let Some(name) = name.as_str() {
                    out.insert(name.to_ascii_lowercase());
                }
            }
        }
        out
    })
}

/// True when the whole literal spells an algorithm, a mode, a padding,
/// a curve, a transformation, a PEM marker or a matched API name. Closed on purpose: anything unknown is
/// treated as material.
pub(crate) fn is_spelling(content: &str) -> bool {
    if content.is_empty() {
        return true;
    }
    if content.len() > 64 || !content.is_ascii() {
        return false;
    }
    // A PEM marker names a block type, the material is its body.
    if let Some(label) = content
        .strip_prefix("-----BEGIN ")
        .and_then(|rest| rest.strip_suffix("-----"))
    {
        return label
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte == b' ');
    }
    let content = content.to_ascii_lowercase();
    if reference_spellings().contains(&content) || API_SPELLINGS.contains(&content.as_str()) {
        return true;
    }
    let mut named = false;
    for segment in content.split(['-', '_', '/', '.', ':', '$', '=', '+']) {
        match composes(segment, Previous::Start, &mut HashSet::new()) {
            Some(has_name) => named |= has_name,
            None => return false,
        }
    }
    named
}

/// What precedes the next word inside one separator-free run.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Previous {
    /// Nothing, a prefix (`Hmac`) or a connector (`with`): any name.
    Start,
    /// An algorithm name or a number.
    Name,
    /// A mode or padding scheme.
    Mode,
    Other,
}

/// Names a further name may be glued to (`HmacSHA1`, `PBKDF2` ...).
const PREFIXES: &[&str] = &[
    "hmac", "hkdf", "pbkdf", "pbe", "mbedtls", "oqs", "liboqs", "circl",
];

/// Modes and padding schemes: they may follow an algorithm or a size
/// (`AESGCM`, `AES256GCM`, `RSAPSS`), never another mode.
const MODES: &[&str] = &[
    "cbc", "ecb", "gcm", "ccm", "ctr", "cfb", "ofb", "xts", "siv", "ocb", "eax", "oaep", "pss",
];

/// Names that follow a size inside a real composite (`ChaCha20Poly1305`,
/// `X25519MLKEM768`).
const AFTER_SIZE: &[&str] = &["poly", "mlkem"];

/// True when a separator-free run reads as a name: sizes, vocabulary
/// words and single letters in an order real transformation strings
/// use. Two algorithm names glued without a connector (`cbcdes`) are
/// not one. Some(true) when a name occurs, None when it does not read.
fn composes(rest: &str, previous: Previous, dead: &mut HashSet<(usize, Previous)>) -> Option<bool> {
    let Some(first) = rest.bytes().next() else {
        return Some(false);
    };
    if dead.contains(&(rest.len(), previous)) {
        return None;
    }
    if first.is_ascii_digit() {
        let length = rest.bytes().take_while(u8::is_ascii_digit).count();
        if NUMBERS.contains(&&rest[..length]) {
            let found = composes(&rest[length..], Previous::Name, dead);
            if found.is_some() {
                return found;
            }
        }
    } else {
        for (list, is_name) in [(NAMES, true), (PARTS, false)] {
            for word in list {
                let Some(tail) = rest.strip_prefix(word) else {
                    continue;
                };
                let next = if !is_name {
                    if matches!(*word, "with" | "and" | "no") {
                        Previous::Start
                    } else {
                        Previous::Other
                    }
                } else if MODES.contains(word) {
                    if previous == Previous::Mode {
                        continue;
                    }
                    Previous::Mode
                } else if previous == Previous::Start
                    || (previous == Previous::Name && AFTER_SIZE.contains(word))
                {
                    if PREFIXES.contains(word) {
                        Previous::Start
                    } else {
                        Previous::Name
                    }
                } else {
                    continue;
                };
                if let Some(named) = composes(tail, next, dead) {
                    return Some(named || is_name);
                }
            }
        }
        // A letter on its own, between digits or at an end.
        for letter in LETTERS {
            if let Some(tail) = rest.strip_prefix(letter)
                && !tail.starts_with(|c: char| c.is_ascii_alphabetic())
            {
                let found = composes(tail, Previous::Other, dead);
                if found.is_some() {
                    return found;
                }
            }
        }
    }
    dead.insert((rest.len(), previous));
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn algorithm_spellings_are_recognized_and_material_is_not() {
        for spelling in [
            "aes-128-cbc",
            "AES/ECB/PKCS5Padding",
            "AES/ECB/",
            "RSA/ECB/OAEPWithSHA-256AndMGF1Padding",
            "des-ede3-cbc",
            "HmacSHA1",
            "SHA256withECDSA",
            "secp256k1",
            "P-256",
            "ML-DSA-65",
            "X25519",
            "md5",
            "rc4",
            "ssh-rsa",
            "crypto/des",
        ] {
            assert!(is_spelling(spelling), "{spelling} is a spelling");
        }
        for material in [
            "cbcdes",
            "ecbctrcfbgcm",
            "aescryptodes",
            "sha256hmac",
            "pkcs7pad",
            "desaes",
            "rsamd5",
            "Zq9!vT2#pL8@mN4$",
            "0123456789abcdef",
            "0000000000000000",
            "12345678",
            "sixteen byte key",
            "k3y-l1ter4l-value",
            "aes-secret-key",
            "md5password",
            "hunter2",
            "REC-",
            "red",
            "desinit!",
            "3desinit",
            "staticiv",
            "MDAwMDAwMDAwMDAwMDAw",
        ] {
            assert!(!is_spelling(material), "{material} is material");
        }
    }

    #[test]
    fn glued_names_of_real_transformations_are_spellings() {
        for spelling in [
            "HmacSHA256",
            "PBKDF2WithHmacSHA256",
            "NONEwithRSA",
            "SHA1withRSA",
            "AES256GCM",
            "AESGCM",
            "RSASSA-PSS",
            "chacha20poly1305",
            "X25519MLKEM768",
            "salsa20",
            "TLSv1.2",
            "secp384r1",
        ] {
            assert!(is_spelling(spelling), "{spelling} is a spelling");
        }
    }

    fn scrubbed(source: &str, language: &str) -> String {
        replace_ranges(source, hidden_ranges(source, language))
    }

    #[test]
    fn every_literal_form_is_hidden() {
        for (language, source) in [
            ("js", "f('SECRET', \"SECRET\", `a ${g(\"SECRET\")} b`)"),
            ("js", "s.replace(/'/g, 'SECRET')"),
            ("js", "return /'/.test(x) && f('SECRET')"),
            ("js", "if (a) b() /'/.test(x) && f('SECRET')\n"),
            ("js", "f(a, // don't\n 'SECRET')"),
            ("js", "f(/* it's */ 'SECRET')"),
            ("js", "f(// old \"SECRET\"\n x)"),
            ("js", "f(\"a\\\"SECRET\")"),
            ("js", "f(\"é SECRET"),
            ("py", "f(b'SECRET', rb\"SECRET\", \"\"\"x\n\"SECRET\"\"\")"),
            ("py", "f(f\"{d['SECRET']}\") # don't"),
            (
                "rs",
                "fn f<'a>(x: &'a str) { g(b\"SECRET\", r\"SECRET\", br#\"a\"SECRET\"#) }",
            ),
            (
                "cs",
                "F(@\"a\"\"SECRET\", $\"{x[\"SECRET\"]}\", \"\"\"\"SECRET\"\"\"\")",
            ),
            ("c", "f(R\"x(a\"SECRET)x\", L\"SECRET\")"),
            ("go", "f([]byte(`SECRET`), 'x', \"SECRET\")"),
            ("rb", "f(%q(SECRET), ?', 'SECRET', <<~KEY)\n  SECRET\nKEY\n"),
            ("php", "f(<<<KEY\nSECRET\nKEY\n, 'SECRET')"),
            ("kt", "f(\"${g(\"SECRET\")}\")"),
            ("cs", "F($\"SECRET{x}SECRET\")"),
        ] {
            let out = scrubbed(source, language);
            assert!(!out.contains("SECRET"), "{language}: {source:?} -> {out:?}");
        }
    }

    #[test]
    fn code_and_spellings_survive() {
        assert_eq!(
            scrubbed("return f\"REC-{random.randint(0, 9)}\"", "py"),
            "return f\"<literal>{random.randint(0, 9)}\""
        );
        assert_eq!(
            scrubbed("createCipheriv(\"aes-128-cbc\", \"k\", iv)", "js"),
            "createCipheriv(\"aes-128-cbc\", \"<literal>\", iv)"
        );
        assert_eq!(
            scrubbed("fn f<'a, 'b>() { md5(\"\") }", "rs"),
            "fn f<'a, 'b>() { md5(\"\") }"
        );
        assert_eq!(
            mask_number_lists("[]byte{0x2b, 0x7e, 0x15, 0x16} f(2048, 65537)"),
            "[]byte{<literal>} f(2048, 65537)"
        );
    }
}
