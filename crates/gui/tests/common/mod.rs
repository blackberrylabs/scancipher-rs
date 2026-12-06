//! Shared guard helpers for the gui test suite: frontend sources are
//! JavaScript, and the round-2 review measured that a guard built
//! on naive text matching is defeated by a comment (fetch/*i*/(u))
//! or by a constructor without parentheses (new XMLHttpRequest).
//! These helpers are string- and comment-aware.
//!
//! Each test binary compiles this module separately and uses only
//! part of it: the dead-code lint is allowed for that reason alone.

#![allow(dead_code)]

/// Strip JavaScript comments (line and block), keeping string and
/// template literals intact: a `/*` inside a string is not a
/// comment, and eating it would hide the code that follows.
pub fn strip_js_comments(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let chars: Vec<char> = source.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if c == '/' && next == Some('/') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            i += 2;
            while i < chars.len() && !(chars[i] == '*' && chars.get(i + 1) == Some(&'/')) {
                i += 1;
            }
            i = (i + 2).min(chars.len());
        } else if c == '"' || c == '\'' || c == '`' {
            let quote = c;
            out.push(c);
            i += 1;
            while i < chars.len() {
                if chars[i] == '\\' {
                    out.push(chars[i]);
                    if i + 1 < chars.len() {
                        out.push(chars[i + 1]);
                    }
                    i += 2;
                    continue;
                }
                out.push(chars[i]);
                if chars[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// Identifiers of every browser egress channel; the frontend talks
/// to the local Tauri commands and nothing else.
pub const NETWORK_IDENTIFIERS: &[&str] = &[
    "fetch",
    "XMLHttpRequest",
    "WebSocket",
    "EventSource",
    "sendBeacon",
    "Worker",
    "import",
];

/// The network egresses of a (comment-stripped) frontend source:
/// an identifier called with parentheses, whatever the whitespace
/// before them, or constructed with `new` without any.
pub fn network_calls(source: &str) -> Vec<&'static str> {
    let stripped = strip_js_comments(source);
    let mut found = Vec::new();
    for identifier in NETWORK_IDENTIFIERS {
        let mut from = 0;
        while let Some(at) = stripped[from..].find(identifier) {
            let start = from + at;
            let end = start + identifier.len();
            let before_word = start == 0
                || !stripped[..start]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '$');
            let after_word = !stripped[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '$');
            let called = stripped[end..].trim_start().starts_with('(');
            let constructed = stripped[..start].trim_end().ends_with("new");
            if before_word && after_word && (called || constructed) {
                found.push(*identifier);
                break;
            }
            from = end;
        }
    }
    found
}

/// The asset references of an HTML page: every `src=` and `href=`
/// attribute, however it is quoted (double, single or bare).
pub fn html_references(html: &str) -> Vec<String> {
    let mut references = Vec::new();
    let chars: Vec<char> = html.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let rest: String = chars[i..].iter().collect();
        let Some(offset) = rest
            .find("src=")
            .into_iter()
            .chain(rest.find("href="))
            .min()
        else {
            break;
        };
        let attr = offset
            + if rest[offset..].starts_with("src=") {
                4
            } else {
                5
            };
        i += attr;
        let value: String = chars[i..].iter().collect();
        let mut chars_at = value.chars();
        let (open, value_start) = match chars_at.next() {
            Some(q @ ('"' | '\'')) => (Some(q), 1),
            _ => (None, 0),
        };
        let value_rest: String = value[value_start..].to_string();
        let value_str: String = match open {
            Some(q) => value_rest.split(q).next().unwrap_or_default().to_string(),
            // A bare attribute value runs until whitespace or a
            // tag-closing angle bracket.
            None => value_rest
                .split(|c: char| c.is_whitespace() || c == '>')
                .next()
                .unwrap_or_default()
                .to_string(),
        };
        i += value_str.chars().count() + open.map_or(0, |_| 1);
        if !value_str.is_empty() {
            references.push(value_str);
        }
    }
    references
}

/// True when a module specifier is bare (unresolvable in a
/// webview): `from` or `import (` followed, quotes and spacing
/// aside, by a package specifier (`@scope/...` or `node:...`).
pub fn has_bare_module_specifier(source: &str) -> bool {
    for (keyword, parenthesized) in [("from", false), ("import", true)] {
        let mut from = 0;
        while let Some(at) = source[from..].find(keyword) {
            let start = from + at;
            let end = start + keyword.len();
            let before_word = start == 0
                || !source[..start]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '$');
            let mut rest = source[end..].trim_start().to_string();
            if parenthesized {
                if !rest.starts_with('(') {
                    from = end;
                    continue;
                }
                rest = rest[1..].trim_start().to_string();
            }
            let bare = rest.chars().next().is_some_and(|q| q == '"' || q == '\'')
                && (rest[1..].starts_with('@') || rest[1..].starts_with("node:"));
            if before_word && bare {
                return true;
            }
            from = end;
        }
    }
    false
}
