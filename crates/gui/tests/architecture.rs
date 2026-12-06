//! Architecture boundary of the graphical application
//! (specification section 10): the `gui` crate contains no scan
//! logic and depends on no rule data - no `core::rules`, no
//! engine types - and its commands only serialize a `ScanReport`.
//! This test freezes the boundary statically: a violation fails
//! the CI, not a review.
//!
//! The first review round measured six ways around the initial
//! version, all closed here: the walk is recursive over every Rust
//! source of the crate (submodules included), the stripper is
//! string-aware (a forbidden token after a string containing `//`
//! no longer hides), command signatures are checked in every
//! source file, the dependency set comes from `cargo metadata`
//! (target- and platform-specific sections included, not from a
//! text parse of the manifest), and the shipped bundle `ui/dist`
//! is scanned like the sources.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn gui_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

/// Every `.rs` file of the crate, recursively: submodules are
/// where a `src/nested/mod.rs` hides. The generated `gen/`
/// directory is excluded: it holds Tauri's ACL schemas, not code.
fn rust_sources() -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![gui_root()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("a readable crate directory") {
            let path = entry.expect("directory entry").path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if path.is_dir() {
                if name != "gen" && name != "ui" {
                    stack.push(path);
                }
            } else if path.extension().is_some_and(|e| e == "rs") {
                files.push(path);
            }
        }
    }
    files
}

/// Strip comments AND string/char literals, with a real (if small)
/// lexer: a line comment inside a string literal does not start a
/// comment, and a forbidden identifier inside a string literal is
/// not code. Raw strings are handled.
fn strip_comments_and_strings(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let chars: Vec<char> = source.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        // Line comment.
        if c == '/' && next == Some('/') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        // Block comment.
        if c == '/' && next == Some('*') {
            i += 2;
            let mut depth = 1;
            while i < chars.len() && depth > 0 {
                if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Raw string: r"..." or r#"..."# (any number of hashes).
        if c == 'r' && (next == Some('"') || next == Some('#')) {
            let hashes = chars[i + 1..].iter().take_while(|&&c| c == '#').count();
            if chars.get(1 + i + hashes) == Some(&'"') {
                let open = i + 2 + hashes;
                let close: String = format!("\"{}", "#".repeat(hashes));
                let rest: String = chars[open..].iter().collect();
                if let Some(end) = rest.find(&close) {
                    i = open + rest[..end].chars().count() + close.chars().count();
                    out.push_str("\"literal\"");
                    continue;
                }
            }
        }
        // String literal.
        if c == '"' {
            i += 1;
            while i < chars.len() {
                if chars[i] == '\\' {
                    i += 2;
                } else if chars[i] == '"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            out.push_str("\"literal\"");
            continue;
        }
        // Char literal ('x', '\n') or a lifetime tick ('_, 'a).
        // The distinction matters: a lifetime is one tick, a char
        // literal is one char or one escape between two ticks.
        if c == '\'' {
            if next == Some('\\') && chars.get(i + 3) == Some(&'\'') {
                i += 4;
                out.push_str("'literal'");
            } else if next.is_some_and(|n| n != '\'') && chars.get(i + 2) == Some(&'\'') {
                i += 3;
                out.push_str("'literal'");
            } else {
                // A lifetime or a bare tick: consume only the tick,
                // never the text that follows (a lifetime like `'_`
                // must not swallow the rest of the file).
                out.push(c);
                i += 1;
            }
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// The rule data of the engine: rule loading, the regex engine and
/// the embedded TOML. None of it belongs in an interface crate.
const FORBIDDEN_TOKENS: &[&str] = &[
    "core::rules",
    "rules::",
    "load_rules",
    "Engine",
    "RegexSet",
    "include_str",
];

#[test]
fn gui_never_touches_rule_data() {
    for path in rust_sources() {
        let source = fs::read_to_string(&path).expect("source file is readable");
        let code = strip_comments_and_strings(&source);
        for token in FORBIDDEN_TOKENS {
            assert!(
                !code.contains(token),
                "{token} appears in {}: the gui crate must not touch rule data",
                path.display()
            );
        }
    }
}

/// The allowed declared types of a Tauri command's parameters: the
/// scan report, the export format, paths, primitives, the app
/// handle and the application state (which holds the report the
/// engine produced). Anything else means the command does more
/// than serialize a `ScanReport`.
const ALLOWED_PARAM_TYPES: &[&str] = &[
    "ScanReport",
    "ExportFormat",
    "String",
    "u16",
    "tauri::AppHandle",
    "State<'_,AppState>",
    "tauri::State<'_,AppState>",
];

#[test]
fn commands_only_take_and_return_allowed_types() {
    for path in rust_sources() {
        let source = fs::read_to_string(&path).expect("source file is readable");
        let code = strip_comments_and_strings(&source);
        for segment in code.split("#[tauri::command]").skip(1) {
            // The signature runs from `fn` to the opening brace.
            let signature = segment.split('{').next().unwrap_or_default().trim();
            assert!(
                signature.contains("fn "),
                "a command segment is not a function"
            );
            // Parameter types: between the parentheses, the declared
            // type after each top-level colon. Commas inside
            // generics (`State<'_, AppState>`) do not split.
            let params = signature
                .split('(')
                .nth(1)
                .and_then(|rest| rest.split(')').next())
                .unwrap_or_default();
            for param in split_top_level(params) {
                let Some((_, declared)) = param.split_once(':') else {
                    continue; // trailing comma or empty parameter list
                };
                // Normalize whitespace: `State<'_, AppState>` and
                // `State<'_,AppState>` are the same type.
                let declared = declared.replace(' ', "");
                if declared.is_empty() {
                    continue;
                }
                assert!(
                    ALLOWED_PARAM_TYPES.contains(&declared.as_str()),
                    "parameter type {declared:?} of a Tauri command in {} is not in the allowed set {ALLOWED_PARAM_TYPES:?}",
                    path.display()
                );
            }
            // Return type: Result<ScanReport, String> or
            // Result<String, String>.
            let returns = signature.split("->").nth(1).unwrap_or_default().trim();
            assert!(
                returns == "Result<ScanReport, String>" || returns == "Result<String, String>",
                "a Tauri command in {} returns {returns:?}: commands only serialize a ScanReport",
                path.display()
            );
        }
    }
}

/// Normal (and target-specific) dependencies of the gui crate, from
/// `cargo metadata`: platform sections of the manifest are covered,
/// where a text parse of `[dependencies]` is not.
#[test]
fn gui_dependencies_stay_on_the_interface_side() {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let output = Command::new(cargo)
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .current_dir(gui_root())
        .output()
        .expect("cargo metadata runs");
    assert!(output.status.success(), "cargo metadata failed");
    let metadata: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("cargo metadata parses");
    let package = metadata["packages"]
        .as_array()
        .expect("packages array")
        .iter()
        .find(|p| p["name"] == "scancipher-gui")
        .expect("the gui package is in the workspace metadata");
    for dep in package["dependencies"]
        .as_array()
        .expect("dependency array")
    {
        if dep["kind"].is_null() {
            // A normal dependency; dev-only ones are exempt here.
            let name = dep["name"].as_str().expect("dependency name");
            assert!(
                [
                    "tauri",
                    "tauri-plugin-dialog",
                    "serde",
                    "serde_json",
                    "scancipher-core"
                ]
                .contains(&name),
                "unexpected gui dependency {name:?}: the interface must not gain an engine of its own"
            );
        }
    }
}

/// The frontend makes no network call: the interface talks to the
/// local Tauri commands and nothing else. Sources and the shipped
/// bundle alike - `ui/dist` is the artifact that ships.
#[test]
fn frontend_makes_no_network_call() {
    for base in ["ui/src", "ui/dist"] {
        let dir = gui_root().join(base);
        for entry in fs::read_dir(&dir).expect("frontend sources are committed") {
            let path = entry.expect("directory entry").path();
            if path.extension().is_some_and(|e| e == "ts" || e == "js") {
                let source = fs::read_to_string(&path).expect("frontend source");
                for token in [
                    "fetch",
                    "XMLHttpRequest",
                    "WebSocket",
                    "EventSource",
                    "sendBeacon",
                    "Worker",
                    "import",
                ] {
                    assert!(
                        !calls(&source, token),
                        "{token} is called in {}: the frontend must stay local",
                        path.display()
                    );
                }
            }
        }
    }
}

/// The stripper and the call matcher, pinned on the exact shapes
/// the first review round smuggled past them.
#[test]
fn stripper_and_call_matcher_survive_the_measured_bypasses() {
    // A string containing `//` must not open a comment: the token
    // after it stays visible (review I1, second bypass).
    let smuggled = r#"let _u = "http://x"; let _v = core::rules::RULES_VERSION;"#;
    assert!(strip_comments_and_strings(smuggled).contains("core::rules"));
    // `fetch (` with a space is still a call; `myfetch(` is not
    // (review I1, fifth bypass).
    assert!(calls("fetch (url)", "fetch"));
    assert!(!calls("myfetch(url)", "fetch"));
    // A lifetime tick must not swallow the rest of the file: the
    // lexer's own first failure mode.
    let lifetime = "state: State<'_, AppState>, root: String";
    assert_eq!(strip_comments_and_strings(lifetime), lifetime);
}

/// Split on commas at depth zero, ignoring commas nested in
/// generics (`State<'_, AppState>` is one parameter).
fn split_top_level(params: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    for (at, c) in params.char_indices() {
        match c {
            '<' | '(' => depth += 1,
            '>' | ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(&params[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    out.push(&params[start..]);
    out
}

/// Whole-word match of an identifier followed, after optional
/// whitespace, by an opening parenthesis: catches `fetch (`,
/// misses `myfetch(`.
fn calls(source: &str, identifier: &str) -> bool {
    let mut from = 0;
    while let Some(at) = source[from..].find(identifier) {
        let start = from + at;
        let end = start + identifier.len();
        let before_ok = start == 0
            || !source[..start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
        let after = source[end..].trim_start();
        let after_ok = after.starts_with('(');
        let word_ok = !source[end..]
            .chars()
            .next()
            .is_some_and(|c| c.is_alphanumeric() || c == '_');
        if before_ok && after_ok && word_ok {
            return true;
        }
        from = end;
    }
    false
}
