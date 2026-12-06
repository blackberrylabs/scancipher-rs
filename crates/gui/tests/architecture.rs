//! Architecture boundary of the graphical application
//! (specification section 10): the `gui` crate contains no scan
//! logic and depends on no rule data - no `core::rules`, no
//! `Engine` - and its commands only serialize a `ScanReport`. This
//! test freezes the boundary statically: a violation fails the CI,
//! not a review.
//!
//! Comments are stripped before scanning: the boundary is about
//! code, and the documentation of this very rule names the
//! forbidden tokens.

use std::fs;
use std::path::{Path, PathBuf};

fn gui_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

fn rust_sources() -> Vec<PathBuf> {
    let src = gui_root().join("src");
    let mut files = Vec::new();
    for entry in fs::read_dir(&src).expect("gui/src is readable") {
        let entry = entry.expect("directory entry");
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "rs") {
            files.push(path);
        }
    }
    files
}

/// Strip line and block comments, however imperfect the lexing: the
/// guard looks at identifiers, not documentation.
fn strip_comments(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let mut in_line = false;
    let mut in_block = 0usize;
    let bytes: Vec<char> = source.chars().collect();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        let next = bytes.get(i + 1);
        if in_line {
            if c == '\n' {
                in_line = false;
                out.push(c);
            }
        } else if in_block > 0 {
            if c == '/' && next == Some(&'*') {
                in_block += 1;
                i += 1;
            } else if c == '*' && next == Some(&'/') {
                in_block -= 1;
                i += 1;
            }
        } else if c == '/' && next == Some(&'/') {
            in_line = true;
            i += 1;
        } else if c == '/' && next == Some(&'*') {
            in_block = 1;
            i += 1;
        } else {
            out.push(c);
        }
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
        let code = strip_comments(&source);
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
/// scan report, the export format, paths and primitives. Anything
/// else means the command does more than serialize a `ScanReport`.
const ALLOWED_PARAM_TYPES: &[&str] = &[
    "ScanReport",
    "ExportFormat",
    "String",
    "u16",
    "tauri::AppHandle",
];

#[test]
fn commands_only_take_and_return_allowed_types() {
    let source = fs::read_to_string(gui_root().join("src/commands.rs")).expect("commands.rs");
    let code = strip_comments(&source);
    for segment in code.split("#[tauri::command]").skip(1) {
        // The signature runs from `fn` to the opening brace.
        let signature = segment.split('{').next().unwrap_or_default().trim();
        assert!(
            signature.contains("fn "),
            "a command segment is not a function"
        );
        // Parameter types: between the parentheses, the declared
        // type after each colon.
        let params = signature
            .split('(')
            .nth(1)
            .and_then(|rest| rest.split(')').next())
            .unwrap_or_default();
        for param in params.split(',') {
            let Some((_, declared)) = param.split_once(':') else {
                continue; // trailing comma or empty parameter list
            };
            let declared = declared.trim();
            if declared.is_empty() {
                continue;
            }
            assert!(
                ALLOWED_PARAM_TYPES.contains(&declared),
                "parameter type {declared:?} of a Tauri command is not in the allowed set {ALLOWED_PARAM_TYPES:?}"
            );
        }
        // Return type: Result<ScanReport, String> or Result<String, String>.
        let returns = signature.split("->").nth(1).unwrap_or_default().trim();
        assert!(
            returns == "Result<ScanReport, String>" || returns == "Result<String, String>",
            "a Tauri command returns {returns:?}: commands only serialize a ScanReport"
        );
    }
}

#[test]
fn gui_dependencies_stay_on_the_interface_side() {
    let manifest = fs::read_to_string(gui_root().join("Cargo.toml")).expect("Cargo.toml");
    let section = manifest
        .split("[dependencies]")
        .nth(1)
        .expect("a [dependencies] section");
    let deps = section.split('[').next().unwrap_or_default();
    for line in deps.lines() {
        let name = line
            .split('=')
            .next()
            .unwrap_or_default()
            .trim()
            .trim_end_matches(".workspace")
            .trim_matches('"');
        if name.is_empty() {
            continue;
        }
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

#[test]
fn frontend_makes_no_network_call() {
    // Local by default (specification section 4): the frontend talks
    // to the local Tauri commands and nothing else. Browsers leak
    // shape through fetch and friends; the guard pins their absence.
    let src = gui_root().join("ui/src");
    for entry in fs::read_dir(&src).expect("ui/src is committed") {
        let path = entry.expect("directory entry").path();
        if path.extension().is_some_and(|e| e == "ts") {
            let source = fs::read_to_string(&path).expect("frontend source");
            for token in ["fetch(", "XMLHttpRequest", "WebSocket(", "EventSource("] {
                assert!(
                    !source.contains(token),
                    "{token} appears in {}: the frontend must stay local",
                    path.display()
                );
            }
        }
    }
}
