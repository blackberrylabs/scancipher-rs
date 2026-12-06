//! Bundle coherence of the committed frontend (review I2): what
//! `ui/dist/index.html` references must exist inside `ui/dist`,
//! and no shipped JavaScript may keep a bare module specifier the
//! webview cannot resolve. A committed bundle that fails here is a
//! broken application that every headless test would still pass -
//! this test exists so that it cannot ship green again.

use std::fs;
use std::path::Path;

fn dist() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("ui/dist")
}

/// Every `src="..."` and `href="..."` of the shipped index.html
/// resolves to an existing file inside the bundle.
#[test]
fn index_html_references_resolve_inside_the_bundle() {
    let index = fs::read_to_string(dist().join("index.html")).expect("the bundle is committed");
    // Every quoted asset path of the page: quoted strings ending
    // in a shipped extension.
    let references: Vec<&str> = index
        .split('"')
        .filter(|part| part.ends_with(".js") || part.ends_with(".css") || part.ends_with(".png"))
        .collect();
    assert!(
        references.iter().any(|r| r.ends_with(".js")),
        "the bundle references a script: {references:?}"
    );
    assert!(
        references.iter().any(|r| r.ends_with(".css")),
        "the bundle references a stylesheet: {references:?}"
    );
    for reference in references {
        assert!(
            !reference.contains(".."),
            "{reference} escapes the bundle directory"
        );
        let asset = dist().join(reference);
        let meta = fs::metadata(&asset)
            .unwrap_or_else(|e| panic!("{} exists in the bundle: {e}", asset.display()));
        assert!(meta.len() > 0, "{} is not empty", asset.display());
    }
}

/// No shipped JavaScript keeps a bare module specifier: the webview
/// resolves nothing from node_modules, an unresolvable import is a
/// dead application (review B1, second defect).
#[test]
fn shipped_javascript_has_no_bare_module_specifier() {
    for entry in fs::read_dir(dist()).expect("the bundle is committed") {
        let path = entry.expect("directory entry").path();
        if path.extension().is_some_and(|e| e == "js") {
            let source = fs::read_to_string(&path).expect("shipped script is readable");
            for pattern in ["from \"@", "from \"node:", "import(\"@", "import(\"node:"] {
                assert!(
                    !source.contains(pattern),
                    "{pattern} survives in {}: the webview cannot resolve it",
                    path.display()
                );
            }
        }
    }
}

/// The shipped bundle makes no network call: the application is
/// local by default, and the compiled artifact is what ships, so
/// the scan covers `ui/dist`, not only `ui/src`.
#[test]
fn shipped_javascript_makes_no_network_call() {
    for entry in fs::read_dir(dist()).expect("the bundle is committed") {
        let path = entry.expect("directory entry").path();
        if path.extension().is_some_and(|e| e == "js") {
            let source = fs::read_to_string(&path).expect("shipped script is readable");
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
