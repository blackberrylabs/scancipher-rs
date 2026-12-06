//! Bundle coherence of the committed frontend (review I2, then
//! round-2 findings A, E and F): what `ui/dist/index.html`
//! references must exist inside `ui/dist` however the attribute is
//! quoted (double, single or bare) and however deep the value is,
//! and no shipped JavaScript may keep a bare module specifier the
//! webview cannot resolve. A committed bundle that fails here is a
//! broken application that every headless test would still pass -
//! this test exists so that it cannot ship green again.

mod common;

use std::fs;
use std::path::Path;

fn dist() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("ui/dist")
}

/// Every asset reference of the shipped index.html resolves to a
/// non-empty file inside the bundle, by canonical path: a leading
/// slash would escape it (`Path::join` replaces the base), and so
/// would any traversal.
#[test]
fn index_html_references_resolve_inside_the_bundle() {
    let index = fs::read_to_string(dist().join("index.html")).expect("the bundle is committed");
    let references = common::html_references(&index);
    assert!(
        references.iter().any(|r| r.ends_with(".js")),
        "the bundle references a script: {references:?}"
    );
    assert!(
        references.iter().any(|r| r.ends_with(".css")),
        "the bundle references a stylesheet: {references:?}"
    );
    let dist = dist();
    let dist = dist
        .canonicalize()
        .expect("the bundle directory exists on disk");
    for reference in &references {
        assert!(
            !reference.is_empty(),
            "an asset reference is empty: {references:?}"
        );
        let asset = dist.join(reference);
        let canonical = asset
            .canonicalize()
            .unwrap_or_else(|e| panic!("{} exists in the bundle: {e}", asset.display()));
        assert!(
            canonical.starts_with(&dist),
            "{} escapes the bundle directory",
            reference
        );
        let meta = fs::metadata(&canonical).expect("the asset is readable");
        assert!(meta.len() > 0, "{} is not empty", reference);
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
            assert!(
                !common::has_bare_module_specifier(&source),
                "a bare module specifier survives in {}: the webview cannot resolve it",
                path.display()
            );
        }
    }
}

/// The shipped bundle makes no network call: the application is
/// local by default, and the compiled artifact is what ships, so
/// the scan covers `ui/dist`, not only `ui/src`. Comments do not
/// hide a call and constructors count without parentheses.
#[test]
fn shipped_javascript_makes_no_network_call() {
    for entry in fs::read_dir(dist()).expect("the bundle is committed") {
        let path = entry.expect("directory entry").path();
        if path.extension().is_some_and(|e| e == "js") {
            let source = fs::read_to_string(&path).expect("shipped script is readable");
            let found = common::network_calls(&source);
            assert!(
                found.is_empty(),
                "{found:?} called in {}: the frontend must stay local",
                path.display()
            );
        }
    }
}

/// The guards' own blind spots, pinned on the shapes the reviews
/// measured: an unquoted missing entry point must fail, a
/// commented-out fetch must fail, a constructor without
/// parentheses must fail.
#[test]
fn guard_helpers_catch_the_measured_shapes() {
    // Round-1 defect: unquoted references that do not exist.
    let broken = "<link rel=stylesheet href=app.css><script src=app.js>";
    let references = common::html_references(broken);
    assert!(references.contains(&"app.css".to_string()));
    assert!(references.contains(&"app.js".to_string()));
    // Round-2 finding B: a comment between the identifier and its
    // parentheses, and a constructor without parentheses.
    assert_eq!(
        common::network_calls("export const go = (u) => fetch/*i*/(u);"),
        vec!["fetch"]
    );
    assert_eq!(
        common::network_calls("export const r = () => new XMLHttpRequest;"),
        vec!["XMLHttpRequest"]
    );
    assert!(common::network_calls("const myfetch = (u) => myfetch(u);").is_empty());
    // Round-2 finding F: single quotes and no space.
    assert!(common::has_bare_module_specifier(
        "import { invoke } from'@tauri-apps/api/core';"
    ));
    assert!(!common::has_bare_module_specifier(
        "import { main } from './local.js';"
    ));
}
