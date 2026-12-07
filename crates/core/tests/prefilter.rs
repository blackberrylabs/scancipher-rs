//! Soundness of the literal prefilter: no rule may match a line, a
//! file or a language the prefilter rejects. The property is checked
//! line by line against the raw regexes - compiled straight from the
//! embedded patterns - over every scannable file of the labeled,
//! healthy, recall, holdout, holdout2, blind and blind2 corpora, so
//! a prefilter that would silently drop a detection fails here, not
//! in the field.

use std::path::{Path, PathBuf};

use regex::Regex;
use scancipher_core::rules::{
    Engine, KNOWN_LANGUAGES, Profile, SYNTHETIC_TREE_ANALYSES, load_rules,
};

fn corpus_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus")
        .join(name)
}

/// The language bucket of a corpus file, mirroring the scanner's
/// extension mapping for the corpus's own extensions.
fn language_of(path: &Path) -> Option<&'static str> {
    match path.extension().and_then(|e| e.to_str()) {
        Some("py") => Some("py"),
        Some("js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx") => Some("js"),
        Some("java") => Some("java"),
        Some("go") => Some("go"),
        Some("rs") => Some("rs"),
        Some("cs") => Some("cs"),
        Some("c" | "h" | "cpp" | "hpp" | "cc") => Some("c"),
        Some("php") => Some("php"),
        Some("rb") => Some("rb"),
        Some("kt") => Some("kt"),
        Some("pem" | "key" | "crt" | "cer" | "pub") => Some("material"),
        Some("yml" | "yaml" | "json" | "properties" | "ini" | "toml" | "sh" | "env" | "conf") => {
            Some("config")
        }
        Some(_) => None,
        None => None,
    }
}

/// True when the rule applies to the language: an empty language list
/// is the language-agnostic bucket, a non-empty one only its bucket.
fn applies_to(rule: &scancipher_core::rules::Rule, language: &str) -> bool {
    rule.languages.is_empty() || rule.languages.iter().any(|l| l == language)
}

/// Every file of a corpus, recursively.
fn files_of(corpus: &str) -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    walk(&corpus_path(corpus), &mut files);
    files.sort();
    files
}

/// The prefilter must keep every line a rule of the language (or of
/// the language-agnostic bucket) can match: a rejection is only
/// sound when no regex could have matched anything.
#[test]
fn prefilter_never_rejects_a_matching_line() {
    let engine = Engine::from_embedded().expect("the engine builds");
    // The engine under the default profile leaves profile-scoped
    // rules out; the brute-force side must apply the same filter or
    // it would demand matches the engine never promised.
    let rules: Vec<_> = load_rules()
        .expect("embedded rules load")
        .into_iter()
        // The synthetic-only analyses never sit in a scan bucket:
        // their patterns run on text the tree pass synthesizes, so
        // the line prefilter neither gates them nor promises their
        // matches.
        .filter(|rule| {
            Profile::Default.includes(&rule.profiles)
                && rule
                    .tree
                    .as_ref()
                    .is_none_or(|tree| !SYNTHETIC_TREE_ANALYSES.contains(&tree.analysis.as_str()))
        })
        .collect();
    let compiled: Vec<(String, Regex)> = rules
        .iter()
        .map(|rule| {
            (
                rule.id.clone(),
                Regex::new(&rule.pattern).expect("the pattern compiled at load"),
            )
        })
        .collect();
    let mut checked = 0u32;
    let mut matched = 0u32;
    for corpus in [
        "labeled", "healthy", "recall", "holdout", "holdout2", "blind", "blind2",
    ] {
        for file in files_of(corpus) {
            let Some(language) = language_of(&file) else {
                continue;
            };
            let Ok(text) = std::fs::read_to_string(&file) else {
                continue;
            };
            for line in text.lines() {
                for (id, regex) in &compiled {
                    let rule = rules
                        .iter()
                        .find(|rule| &rule.id == id)
                        .expect("the rule table is unique");
                    if !applies_to(rule, language) {
                        continue;
                    }
                    checked += 1;
                    if regex.is_match(line) {
                        matched += 1;
                        assert!(
                            engine.may_match(language, line),
                            "the prefilter rejects a line matching {id} as {language}: {line}"
                        );
                    }
                }
            }
            // File level: a file with a matching line passes too.
            if text.lines().any(|line| {
                compiled.iter().any(|(id, regex)| {
                    let rule = rules.iter().find(|rule| &rule.id == id).expect("unique");
                    applies_to(rule, language) && regex.is_match(line)
                })
            }) {
                assert!(
                    engine.may_match(language, &text),
                    "the prefilter rejects a matching file: {}",
                    file.display()
                );
            }
        }
    }
    assert!(checked > 100_000, "the corpus walk covered enough lines");
    assert!(matched > 100, "the corpus walk saw enough real matches");
}

/// The prefilter must reject a text no rule of any language can
/// match: the whole point of the gate is that ordinary code never
/// reaches the regexes.
#[test]
fn prefilter_rejects_ordinary_code() {
    let engine = Engine::from_embedded().expect("the engine builds");
    let clean = "def handler(payload):\n    items = [i * 2 for i in range(20)]\n    total = sum(items)\n    return total\n";
    for language in KNOWN_LANGUAGES {
        assert!(
            !engine.may_match(language, clean),
            "ordinary code must not pass the {language} prefilter"
        );
    }
}

/// Cross-language isolation: a rule scoped to one language does not
/// open the gate of another language, and the per-line pass of that
/// other language does not fire it either.
#[test]
fn language_scoped_rules_stay_in_their_bucket() {
    let engine = Engine::from_embedded().expect("the engine builds");
    // MD5-CALL is language-agnostic: it passes and fires.
    assert!(engine.may_match("py", "h = hashlib.md5(data)\n"));
    assert_eq!(engine.scan_line("py", "h = hashlib.md5(data)").len(), 1);
    // The Java-scoped rule on a JCA call passes and fires as java.
    // The py prefilter may still open - the generic MD5 rule's
    // clauses (`md` and `5`) are satisfied by the word MD5, and the
    // prefilter only ever over-approximates - but the py per-line
    // pass must find nothing: the java-scoped rule is not in the py
    // bucket, and no generic rule matches the line.
    let jca = "MessageDigest.getInstance(\"MD5\")";
    assert!(engine.may_match("java", jca));
    assert_eq!(engine.scan_line("java", jca).len(), 1);
    assert!(engine.scan_line("py", jca).is_empty());
}
