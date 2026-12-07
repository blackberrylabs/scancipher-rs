//! The report surfaces never carry a hardcoded-secret literal of
//! the sink layer (review finding B1): a secret finding goes to the
//! reports as `Evidence::Secret` - (kind, length), never an excerpt -
//! and its stable id hashes a redacted context. The property runs
//! over every sample whose secret the layer detects, through every
//! serialized surface: the JSON model, SARIF, CBOM and the stable
//! ids. Runs only with the `sink` feature: without it the layer does
//! not exist and the engine's own secret contract has its tests.

#![cfg(feature = "sink")]

use std::path::PathBuf;

use scancipher_core::export::{to_cbom, to_sarif};
use scancipher_core::models::{Evidence, Location};
use scancipher_core::scan::{ScanOptions, scan_repo};
use serde_json::to_string;

/// One sample: a file name, its content, the material the layer
/// must detect, and whether the material is SECRET - a hardcoded
/// key, which must never be printed - or an IV, which the reports
/// show the way the token layer's own findings do.
struct Sample {
    name: &'static str,
    text: &'static str,
    literal: &'static str,
    secret: bool,
}

/// The samples cover the layer's families across ecosystems: a key
/// role at a call (the reviewer's own reproducer), a decoded IV
/// literal, a map entry, a seed family, a converted Rust constant
/// and a Go byte-slice key.
fn samples() -> Vec<Sample> {
    vec![
        Sample {
            name: "hmac.js",
            text: "const h = crypto.createHmac(\"sha256\", \"Zq9!vT2#pL8@mN4$\");\n",
            literal: "Zq9!vT2#pL8@mN4$",
            secret: true,
        },
        Sample {
            name: "decipher.js",
            text: "const d = crypto.createDecipheriv(\n  \"bf-cbc\",\n  Buffer.from(keyHex, \"hex\"),\n  Buffer.from(\"MDAwMDAwMDAwMDAwMDAw\", \"hex\")\n);\n",
            literal: "MDAwMDAwMDAwMDAwMDAw",
            secret: false,
        },
        Sample {
            name: "keys.py",
            text: "CHANNEL_KEYS = {\n  alpha: \"alpha-only-shared-secret\",\n}\n",
            literal: "alpha-only-shared-secret",
            secret: true,
        },
        Sample {
            name: "seed.py",
            text: "BOARD_SEED = \"seed-98765432\"\nrandom.seed(BOARD_SEED)\n",
            literal: "seed-98765432",
            secret: true,
        },
        Sample {
            name: "signing.rs",
            text: "pub(crate) const SIGNING: &'static [u8] = b\"material-98765432\";\n\nfn sign() {\n    let mut mac = Hmac::<Sha256>::new_from_slice(SIGNING).unwrap();\n    mac.update(b\"msg\");\n}\n",
            literal: "material-98765432",
            secret: true,
        },
        Sample {
            name: "go_key.go",
            text: "package main\n\nfunc seal() {\n    block, _ := aes.NewCipher([]byte(\"0123456789abcdef\"))\n    _ = block\n}\n",
            literal: "0123456789abcdef",
            secret: true,
        },
    ]
}

/// A temporary corpus root holding the samples.
fn corpus_root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("scancipher-sink-redaction-{tag}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the temp corpus creates");
    for sample in samples() {
        std::fs::write(dir.join(sample.name), sample.text).expect("the sample writes");
    }
    dir
}

/// No surface of the report - the JSON model, SARIF, CBOM or the
/// stable ids - contains one of the layer's hardcoded-secret
/// literals; every secret finding carries redacted evidence.
#[test]
fn no_report_surface_carries_a_sink_secret_literal() {
    let root = corpus_root("surfaces");
    let report = scan_repo(
        &root,
        &ScanOptions {
            jobs: 1,
            progress: None,
        },
    )
    .expect("the corpus scans");
    let _ = std::fs::remove_dir_all(&root);

    // The layer detected every secret sample: the property runs
    // over real findings, not over an empty report.
    let secret_items: Vec<_> = report
        .items
        .iter()
        .filter(|item| item.rule_id.starts_with("SINK-") && item.category == "hardcoded-secret")
        .collect();
    for sample in samples().iter().filter(|sample| sample.secret) {
        assert!(
            secret_items.iter().any(|item| matches!(&item.location,
                Location::Code { file, .. } if file == sample.name)),
            "the secret of {} is detected, got {:?}",
            sample.name,
            report
                .items
                .iter()
                .map(|item| (item.rule_id.clone(), item.category.clone()))
                .collect::<Vec<_>>()
        );
    }
    for item in &secret_items {
        match &item.location {
            Location::Code { file, .. } => {
                assert!(
                    samples().iter().any(|sample| sample.name == file),
                    "unexpected file {file}"
                );
            }
            Location::Network { .. } => panic!("a code scan has no network items"),
        }
        // The evidence is the redacted pair, never an excerpt.
        match &item.evidence {
            Some(Evidence::Secret { kind, .. }) => {
                assert!(kind.starts_with("hardcoded-"), "kind {kind}");
            }
            other => panic!("a sink secret carries Secret evidence, got {other:?}"),
        }
    }

    // The serialized surfaces never contain a secret literal.
    let json = to_string(&report).expect("the model serializes");
    let sarif = to_string(&to_sarif(&report)).expect("SARIF serializes");
    let cbom = to_string(&to_cbom(&report)).expect("CBOM serializes");
    for sample in samples().iter().filter(|sample| sample.secret) {
        for (surface, text) in [("json", &json), ("sarif", &sarif), ("cbom", &cbom)] {
            assert!(
                !text.contains(sample.literal),
                "the {surface} surface must not carry the secret of {}",
                sample.name
            );
        }
        for item in &secret_items {
            assert!(
                !item.id.contains(sample.literal),
                "the stable id must not carry the secret"
            );
        }
    }

    // The redacted context keeps the id stable for the same slot
    // while the bytes never enter the digest: two scans of the same
    // corpus agree on every id.
    let root = corpus_root("stability");
    let second = scan_repo(
        &root,
        &ScanOptions {
            jobs: 1,
            progress: None,
        },
    )
    .expect("the corpus scans again");
    let _ = std::fs::remove_dir_all(&root);
    let first_ids: Vec<&str> = report.items.iter().map(|item| item.id.as_str()).collect();
    let second_ids: Vec<&str> = second.items.iter().map(|item| item.id.as_str()).collect();
    assert_eq!(first_ids, second_ids, "the ids are stable across scans");
}

/// One scan of the given files, in a directory of its own under the
/// target's temporary directory.
fn scan_files(tag: &str, files: &[(String, String)]) -> scancipher_core::models::ScanReport {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(tag);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the temp corpus creates");
    for (name, text) in files {
        std::fs::write(dir.join(name), text).expect("the sample writes");
    }
    let report = scan_repo(
        &dir,
        &ScanOptions {
            jobs: 1,
            progress: None,
        },
    )
    .expect("scans");
    let _ = std::fs::remove_dir_all(&dir);
    report
}

/// A neighboring finding quotes the same call or line as the secret:
/// its excerpt must not repeat the material. Multibyte material
/// after the anchor must not split a character either (it used to
/// panic in the stable-id redaction and drop the whole file).
#[test]
fn neighboring_excerpts_and_multibyte_material_stay_redacted() {
    const SECRET: &str = "Zq9!vT2#pL8@mN4$";
    let wide = "\u{e9}\u{65e5}\u{672c}".repeat(9);
    let files = vec![
        (
            "call.js".to_string(),
            format!("crypto.createCipheriv(\"aes-128-cbc\", \"{SECRET}\", Buffer.alloc(16));\n"),
        ),
        (
            "named.js".to_string(),
            format!(
                "const k = \"{SECRET}\";\ncrypto.createCipheriv(\"aes-128-cbc\", k, Buffer.alloc(16));\n"
            ),
        ),
        (
            "wide.js".to_string(),
            format!("const k = \"{wide}\"; crypto.createHmac(\"sha256\", k);\n"),
        ),
    ];
    let report = scan_files("neighbors", &files);
    assert_eq!(report.files_skipped, 0, "no file is lost to a panic");
    let json = to_string(&report).expect("the model serializes");
    let sarif = to_string(&to_sarif(&report)).expect("SARIF serializes");
    let cbom = to_string(&to_cbom(&report)).expect("CBOM serializes");
    for text in [json, sarif, cbom] {
        assert!(!text.contains("Zq9!"), "{text}");
        assert!(!text.contains(&wide), "{text}");
    }
}

/// A finding born on a declaration and an engine or token finding on
/// the consuming line, same category, same value: one item.
#[test]
fn declaration_and_call_line_findings_collapse() {
    let files = vec![(
        "Seal.java".to_string(),
        "class A {\n    void seal() throws Exception {\n        byte[] material = new byte[16];\n        Object spec = new IvParameterSpec(material);\n    }\n}\n".to_string(),
    )];
    let report = scan_files("collapse", &files);
    let weak: Vec<_> = report
        .items
        .iter()
        .filter(|item| item.category == "weak-iv")
        .map(|item| item.rule_id.clone())
        .collect();
    assert_eq!(weak.len(), 1, "one fact, one finding: {weak:?}");
}

/// No input drops a file: the whole per-file pipeline, report
/// building included, over pseudo-random multibyte soup.
#[test]
fn random_files_are_never_dropped() {
    const SOUP: &[&str] = &[
        "const ",
        "key",
        "iv",
        "k",
        " = ",
        "\"0123456789abcdef\"",
        "\"\u{65e5}\u{672c}\u{8a9e}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\"",
        "crypto.createHmac(\"sha256\", ",
        "crypto.createCipheriv(\"aes-128-cbc\", ",
        "Buffer.alloc(16)",
        ")",
        "(",
        ";",
        ",",
        "\n",
        "{",
        "}",
        "[",
        "]",
        ".",
        "+",
        "`${",
        "\u{e9}",
        "\u{3000}",
        ":",
        "// ",
        "/*",
    ];
    let mut state = 0x5eed_9876u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as usize
    };
    let files: Vec<(String, String)> = (0..600)
        .map(|index| {
            let mut text = String::from("crypto.createHmac(\"sha256\", ");
            for _ in 0..next() % 60 {
                text.push_str(SOUP[next() % SOUP.len()]);
            }
            (format!("f{index}.js"), text)
        })
        .collect();
    let report = scan_files("soup", &files);
    assert_eq!(report.files_skipped, 0);
}
