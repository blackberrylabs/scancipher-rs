//! No report surface carries a literal a finding is not about: an
//! evidence excerpt keeps algorithm spellings and replaces every
//! other string, byte or char literal. Runs in every feature state.
//! The MCP responses drop pattern excerpts altogether (tested in the
//! mcp crate) and the text report prints no evidence (cli tests).

use std::path::PathBuf;

use scancipher_core::export::{to_cbom, to_sarif};
use scancipher_core::models::{Evidence, ScanReport};
use scancipher_core::scan::{ScanOptions, scan_repo};

fn scan_files(tag: &str, files: &[(String, String)]) -> ScanReport {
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
    assert_eq!(report.files_skipped, 0, "no file is lost to a panic");
    report
}

fn excerpts(report: &ScanReport) -> Vec<(String, String)> {
    report
        .items
        .iter()
        .filter_map(|item| match &item.evidence {
            Some(Evidence::Pattern { excerpt }) => Some((item.rule_id.clone(), excerpt.clone())),
            _ => None,
        })
        .collect()
}

/// The serialized surfaces and the raw excerpts (before escaping).
fn surfaces(report: &ScanReport) -> Vec<String> {
    let mut out = vec![
        serde_json::to_string(report).expect("JSON"),
        serde_json::to_string(&to_sarif(report)).expect("SARIF"),
        serde_json::to_string(&to_cbom(report)).expect("CBOM"),
    ];
    out.extend(excerpts(report).into_iter().map(|(_, excerpt)| excerpt));
    out
}

fn assert_absent(report: &ScanReport, needle: &str) {
    for surface in surfaces(report) {
        assert!(!surface.contains(needle), "{needle:?} leaks: {surface}");
    }
}

#[cfg(feature = "tree")]
#[test]
fn a_key_literal_beside_the_algorithm_is_not_quoted() {
    let report = scan_files(
        "excerpt-reproducer",
        &[(
            "app.js".to_string(),
            "const crypto = require(\"crypto\");\nconst c = crypto.createCipheriv(\"aes-128-cbc\", \"Zq9!vT2#pL8@mN4$\", Buffer.alloc(16));\n"
                .to_string(),
        )],
    );
    assert_absent(&report, "Zq9");
    let excerpts = excerpts(&report);
    assert!(
        excerpts
            .iter()
            .any(|(rule, excerpt)| rule == "TOK-IV-WEAK-IV"
                && excerpt.contains("createCipheriv")
                && excerpt.contains("aes-128-cbc")
                && excerpt.contains("\"<literal>\"")),
        "{excerpts:?}"
    );
}

/// Equivalent shapes in other languages, plus lexing traps: each file
/// with the material it must not show.
#[test]
fn call_shapes_in_every_language_keep_their_literals_to_themselves() {
    let shapes: &[(&str, &str, &str)] = &[
        (
            "Key.java",
            "class A { void f() throws Exception { Cipher c = Cipher.getInstance(\"DES\"); c.init(1, new SecretKeySpec(\"k3y-l1ter4l-value\".getBytes(), \"AES\"), new IvParameterSpec(\"k3y-l1ter4l-value\".getBytes())); } }\n",
            "k3y-l1ter",
        ),
        (
            "key.go",
            "package main\nfunc f() { block, _ := aes.NewCipher([]byte(\"0123456789abcdef\")); des.NewCipher([]byte(\"0123456789abcdef\")); cipher.NewCBCEncrypter(block, []byte(\"0123456789abcdef\")) }\n",
            "0123456789",
        ),
        (
            "key.py",
            "cipher = AES.new(b\"sixteen byte key\", AES.MODE_CBC, b\"sixteen byte key\")\ncipher = AES.new(b\"sixteen byte key\", AES.MODE_ECB)\n",
            "sixteen",
        ),
        (
            "Key.cs",
            "class A { void F() { var d = DES.Create(); d.Key = Encoding.UTF8.GetBytes(@\"Qx\"\"Zj-material\"); d.IV = Encoding.UTF8.GetBytes(\"Qx-Zj-material\"); } }\n",
            "Zj-material",
        ),
        (
            "key.rs",
            "fn f<'a>(x: &'a [u8]) { let c = Cipher::des_cbc(); encrypt(c, br#\"Qx\"Zj-material\"#, Some(b\"Qx-Zj-material\"), x); }\n",
            "Zj-material",
        ),
        (
            "multi.js",
            "const c = crypto.createCipheriv(\n  \"aes-128-cbc\", // don't rotate\n  'Qx-Zj-material',\n  Buffer.alloc(16)\n);\nx.replace(/'/g, crypto.createHash(\"md5\").update('Qx-Zj-material'));\n",
            "Zj-material",
        ),
        (
            "bytes.go",
            "package main\nfunc f() { cipher.NewCBCEncrypter(des.NewCipher([]byte{0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae}), []byte{0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae}) }\n",
            "0x7e",
        ),
    ];
    for (name, text, material) in shapes {
        let report = scan_files(
            &format!("excerpt-shape-{name}"),
            &[(name.to_string(), text.to_string())],
        );
        assert!(!excerpts(&report).is_empty(), "{name} yields an excerpt");
        assert_absent(&report, material);
    }
}

/// Property: whatever literal is spliced into a known call shape, no
/// window of it reaches a surface. Deterministic generator; the
/// alphabet cannot compose an algorithm spelling.
#[test]
fn random_literals_never_reach_a_surface() {
    const ALPHABET: &[char] = &[
        'Q', 'Z', 'J', 'q', 'z', 'j', '7', '9', '!', '#', '@', '-', ' ',
    ];
    const SHAPES: &[(&str, &str)] = &[
        (
            "js",
            "const c = crypto.createCipheriv(\"aes-128-cbc\", \"{}\", Buffer.alloc(16));",
        ),
        (
            "js",
            "const c = crypto.createCipheriv('des-ede3-cbc', '{}', '{}');",
        ),
        ("js", "const h = crypto.createHmac(`sha1`, `{}`);"),
        (
            "py",
            "c = AES.new(b\"{}\", AES.MODE_CBC, iv=b'{}')\nh = hashlib.new(\"md5\", b\"{}\")",
        ),
        (
            "java",
            "class A { Object k = new IvParameterSpec(\"{}\".getBytes()); Object c = Cipher.getInstance(\"DES\", \"{}\"); }",
        ),
        (
            "go",
            "package main\nfunc f() { des.NewCipher([]byte(\"{}\")); rsa.GenerateKey(\"{}\", 1024) }",
        ),
        (
            "cs",
            "class A { void F() { DES.Create().IV = Encoding.UTF8.GetBytes(\"{}\"); } }",
        ),
        (
            "rs",
            "fn f() { encrypt(Cipher::des_cbc(), b\"{}\", Some(b\"{}\"), r\"{}\"); }",
        ),
        (
            "php",
            "<?php openssl_encrypt($d, 'des-cbc', '{}', 0, '{}');",
        ),
        (
            "rb",
            "c = OpenSSL::Cipher.new('des-cbc'); c.key = %q({}); c.iv = '{}'",
        ),
        (
            "c",
            "void f() { DES_set_key(\"{}\", &ks); EVP_EncryptInit(ctx, EVP_des_cbc(), \"{}\", \"{}\"); }",
        ),
        (
            "kt",
            "val c = Cipher.getInstance(\"DES\"); val iv = IvParameterSpec(\"{}\".toByteArray())",
        ),
    ];
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move |bound: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % bound as u64) as usize
    };
    let mut files = Vec::new();
    let mut literals = Vec::new();
    for round in 0..12 {
        for (index, (extension, shape)) in SHAPES.iter().enumerate() {
            let mut text = String::new();
            for (position, part) in shape.split("{}").enumerate() {
                if position > 0 {
                    // Up to 100 characters: past the excerpt cut.
                    let length = 8 + next(if round % 3 == 0 { 92 } else { 20 });
                    let literal: String = (0..length)
                        .map(|_| ALPHABET[next(ALPHABET.len())])
                        .collect();
                    literals.push(literal.clone());
                    text.push_str(&literal);
                }
                text.push_str(part);
            }
            files.push((format!("s{round}_{index}.{extension}"), text + "\n"));
        }
    }
    let report = scan_files("excerpt-property", &files);
    assert!(excerpts(&report).len() > 80, "the property is not vacuous");
    let surfaces = surfaces(&report).join("\n");
    for literal in literals {
        for window in literal.as_bytes().windows(6) {
            let window = std::str::from_utf8(window).expect("ASCII alphabet");
            // A window of blanks and dashes is not recognizable.
            if window.bytes().filter(u8::is_ascii_alphanumeric).count() < 3 {
                continue;
            }
            assert!(
                !surfaces.contains(window),
                "{window:?} of {literal:?} leaks"
            );
        }
    }
}
