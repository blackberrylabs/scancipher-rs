//! Where a value finding sits (docs/arbitration-anchoring.md): on the
//! line that introduces the value, through `scan_repo`.

#![cfg(feature = "tree")]

use scancipher_core::models::Location;
use scancipher_core::scan::{ScanOptions, scan_repo};

/// The lines of one category reported on one file.
fn lines_of(file: &str, text: &str, category: &str) -> Vec<u32> {
    let dir = std::env::temp_dir().join(format!(
        "scancipher-anchoring-{}-{}",
        std::process::id(),
        std::thread::current()
            .name()
            .unwrap_or("t")
            .replace(':', "-")
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the sample directory");
    std::fs::write(dir.join(file), text).expect("the sample");
    let report = scan_repo(&dir, &ScanOptions::default()).expect("the sample scans");
    std::fs::remove_dir_all(&dir).expect("the sample directory goes");
    let mut lines: Vec<u32> = report
        .items
        .iter()
        .filter(|item| item.category == category)
        .filter_map(|item| match &item.location {
            Location::Code { line, .. } => Some(*line),
            _ => None,
        })
        .collect();
    lines.sort_unstable();
    lines
}

#[test]
fn go_zero_nonce_sealed_sits_on_the_allocation() {
    let text = "package main\n\nimport \"crypto/cipher\"\n\nfunc seal(gcm cipher.AEAD, plain []byte) []byte {\n\tnonce := make([]byte, gcm.NonceSize())\n\treturn gcm.Seal(nonce, nonce, plain, nil)\n}\n";
    assert_eq!(lines_of("a.go", text, "weak-iv"), [6]);
}

/// A fill of a same-named buffer in another function says nothing
/// about this one.
#[test]
fn go_a_sibling_fill_does_not_hold_the_finding_at_the_call() {
    let text = "package main\n\nimport (\n\t\"crypto/cipher\"\n\t\"crypto/rand\"\n)\n\nfunc fresh(gcm cipher.AEAD, plain []byte) []byte {\n\tnonce := make([]byte, 12)\n\trand.Read(nonce)\n\treturn gcm.Seal(nil, nonce, plain, nil)\n}\n\nfunc fixed(gcm cipher.AEAD, plain []byte) []byte {\n\tnonce := make([]byte, 12)\n\treturn gcm.Seal(nil, nonce, plain, nil)\n}\n";
    assert_eq!(lines_of("a.go", text, "weak-iv"), [15]);
}

#[test]
fn java_static_iv_is_reported_once_on_its_declaration() {
    let text = "class A {\n    private static final byte[] FIXED_IV = {0, 1, 2, 3, 4, 5, 6, 7};\n\n    void one(Cipher c, Key k) throws Exception {\n        c.init(1, k, new IvParameterSpec(FIXED_IV));\n    }\n\n    void two(Cipher c, Key k) throws Exception {\n        c.init(2, k, new IvParameterSpec(FIXED_IV));\n    }\n}\n";
    assert_eq!(lines_of("A.java", text, "weak-iv"), [2]);
}

#[test]
fn python_iv_constant_sits_on_the_constant() {
    let text = "from Crypto.Cipher import AES\n\nSTATIC_IV = b\"0123456789abcdef\"\n\ndef seal(key, data):\n    cipher = AES.new(key, AES.MODE_CBC, STATIC_IV)\n    return cipher.encrypt(data)\n";
    assert_eq!(lines_of("a.py", text, "weak-iv"), [3]);
}

#[test]
fn js_module_constant_iv_sits_on_the_constant() {
    let text = "const crypto = require('crypto');\nconst SEED_BYTES = Buffer.from('0123456789abcdef');\n\nfunction seal(key) {\n  return crypto.createCipheriv('aes-256-cbc', key, SEED_BYTES);\n}\n";
    assert_eq!(lines_of("a.js", text, "weak-iv"), [2]);
}

#[test]
fn csharp_iv_setter_of_a_constant_sits_on_the_constant() {
    let text = "using System.Security.Cryptography;\n\nclass A {\n    private static readonly byte[] LegacyIv = { 1, 2, 3, 4, 5, 6, 7, 8 };\n\n    void F() {\n        var aes = Aes.Create();\n        aes.IV = LegacyIv;\n    }\n}\n";
    assert_eq!(lines_of("A.cs", text, "weak-iv"), [4]);
}

/// The seed constant is no weakness until something is seeded with it:
/// the finding stays on the seeding call. Only the sink layer reads a
/// seed through a name.
#[cfg(feature = "sink")]
#[test]
fn python_fixed_seed_constant_stays_on_the_seeding_call() {
    let text = "import random\n\nSAMPLE_SEED = 20180417\n\ndef draw():\n    random.seed(SAMPLE_SEED)\n    return random.random()\n";
    assert!(lines_of("a.py", text, "insecure-randomness").contains(&6));
    assert!(!lines_of("a.py", text, "insecure-randomness").contains(&3));
}

#[test]
fn an_inline_value_stays_on_its_call() {
    let text = "class A {\n    void f(Cipher c, Key k) throws Exception {\n        c.init(1, k, new IvParameterSpec(new byte[16]));\n    }\n}\n";
    assert_eq!(lines_of("A.java", text, "weak-iv"), [3]);
}

/// Using a key as an IV is a weakness born at the use, not where the
/// key is declared.
#[test]
fn a_key_used_as_iv_stays_on_the_use() {
    let text = "require 'openssl'\n\nLEGACY_DES_KEY = 'deskey!!'\n\ndef seal\n  cipher = OpenSSL::Cipher.new('des-cbc')\n  cipher.iv = LEGACY_DES_KEY\nend\n";
    assert_eq!(lines_of("a.rb", text, "weak-iv"), [7]);
}

/// A mode-named call does not say which argument is the IV: a provider
/// name must not receive the finding on its own declaration.
#[test]
fn a_mode_named_call_does_not_move_to_another_argument() {
    let text = "class A {\n    private static final String PROVIDER = \"BC\";\n\n    Cipher f() throws Exception {\n        return Cipher.getInstance(\"AES/GCM/NoPadding\", PROVIDER);\n    }\n}\n";
    assert!(!lines_of("A.java", text, "weak-iv").contains(&2));
}

/// The two layers may stop at different links of a chain of
/// constants: the chain still yields one finding.
#[test]
fn a_chain_of_constants_is_one_finding() {
    let text = "const crypto = require('crypto');\nconst IV_HEX = '000102030405060708090a0b0c0d0e0f';\nconst iv = Buffer.from(IV_HEX, 'hex');\n\nfunction seal(key) {\n  return crypto.createCipheriv('aes-256-cbc', key, iv);\n}\n";
    // Line 2 is the line engine's own named-constant rule; the call
    // adds nothing.
    assert_eq!(lines_of("a.js", text, "weak-iv"), [2, 3]);
}
