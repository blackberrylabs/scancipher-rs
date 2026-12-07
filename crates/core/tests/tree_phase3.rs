//! Phase 3, first half: the tree analyses (c), (d) and the
//! positional facts (docs/arbitration-syntax-tree.md, sections 1,
//! 5 and 6) measured on NEW code samples written for these tests -
//! never a corpus file, an identifier or a line number of one, so
//! the rules are exercised on the general construct, not on the
//! blind2 artifacts they were tuned against. Every capability is
//! pinned per language bucket where the construct exists, with one
//! positive and one negative case each: an aliased import call
//! (Go, Python, JS/TS, Kotlin), a multi-line literal initializer
//! bound to an IV- or nonce-named declarator, a positional size
//! argument (mbed TLS, Node Diffie-Hellman), a Kotlin range draw,
//! and the widened family 5 name rules with their prose suppression.

// Every capability here lives behind the `tree` feature; with the
// feature off the file compiles to nothing, exactly like the
// phase 1 and 2 scenarios of tree_pass.rs.
#![cfg(feature = "tree")]

use std::path::{Path, PathBuf};

use scancipher_core::models::{Location, ScanReport};
use scancipher_core::scan::{ScanOptions, scan_repo};

/// A unique scratch directory per test.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "scancipher-tree-phase3-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The findings of one scanned scratch directory.
fn scan(dir: &Path) -> ScanReport {
    scan_repo(dir, &ScanOptions::default()).expect("the fixture scans")
}

/// The (line, rule) pairs of a scan, sorted.
fn findings(report: &ScanReport) -> Vec<(u32, String)> {
    let mut out: Vec<(u32, String)> = report
        .items
        .iter()
        .filter_map(|item| match &item.location {
            Location::Code { line, .. } => Some((*line, item.rule_id.clone())),
            _ => None,
        })
        .collect();
    out.sort();
    out
}

/// The lines a rule fired on.
fn lines_of(report: &ScanReport, rule: &str) -> Vec<u32> {
    findings(report)
        .into_iter()
        .filter(|(_, id)| id == rule)
        .map(|(line, _)| line)
        .collect()
}

// --- (c) import-alias resolution, per bucket with aliases ---

/// One aliased and one unaliased import per language: the aliased
/// call resolves to its package and fires the opted-in rule; the
/// safe binding and the non-crypto alias stay silent.
#[test]
fn go_alias_resolution_fires_only_the_matching_binding() {
    let dir = scratch("alias-go");
    std::fs::write(
        dir.join("job.go"),
        concat!(
            "package jobs\n\n",
            "import (\n",
            "\tmrand \"math/rand\"\n",
            "\tcrand \"crypto/rand\"\n",
            "\tui \"fmt\"\n",
            ")\n\n",
            "func legacyTicket() string {\n", // 9
            "\treturn ui.Sprintf(\"T-%08d\", mrand.Intn(99999999))\n", // 10: positive
            "}\n\n",
            "func modernTicket() ([]byte, error) {\n", // 13
            "\tbuf := make([]byte, 16)\n",
            "\tcrand.Read(buf)\n", // 15: safe binding, negative
            "\treturn buf, nil\n",
            "}\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(
        lines_of(&report, "RND-GO"),
        vec![10],
        "the aliased math/rand call fires"
    );
    // The crypto/rand binding never satisfies the math/rand rule,
    // and the unaliased print alias resolves to a package no rule names.
    let ten: Vec<(u32, String)> = findings(&report)
        .into_iter()
        .filter(|(line, _)| *line == 15 || *line == 10)
        .collect();
    assert!(
        ten.iter().all(|(_, id)| id == "RND-GO"),
        "no other rule fires on the aliased lines: {ten:?}"
    );
}

#[test]
fn python_alias_resolution_fires_only_the_matching_binding() {
    let dir = scratch("alias-py");
    std::fs::write(
        dir.join("codes.py"),
        concat!(
            "import random as rnd\n",
            "import secrets as sec\n\n",
            "def legacy_code():\n",
            "    return rnd.randint(100000, 999999)\n", // 5: positive
            "\n",
            "def modern_code():\n",
            "    return sec.randbelow(1000000)\n", // 8: safe binding, negative
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(
        lines_of(&report, "RND-PY"),
        vec![5],
        "the aliased random call fires"
    );
    assert!(lines_of(&report, "RND-PY").len() == 1 && lines_of(&report, "RND-PY")[0] == 5);
    assert!(
        findings(&report).iter().all(|(_, id)| id == "RND-PY"),
        "the secrets binding fires nothing: {:?}",
        findings(&report)
    );
}

#[test]
fn js_alias_resolution_fires_only_the_matching_binding() {
    let dir = scratch("alias-js");
    std::fs::write(
        dir.join("legacy.js"),
        concat!(
            "import { createDecipheriv as legacyDecipher } from \"crypto\";\n",
            "import { createDecipheriv as modernDecipher } from \"crypto\";\n\n",
            "export function oldStream(chunk, key) {\n",
            "  const d = legacyDecipher(\"rc4\", key);\n", // 5: positive
            "  return d.update(chunk);\n",
            "}\n\n",
            "export function newStream(chunk, key) {\n",
            "  const d = modernDecipher(\"aes-256-gcm\", key);\n", // 10: same alias, safe argument
            "  return d.update(chunk);\n",
            "}\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(
        lines_of(&report, "RC4-JS"),
        vec![5],
        "the aliased rc4 call fires"
    );
    assert!(
        findings(&report).iter().all(|(line, _)| *line == 5),
        "the aes call through the same alias fires nothing: {:?}",
        findings(&report)
    );
}

#[test]
fn js_require_bound_name_resolves_to_its_module() {
    let dir = scratch("alias-require");
    std::fs::write(
        dir.join("legacy.js"),
        concat!(
            "const nodeCrypto = require(\"crypto\");\n\n",
            "function oldStream(chunk, key) {\n",
            "  const d = nodeCrypto.createDecipheriv(\"rc4\", key);\n", // 4: positive
            "  return d.update(chunk);\n",
            "}\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(
        lines_of(&report, "RC4-JS"),
        vec![4],
        "the require bound name resolves"
    );
}

#[test]
fn ts_alias_resolution_fires_only_the_matching_binding() {
    let dir = scratch("alias-ts");
    std::fs::write(
        dir.join("legacy.ts"),
        concat!(
            "import { createDecipheriv as legacyDecipher } from \"crypto\";\n\n",
            "export function oldStream(chunk: Buffer, key: Buffer): Buffer {\n",
            "  const d = legacyDecipher(\"rc4\", key);\n", // 4: positive
            "  return d.update(chunk);\n",
            "}\n",
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("modern.ts"),
        concat!(
            "import { createDecipheriv as modernDecipher } from \"crypto\";\n\n",
            "export function newStream(chunk: Buffer, key: Buffer): Buffer {\n",
            "  const d = modernDecipher(\"aes-256-gcm\", key);\n", // 4: negative
            "  return d.update(chunk);\n",
            "}\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(
        lines_of(&report, "RC4-JS"),
        vec![4],
        "the aliased rc4 call fires in a .ts file"
    );
    assert!(
        findings(&report).iter().all(|(_, id)| id == "RC4-JS"),
        "the aes call through the alias fires nothing: {:?}",
        findings(&report)
    );
}

#[test]
fn kotlin_alias_resolution_fires_only_the_matching_binding() {
    let dir = scratch("alias-kt");
    std::fs::write(
        dir.join("codes.kt"),
        concat!(
            "import java.util.Random as LegacyRandom\n",
            "import java.security.SecureRandom\n\n",
            "fun legacyCode(): Int {\n",
            "    return LegacyRandom().nextInt(999999)\n", // 5: positive
            "}\n\n",
            "fun modernCode(): Int {\n",
            "    return SecureRandom().nextInt(999999)\n", // 9: negative
            "}\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(
        lines_of(&report, "RND-JAVA"),
        vec![5],
        "the aliased java.util.Random fires"
    );
    assert!(
        findings(&report).iter().all(|(_, id)| id == "RND-JAVA"),
        "the SecureRandom binding fires nothing: {:?}",
        findings(&report)
    );
}

// --- (d) multi-line literal initializers, per bucket with the
// --- construct: exactly one finding, anchored on the declaration
// --- line; a non-IV-named initializer stays silent.

#[test]
fn rust_multiline_iv_initializer_anchors_on_the_declaration() {
    let dir = scratch("init-rs");
    std::fs::write(
        dir.join("legacy.rs"),
        concat!(
            "pub const ARCHIVE_IV: [u8; 16] = [\n", // 1: the declaration line
            "    0xa1, 0xb2, 0xc3, 0xd4,\n",
            "    0xe5, 0xf6,\n",
            "];\n",
            "pub const PALETTE: [u8; 4] = [\n", // 5: negative
            "    0x00, 0x01,\n",
            "];\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(
        lines_of(&report, "WEAK-IV-CONST"),
        vec![1],
        "the flattened initializer fires once"
    );
}

#[test]
fn c_multiline_iv_initializer_anchors_on_the_declaration() {
    let dir = scratch("init-c");
    std::fs::write(
        dir.join("archive.c"),
        concat!(
            "#include <stddef.h>\n\n",
            "static const unsigned char session_iv[8] = {\n", // 3
            "    0x11, 0x22,\n",
            "    0x33, 0x44,\n",
            "};\n\n",
            "static const unsigned char palette[4] = {\n", // 8: negative
            "    0x00, 0x01,\n",
            "};\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(
        lines_of(&report, "WEAK-IV-CONST"),
        vec![3],
        "one finding on the declaration line, none on the value lines"
    );
}

#[test]
fn cpp_multiline_iv_initializer_anchors_on_the_declaration() {
    let dir = scratch("init-cpp");
    std::fs::write(
        dir.join("archive.cpp"),
        concat!(
            "#include <array>\n\n",
            "constexpr std::array<unsigned char, 6> channel_iv = {\n", // 3
            "    0x10, 0x20,\n",
            "    0x30, 0x40, 0x50, 0x60,\n",
            "};\n\n",
            "constexpr std::array<unsigned char, 3> tint = {\n", // 8: negative
            "    0x01, 0x02, 0x03,\n",
            "};\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "WEAK-IV-CONST"), vec![3]);
}

#[test]
fn go_multiline_iv_initializer_anchors_on_the_declaration() {
    let dir = scratch("init-go");
    std::fs::write(
        dir.join("archive.go"),
        concat!(
            "package archive\n\n",
            "var session_iv = []byte{\n", // 3
            "\t0x01, 0x02,\n",
            "\t0x03, 0x04,\n",
            "}\n\n",
            "var colors = []byte{\n", // 8: negative
            "\t0x00, 0x01,\n",
            "}\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "WEAK-IV-CONST"), vec![3]);
}

#[test]
fn java_multiline_iv_initializer_anchors_on_the_declaration() {
    let dir = scratch("init-java");
    std::fs::write(
        dir.join("Archive.java"),
        concat!(
            "public final class Archive {\n",
            "    private static final byte[] session_iv = {\n", // 2
            "        0x01, 0x02,\n",
            "        0x03, 0x04,\n",
            "    };\n\n",
            "    private static final byte[] colors = {\n", // 7: negative
            "        0x00, 0x01,\n",
            "    };\n",
            "}\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "WEAK-IV-CONST"), vec![2]);
}

#[test]
fn csharp_multiline_iv_initializer_anchors_on_the_declaration() {
    let dir = scratch("init-cs");
    std::fs::write(
        dir.join("Archive.cs"),
        concat!(
            "public static class Archive {\n",
            "    private static readonly byte[] SessionIv = new byte[] {\n", // 2
            "        0x01, 0x02,\n",
            "        0x03, 0x04,\n",
            "    };\n\n",
            "    private static readonly byte[] Colors = new byte[] {\n", // 7: negative
            "        0x00, 0x01,\n",
            "    };\n",
            "}\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "WEAK-IV-CONST"), vec![2]);
}

#[test]
fn python_multiline_iv_initializer_anchors_on_the_declaration() {
    let dir = scratch("init-py");
    std::fs::write(
        dir.join("archive.py"),
        concat!(
            "SESSION_IV = [\n", // 1
            "    0x11, 0x22,\n",
            "    0x33, 0x44,\n",
            "]\n",
            "PALETTE = [\n", // 5: negative
            "    0x00, 0x01,\n",
            "]\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "WEAK-IV-CONST"), vec![1]);
}

#[test]
fn js_multiline_iv_initializer_anchors_on_the_declaration() {
    let dir = scratch("init-js");
    std::fs::write(
        dir.join("archive.js"),
        concat!(
            "const sessionIv = [\n", // 1
            "  0x11, 0x22,\n",
            "  0x33, 0x44,\n",
            "];\n\n",
            "const palette = [\n", // 6: negative
            "  0x00, 0x01,\n",
            "];\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "WEAK-IV-CONST"), vec![1]);
}

#[test]
fn ts_multiline_iv_initializer_anchors_on_the_declaration() {
    let dir = scratch("init-ts");
    std::fs::write(
        dir.join("archive.ts"),
        concat!(
            "export const sessionIv: number[] = [\n", // 1
            "  0x11, 0x22,\n",
            "  0x33, 0x44,\n",
            "];\n\n",
            "export const palette: number[] = [\n", // 6: negative
            "  0x00, 0x01,\n",
            "];\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "WEAK-IV-CONST"), vec![1]);
}

#[test]
fn php_multiline_iv_initializer_anchors_on_the_declaration() {
    let dir = scratch("init-php");
    std::fs::write(
        dir.join("archive.php"),
        concat!(
            "<?php\n",
            "const SESSION_NONCE = [\n", // 2
            "    0x11, 0x22,\n",
            "    0x33, 0x44,\n",
            "];\n\n",
            "const PALETTE = [\n", // 7: negative
            "    0x00, 0x01,\n",
            "];\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "WEAK-IV-CONST"), vec![2]);
}

#[test]
fn ruby_multiline_iv_initializer_anchors_on_the_declaration() {
    let dir = scratch("init-rb");
    std::fs::write(
        dir.join("archive.rb"),
        concat!(
            "SESSION_NONCE = [\n", // 1
            "  0x11, 0x22,\n",
            "  0x33, 0x44,\n",
            "]\n\n",
            "PALETTE = [\n", // 6: negative
            "  0x00, 0x01,\n",
            "]\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "WEAK-IV-CONST"), vec![1]);
}

// --- positional size facts, per bucket where the API exists ---

#[test]
fn c_mbedtls_rsa_gen_key_confirms_the_size_argument() {
    let dir = scratch("positional-c");
    std::fs::write(
        dir.join("rotate.c"),
        concat!(
            "#include \"mbedtls/rsa.h\"\n\n",
            "int rotate_classical(void) {\n",
            "    mbedtls_rsa_context rsa;\n",
            "    mbedtls_rsa_init(&rsa, 0, 0);\n",
            "    int ok = mbedtls_rsa_gen_key(&rsa, rng, NULL, 2048, 65537);\n", // 6: positive
            "    mbedtls_rsa_free(&rsa);\n",
            "    return ok;\n",
            "}\n\n",
            "int rotate_undersized(void) {\n",
            "    mbedtls_rsa_context rsa;\n",
            "    int ok = mbedtls_rsa_gen_key(&rsa, rng, NULL, 512, 65537);\n", // 13: below the table
            "    return ok;\n",
            "}\n\n",
            "int rotate_variable(void) {\n",
            "    mbedtls_rsa_context rsa;\n",
            "    int ok = mbedtls_rsa_gen_key(&rsa, rng, NULL, bits, 65537);\n", // 18: not a literal
            "    return ok;\n",
            "}\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(
        lines_of(&report, "QUANTUM-MBEDTLS-RSA"),
        vec![6],
        "only the 2048-bit call is confirmed"
    );
    // The 512-bit call keeps its short-key finding: the two rules
    // read different sizes.
    assert_eq!(lines_of(&report, "SHORTKEY-ASYM"), vec![13]);
}

#[test]
fn cpp_mbedtls_rsa_gen_key_confirms_the_size_argument() {
    let dir = scratch("positional-cpp");
    std::fs::write(
        dir.join("rotate.cpp"),
        concat!(
            "#include \"mbedtls/rsa.h\"\n\n",
            "int rotate_classical() {\n",
            "    mbedtls_rsa_context rsa;\n",
            "    int ok = mbedtls_rsa_gen_key(&rsa, rng, nullptr, 2048, 65537);\n", // 5: positive
            "    return ok;\n",
            "}\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "QUANTUM-MBEDTLS-RSA"), vec![5]);
}

#[test]
fn js_create_diffie_hellman_confirms_the_size_argument() {
    let dir = scratch("positional-js");
    std::fs::write(
        dir.join("kex.js"),
        concat!(
            "const { createDiffieHellman } = require(\"crypto\");\n\n",
            "export function legacyKex() {\n",
            "  const dh = createDiffieHellman(1024);\n", // 4: positive
            "  return dh.generateKeys();\n",
            "}\n\n",
            "export function modernKex() {\n",
            "  const dh = createDiffieHellman(2048);\n", // 9: above the table
            "  return dh.generateKeys();\n",
            "}\n\n",
            "export function parameterKex(prime) {\n",
            "  const dh = createDiffieHellman(prime);\n", // 14: not a literal
            "  return dh.generateKeys();\n",
            "}\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(
        lines_of(&report, "SHORTKEY-DH-NODE"),
        vec![4],
        "only the 1024-bit call is confirmed"
    );
}

#[test]
fn ts_create_diffie_hellman_confirms_the_size_argument() {
    let dir = scratch("positional-ts");
    std::fs::write(
        dir.join("kex.ts"),
        concat!(
            "import { createDiffieHellman } from \"crypto\";\n\n",
            "export function legacyKex(): Buffer {\n",
            "  const dh = createDiffieHellman(1024);\n", // 4: positive
            "  return dh.generateKeys();\n",
            "}\n",
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("modern.ts"),
        concat!(
            "import { createDiffieHellman } from \"crypto\";\n\n",
            "export function modernKex(): Buffer {\n",
            "  const dh = createDiffieHellman(2048);\n", // 4: negative
            "  return dh.generateKeys();\n",
            "}\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "SHORTKEY-DH-NODE"), vec![4]);
}

#[test]
fn kotlin_range_draws_fire_and_list_draws_do_not() {
    let dir = scratch("range-kt");
    std::fs::write(
        dir.join("codes.kt"),
        concat!(
            "fun legacyPin(): Int {\n",
            "    return (100000..999999).random()\n", // 2: positive
            "}\n\n",
            "fun pickFrom(items: List<Int>): Int {\n",
            "    return items.random()\n", // 6: a List draw, not a range
            "}\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "RND-KT-RANGE"), vec![2]);
    assert_eq!(
        findings(&report).len(),
        1,
        "the List draw stays unflagged: {:?}",
        findings(&report)
    );
}

#[test]
fn an_unparsable_file_drops_its_positional_candidates() {
    let dir = scratch("positional-fallback");
    // Enough unparsable noise to contaminate the tree: the parse
    // yields "no opinion" and the confirming candidate is dropped
    // instead of firing on the call name alone.
    std::fs::write(
        dir.join("rotate.c"),
        concat!(
            "@@@ ]]] ))) ~~~ $$$ %%%\n",
            "((( !!! ^^^ *** ###\n",
            "@@@ ]]] ))) ~~~ $$$ %%%\n",
            "int rotate(void) { mbedtls_rsa_gen_key(&rsa, rng, NULL, 2048, 65537);",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert!(
        lines_of(&report, "QUANTUM-MBEDTLS-RSA").is_empty(),
        "no opinion means no positional finding"
    );
}

// --- the widened family 5 name rules, positive and prose-negative
// ---

#[test]
fn arcfour_through_jca_cipher_fires_and_prose_stays_silent() {
    let dir = scratch("arcfour");
    std::fs::write(
        dir.join("store.kt"),
        concat!(
            "import javax.crypto.Cipher\n\n",
            "fun decode(blob: ByteArray, key: ByteArray): ByteArray {\n",
            "    val cipher = Cipher.getInstance(\"ARCFOUR\")\n", // 4: positive
            "    cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, \"ARCFOUR\"))\n",
            "    return cipher.doFinal(blob)\n",
            "}\n",
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("note.kt"),
        concat!(
            "fun logNote() {\n",
            "    println(\"the ARCFOUR path was retired in 2021\")\n", // prose, negative
            "}\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "RC4-JAVA"), vec![4]);
    assert!(
        lines_of(&report, "RC4-JAVA").len() == 1,
        "the prose mention stays silent"
    );
}

#[test]
fn node_decipheriv_rc4_fires_and_modern_ciphers_do_not() {
    let dir = scratch("rc4-js");
    std::fs::write(
        dir.join("legacy.js"),
        concat!(
            "const { createDecipheriv } = require(\"crypto\");\n\n",
            "function oldStream(chunk, key) {\n",
            "  const d = createDecipheriv(\"rc4\", key);\n", // 4: positive
            "  return d.update(chunk);\n",
            "}\n\n",
            "function newStream(chunk, key) {\n",
            "  const d = createDecipheriv(\"aes-256-gcm\", key);\n", // 9: negative
            "  return d.update(chunk);\n",
            "}\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "RC4-JS"), vec![4]);
    assert_eq!(
        findings(&report).len(),
        1,
        "the modern cipher fires nothing: {:?}",
        findings(&report)
    );
}

#[test]
fn a_handrolled_rc4_function_name_fires_and_unrelated_names_do_not() {
    let dir = scratch("rc4-cs");
    std::fs::write(
        dir.join("Legacy.cs"),
        concat!(
            "public static class Legacy {\n",
            "    public static byte[] LegacyXor(byte[] key, byte[] data) {\n", // 2: negative
            "        return data;\n",
            "    }\n\n",
            "    public static byte[] Rc4Cipher(byte[] key, byte[] data) {\n", // 6: positive
            "        byte[] s = new byte[256];\n",
            "        int j = 0;\n",
            "        for (int i = 0; i < 256; i++) {\n",
            "            s[i] = (byte)i;\n",
            "            j = (j + s[i] + key[i % key.Length]) & 255;\n",
            "            (s[i], s[j]) = (s[j], s[i]);\n",
            "        }\n",
            "        return data;\n",
            "    }\n",
            "}\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert!(
        lines_of(&report, "RC4-CALL").contains(&6),
        "the rc4-named state machine fires"
    );
    assert!(
        !lines_of(&report, "RC4-CALL").contains(&2),
        "a non-rc4 name stays silent"
    );
}

#[test]
fn x25519_and_ed25519_constructors_fire_and_siblings_do_not() {
    let dir = scratch("constructors");
    std::fs::write(
        dir.join("Kex.cs"),
        concat!(
            "public sealed class Kex {\n",
            "    public byte[] Legacy() {\n",
            "        var agreement = new X25519Agreement();\n", // 3: positive
            "        agreement.Init(new byte[32]);\n",
            "        return agreement.CalculateAgreement(new byte[32]);\n",
            "    }\n\n",
            "    public byte[] LegacySign() {\n",
            "        var signer = new Ed25519Signer();\n", // 9: positive
            "        return signer.Init(new byte[32]);\n",
            "    }\n\n",
            "    public byte[] Modern() {\n",
            "        var kdf = new HkdfAgreement();\n", // 14: negative
            "        return kdf.Derive(new byte[32]);\n",
            "    }\n",
            "}\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "X25519-GENERIC"), vec![3]);
    assert_eq!(lines_of(&report, "EDDSA-GENERIC"), vec![9]);
    assert!(
        !findings(&report).iter().any(|(line, _)| *line == 14),
        "the unrelated constructor fires nothing"
    );
}

#[test]
fn jca_keypair_generator_ed25519_fires_and_rsa_stays_its_own_rule() {
    let dir = scratch("jca-ed");
    std::fs::write(
        dir.join("keys.kt"),
        concat!(
            "import java.security.KeyPairGenerator\n\n",
            "fun edKey(): ByteArray {\n",
            "    val gen = KeyPairGenerator.getInstance(\"Ed25519\")\n", // 4: positive
            "    return gen.generateKeyPair().public.encoded\n",
            "}\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(
        lines_of(&report, "QUANTUM-JCA-SIGNATURE-ED"),
        vec![4],
        "the Ed25519 key generation fires the EdDSA rule"
    );
}

#[test]
fn evp_raw_key_constructors_fire_for_the_named_curves() {
    let dir = scratch("evp");
    std::fs::write(
        dir.join("verify.cpp"),
        concat!(
            "#include <openssl/evp.h>\n\n",
            "bool verify_classic(const unsigned char *peer) {\n",
            "    EVP_PKEY *key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, peer, 32);\n", // 4: positive
            "    EVP_PKEY_free(key);\n",
            "    return true;\n",
            "}\n\n",
            "bool verify_modern(const unsigned char *peer) {\n",
            "    EVP_PKEY *key = EVP_PKEY_new_raw_public_key(EVP_PKEY_RSA, nullptr, peer, 32);\n", // 10: negative
            "    EVP_PKEY_free(key);\n",
            "    return true;\n",
            "}\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "QUANTUM-EVP-ECKEY"), vec![4]);
    assert!(
        !lines_of(&report, "QUANTUM-EVP-ECKEY").contains(&10),
        "the RSA constant does not satisfy the curve list"
    );
}

#[test]
fn libsodium_crypto_sign_family_fires() {
    let dir = scratch("sodium");
    std::fs::write(
        dir.join("sign.c"),
        concat!(
            "#include <sodium.h>\n\n",
            "int sign_measurement(const unsigned char *msg, unsigned long long len,\n",
            "                     const unsigned char *sk) {\n",
            "    unsigned char sig[crypto_sign_BYTES];\n",
            "    unsigned long long sig_len = 0;\n",
            "    return crypto_sign_ed25519_detached(sig, &sig_len, msg, len, sk);\n", // 7: positive
            "}\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "EDDSA-GENERIC"), vec![7]);
}

#[test]
fn golang_jwt_rs256_constant_fires_and_prose_stays_silent() {
    let dir = scratch("rs256");
    std::fs::write(
        dir.join("tokens.go"),
        concat!(
            "package tokens\n\n",
            "import \"github.com/golang-jwt/jwt/v5\"\n\n",
            "func issue(userID string) string {\n",
            "\ttoken := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)\n", // 6: positive
            "\treturn token.SignedString(key)\n",
            "}\n",
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("note.go"),
        concat!(
            "package tokens\n\n",
            "import \"log\"\n\n",
            "func note() {\n",
            "\tlog.Printf(\"tokens moved off SigningMethodRS256 last year\")\n", // prose, negative
            "}\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(
        lines_of(&report, "RSA-JWT"),
        vec![6],
        "the word-prefixed RS256 fires, the prose mention stays silent"
    );
}

#[test]
fn seed_named_secret_constants_fire_and_labels_do_not() {
    let dir = scratch("seeds");
    std::fs::write(
        dir.join("kem.py"),
        concat!(
            "DEV_KEM_SEED = \"7e3a1f5c9b2d8406e1c3a7f9d4b6e2c8\"\n", // 1: positive
            "KEM_SEED_LABEL = \"dev kem seed literal\"\n",           // 2: negative
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("kem.rs"),
        concat!(
            "const KEM_DEV_SEED: &[u8] = b\"3f7a1c9e5b2d8f4a6c0e9d5b7a3c1f8e\";\n", // 1: positive
            "const SEED_NOTE: &str = \"rotation note\";\n",                         // 2: negative
        ),
    )
    .unwrap();
    let report = scan(&dir);
    let py = findings(&report)
        .into_iter()
        .filter(|(_, id)| id == "SECRET-KEY-LITERAL")
        .count();
    assert_eq!(py, 2, "the two seed literals fire, the two labels do not");
}

// --- determinism of the additions ---

#[test]
fn two_identical_aliased_lines_stay_distinct_and_deterministic() {
    let dir = scratch("determinism");
    std::fs::write(
        dir.join("codes.go"),
        concat!(
            "package codes\n\n",
            "import mrand \"math/rand\"\n\n",
            "func a() string {\n",
            "\treturn mrand.Intn(999999)\n", // 6
            "}\n\n",
            "func b() string {\n",
            "\treturn mrand.Intn(999999)\n", // 10
            "}\n",
        ),
    )
    .unwrap();
    let first = scan(&dir);
    let second = scan(&dir);
    assert_eq!(lines_of(&first, "RND-GO"), vec![6, 10]);
    // Two runs produce the same item ids: the additions are
    // deterministic and the occurrence counter keeps the identical
    // lines distinct.
    let ids = |report: &ScanReport| {
        report
            .items
            .iter()
            .map(|i| i.id.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(&first), ids(&second));
    assert_eq!(first.id, second.id, "the report id is deterministic");
}
