//! Phase 3, second half: the propagation analyses of section 5b
//! (docs/arbitration-syntax-tree.md) measured on NEW code samples
//! written for these tests - never a corpus file, an identifier or
//! a line number of one, so the rules are exercised on the general
//! construct, not on the blind2 artifacts they were tuned against.
//! Every capability is pinned per language bucket where the
//! construct exists, with positive and negative cases: a size-setter
//! call on a receiver whose declaration binds the algorithm (Java,
//! Kotlin), a call on a receiver whose declaration is a private
//! key loader (Python), a wrapper function whose parameter reaches
//! a generator call and is reified with the caller's literal
//! (Python), an IV/nonce-named getter returning a fixed literal
//! (every bucket), the positional size ranges (Node, mbed TLS,
//! default and RGS profile) and the .NET JWT algorithm constants.

// Every capability here lives behind the `tree` feature; with the
// feature off the file compiles to nothing, exactly like the
// earlier tree scenarios of tree_pass.rs and tree_phase3.rs.
#![cfg(feature = "tree")]

use std::path::{Path, PathBuf};

use scancipher_core::models::{Location, ScanReport};
use scancipher_core::scan::{ScanOptions, scan_repo};

/// A unique scratch directory per test.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "scancipher-tree-phase3b-{}-{name}",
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

/// The findings of one scanned scratch directory under a profile
/// read from the directory's `.scancipher.toml`.
fn scan_with_profile(dir: &Path, profile: &str) -> ScanReport {
    std::fs::write(
        dir.join(".scancipher.toml"),
        format!("profile = \"{profile}\"\n"),
    )
    .unwrap();
    scan(dir)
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

// --- receiver size propagation (Java, Kotlin) ---

/// The receiver size analyses: a KeyPairGenerator bound to a
/// variable, initialized below 2048 (short key) and at 2048 or
/// above (quantum era), the finding anchored on the initialize
/// line where the size becomes known. Negatives: a receiver
/// reassigned to another algorithm, a size from a non-literal, a
/// constant size that resolves, and a same-named receiver in
/// another function that never binds.
#[test]
fn java_receiver_size_fires_at_the_setter_line() {
    let dir = scratch("receiver-java");
    std::fs::write(
        dir.join("Rotation.java"),
        concat!(
            "import java.security.KeyPairGenerator;\n",        // 1
            "import java.security.SecureRandom;\n",            // 2
            "\n",                                              // 3
            "public final class Rotation {\n",                 // 4
            "    private static final int VPN_BITS = 1024;\n", // 5
            "\n",                                              // 6
            "    public byte[] legacyVpnKey() {\n",            // 7
            "        KeyPairGenerator gen = KeyPairGenerator.getInstance(\"RSA\");\n", // 8
            "        gen.initialize(1024);\n",                 // 9: short key
            "        return gen.generateKeyPair().getPublic().getEncoded();\n", // 10
            "    }\n",                                         // 11
            "\n",                                              // 12
            "    public byte[] modernKey() {\n",               // 13
            "        KeyPairGenerator gen = KeyPairGenerator.getInstance(\"RSA\");\n", // 14
            "        gen.initialize(2048, new SecureRandom());\n", // 15: quantum era
            "        return gen.generateKeyPair().getPublic().getEncoded();\n", // 16
            "    }\n",                                         // 17
            "\n",                                              // 18
            "    public byte[] constantKey() {\n",             // 19
            "        KeyPairGenerator gen = KeyPairGenerator.getInstance(\"RSA\");\n", // 20
            "        gen.initialize(VPN_BITS);\n",             // 21: constant size
            "        return gen.generateKeyPair().getPublic().getEncoded();\n", // 22
            "    }\n",                                         // 23
            "\n",                                              // 24
            "    public byte[] reassignedKey() {\n",           // 25
            "        KeyPairGenerator gen = KeyPairGenerator.getInstance(\"RSA\");\n", // 26
            "        gen = KeyPairGenerator.getInstance(\"EC\");\n", // 27: reassigned
            "        gen.initialize(1024);\n",                 // 28: EC stays silent
            "        return gen.generateKeyPair().getPublic().getEncoded();\n", // 29
            "    }\n",                                         // 30
            "\n",                                              // 31
            "    public byte[] computedKey(int bits) {\n",     // 32
            "        KeyPairGenerator gen = KeyPairGenerator.getInstance(\"RSA\");\n", // 33
            "        gen.initialize(bits);\n",                 // 34: a parameter, not a literal
            "        gen.initialize(bits + 512);\n",           // 35: computed, not a literal
            "        return gen.generateKeyPair().getPublic().getEncoded();\n", // 36
            "    }\n",                                         // 37
            "}\n",                                             // 38
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(
        lines_of(&report, "SHORTKEY-JCA-RECEIVER"),
        vec![9, 21],
        "the literal and the constant size fire, the reassigned and the non-literal stay silent"
    );
    assert_eq!(lines_of(&report, "QUANTUM-JCA-KEYSIZE"), vec![15]);
}

/// The receiver binding respects function scopes: a same-named
/// variable declared in another function never binds, and a
/// parameter of the same name in a third one stays unbound too.
#[test]
fn java_same_named_receiver_in_another_function_never_binds() {
    let dir = scratch("receiver-java-scope");
    std::fs::write(
        dir.join("Rotation.java"),
        concat!(
            "import java.security.KeyPairGenerator;\n", // 1
            "\n",                                       // 2
            "public final class Rotation {\n",          // 3
            "    public byte[] classicalKey() {\n",     // 4
            "        KeyPairGenerator gen = KeyPairGenerator.getInstance(\"RSA\");\n", // 5
            "        gen.initialize(2048);\n",          // 6: quantum era
            "        return gen.generateKeyPair().getPublic().getEncoded();\n", // 7
            "    }\n",                                  // 8
            "\n",                                       // 9
            "    public byte[] curveKey() {\n",         // 10
            "        KeyPairGenerator gen = KeyPairGenerator.getInstance(\"EC\");\n", // 11
            "        gen.initialize(256);\n",           // 12: EC stays silent
            "        return gen.generateKeyPair().getPublic().getEncoded();\n", // 13
            "    }\n",                                  // 14
            "\n",                                       // 15
            "    public byte[] foreignKey(KeyPairGenerator gen) {\n", // 16
            "        gen.initialize(1024);\n",          // 17: unbound, no declaration
            "        return gen.generateKeyPair().getPublic().getEncoded();\n", // 18
            "    }\n",                                  // 19
            "}\n",                                      // 20
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(
        lines_of(&report, "QUANTUM-JCA-KEYSIZE"),
        vec![6],
        "only the declared receiver of the same function confirms"
    );
    assert!(
        lines_of(&report, "SHORTKEY-JCA-RECEIVER").is_empty(),
        "the same-named receivers of the other functions never bind"
    );
}

/// The receiver size analyses on Kotlin, with the same negatives.
#[test]
fn kotlin_receiver_size_fires_at_the_setter_line() {
    let dir = scratch("receiver-kt");
    std::fs::write(
        dir.join("Rotation.kt"),
        concat!(
            "import java.security.KeyPairGenerator\n", // 1
            "\n",                                      // 2
            "fun legacyVpnKey(): ByteArray {\n",       // 3
            "    val gen = KeyPairGenerator.getInstance(\"RSA\")\n", // 4
            "    gen.initialize(512)\n",               // 5: short key
            "    return gen.generateKeyPair().public.encoded\n", // 6
            "}\n",                                     // 7
            "\n",                                      // 8
            "fun modernKey(): ByteArray {\n",          // 9
            "    val gen = KeyPairGenerator.getInstance(\"DSA\")\n", // 10
            "    gen.initialize(2048)\n",              // 11: quantum era, DSA
            "    return gen.generateKeyPair().public.encoded\n", // 12
            "}\n",                                     // 13
            "\n",                                      // 14
            "fun curveKey(): ByteArray {\n",           // 15
            "    val gen = KeyPairGenerator.getInstance(\"EC\")\n", // 16
            "    gen.initialize(1024)\n",              // 17: EC stays silent
            "    return gen.generateKeyPair().public.encoded\n", // 18
            "}\n",                                     // 19
            "\n",                                      // 20
            "fun foreignKey(gen: KeyPairGenerator): ByteArray {\n", // 21
            "    gen.initialize(1024)\n",              // 22: unbound parameter
            "    return gen.generateKeyPair().public.encoded\n", // 23
            "}\n",                                     // 24
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "SHORTKEY-JCA-RECEIVER"), vec![5]);
    assert_eq!(
        lines_of(&report, "QUANTUM-JCA-KEYSIZE-DSA"),
        vec![11],
        "the DSA generator at 2048 confirms the quantum-era rule"
    );
}

// --- receiver factory propagation (Python) ---

/// A private key loaded from PEM material, then signed with
/// PKCS#1 v1.5 padding: the line names the padding, the tree
/// attributes the receiver. Negatives: PSS padding (no candidate),
/// a PKCS#1 v1.5 sign on a receiver that is not a loaded key (no
/// confirmation), and a verify call (not a sign).
#[test]
fn python_pkcs1_sign_on_a_pem_loaded_key_fires() {
    let dir = scratch("receiver-py");
    std::fs::write(
        dir.join("licensing.py"),
        concat!(
            "\"\"\"License signing service.\"\"\"\n", // 1
            "\n",                                     // 2
            "from cryptography.hazmat.primitives import hashes, serialization\n", // 3
            "from cryptography.hazmat.primitives.asymmetric import padding\n", // 4
            "\n",                                     // 5
            "\n",                                     // 6
            "def sign_license(document, path):\n",    // 7
            "    with open(path, \"rb\") as handle:\n", // 8
            "        key = serialization.load_pem_private_key(handle.read(), password=None)\n", // 9
            "    return key.sign(document, padding.PKCS1v15(), hashes.SHA256())\n", // 10: fires
            "\n",                                     // 11
            "\n",                                     // 12
            "def sign_modern(document, key):\n",      // 13
            "    return key.sign(document, padding.PSS(salt_length=32), hashes.SHA256())\n", // 14: PSS
            "\n",                                                                            // 15
            "\n",                                                                            // 16
            "def sign_parameter(document, key):\n",                                          // 17
            "    return key.sign(document, padding.PKCS1v15(), hashes.SHA256())\n", // 18: unbound
            "\n",                                                                   // 19
            "\n",                                                                   // 20
            "def verify_license(document, signature, key):\n",                      // 21
            "    return key.verify(signature, document, padding.PKCS1v15(), hashes.SHA256())\n", // 22: verify
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(
        lines_of(&report, "QUANTUM-PY-RSA-SIGN"),
        vec![10],
        "only the sign on the PEM-loaded receiver fires"
    );
}

// --- wrapper parameter propagation (Python) ---

/// A wrapper whose parameter reaches the generator call's keyword
/// size argument, called with a literal: the generator call is
/// reified with the caller's literal and the finding anchors on the
/// caller's line. Negatives: a call at 2048 (the rule's own size
/// table does not flag it), a call forwarding a variable, and a
/// wrapper whose keyword argument is not a parameter.
#[test]
fn python_wrapper_parameter_reaches_the_key_size() {
    let dir = scratch("wrapper-py");
    std::fs::write(
        dir.join("material.py"),
        concat!(
            "\"\"\"Key material helpers.\"\"\"\n", // 1
            "\n",                                  // 2
            "from cryptography.hazmat.primitives.asymmetric import rsa\n", // 3
            "\n",                                  // 4
            "\n",                                  // 5
            "def make_signing_key(bits=2048):\n",  // 6
            "    return rsa.generate_private_key(public_exponent=65537, key_size=bits)\n", // 7
            "\n",                                  // 8
            "\n",                                  // 9
            "def vpn_gateway_key():\n",            // 10
            "    return make_signing_key(1024)\n", // 11: fires
            "\n",                                  // 12
            "\n",                                  // 13
            "def sized_key():\n",                  // 14
            "    return make_signing_key(2048)\n", // 15: the rule's table stays silent
            "\n",                                  // 16
            "\n",                                  // 17
            "def forwarded_key(bits):\n",          // 18
            "    return make_signing_key(bits)\n", // 19: no literal at the call
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(
        lines_of(&report, "SHORTKEY-ASYM"),
        vec![11],
        "only the wrapper call with the undersized literal fires"
    );
}

// --- getter propagation, per bucket where the construct exists ---

/// One positive and one negative getter case per language bucket:
/// an IV/nonce-named function returning a fixed literal fires on
/// the line of the returned expression; an IV/nonce-named function
/// returning a random or computed value stays silent, and so does a
/// differently named function returning a literal.
#[test]
fn python_iv_getter_fires_on_the_return_line() {
    let dir = scratch("getter-py");
    std::fs::write(
        dir.join("stream.py"),
        concat!(
            "import os\n",                                       // 1
            "\n",                                                // 2
            "\n",                                                // 3
            "def legacy_stream_iv():\n",                         // 4
            "    return \"0011aabbccddeeff0011aabbccddeeff\"\n", // 5: fires
            "\n",                                                // 6
            "\n",                                                // 7
            "def fresh_stream_iv():\n",                          // 8
            "    return os.urandom(16)\n",                       // 9: random, no literal
            "\n",                                                // 10
            "\n",                                                // 11
            "def branding_color():\n",                           // 12
            "    return \"0011aabbccddeeff0011aabbccddeeff\"\n", // 13: the name says nothing
            "\n",                                                // 14
            "\n",                                                // 15
            "def format_nonce():\n",                             // 16
            "    return \"%016x\" % 42\n", // 17: a format string, not a literal
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "WEAK-IV-GETTER"), vec![5]);
}

#[test]
fn java_iv_getter_fires_on_the_return_line() {
    let dir = scratch("getter-java");
    std::fs::write(
        dir.join("Archive.java"),
        concat!(
            "public final class Archive {\n",                                // 1
            "    public static String legacyNonce() {\n",                    // 2
            "        return \"0011aabbccddeeff0011aabbccddeeff\";\n",        // 3: fires
            "    }\n",                                                       // 4
            "\n",                                                            // 5
            "    public static String freshNonce() {\n",                     // 6
            "        return new java.security.SecureRandom().toString();\n", // 7: no literal in the return
            "    }\n",                                                       // 8
            "}\n",                                                           // 9
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "WEAK-IV-GETTER"), vec![3]);
}

#[test]
fn kotlin_iv_getter_fires_on_the_return_line() {
    let dir = scratch("getter-kt");
    std::fs::write(
        dir.join("Archive.kt"),
        concat!(
            "fun legacyJweIv(): String {\n",                     // 1
            "    return \"0011aabbccddeeff0011aabbccddeeff\"\n", // 2: fires
            "}\n",                                               // 3
            "\n",                                                // 4
            "fun freshJweIv(): ByteArray {\n",                   // 5
            "    val bytes = ByteArray(16)\n",                   // 6
            "    return bytes\n",                                // 7: no literal in the return
            "}\n",                                               // 8
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "WEAK-IV-GETTER"), vec![2]);
}

#[test]
fn go_iv_getter_fires_on_the_return_line() {
    let dir = scratch("getter-go");
    std::fs::write(
        dir.join("archive.go"),
        concat!(
            "package archive\n",                               // 1
            "\n",                                              // 2
            "import \"crypto/rand\"\n",                        // 3
            "\n",                                              // 4
            "func legacyBoxIv() string {\n",                   // 5
            "\treturn \"0011aabbccddeeff0011aabbccddeeff\"\n", // 6: fires
            "}\n",                                             // 7
            "\n",                                              // 8
            "func freshBoxIv() []byte {\n",                    // 9
            "\tbuf := make([]byte, 16)\n",                     // 10
            "\trand.Read(buf)\n",                              // 11
            "\treturn buf\n",                                  // 12: no literal in the return
            "}\n",                                             // 13
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "WEAK-IV-GETTER"), vec![6]);
}

#[test]
fn csharp_iv_getter_fires_on_both_body_shapes() {
    let dir = scratch("getter-cs");
    std::fs::write(
        dir.join("Archive.cs"),
        concat!(
            "public static class Archive {\n", // 1
            "    public static byte[] LegacyIv() => Convert.FromHexString(\"00112233445566778899aabb\");\n", // 2: arrow body fires
            "\n",                                                                    // 3
            "    public static byte[] BlockIv() {\n",                                // 4
            "        return Convert.FromHexString(\"00112233445566778899aabb\");\n", // 5: block body fires
            "    }\n",                                                               // 6
            "\n",                                                                    // 7
            "    public static byte[] FreshIv() {\n",                                // 8
            "        return System.Security.Cryptography.RandomNumberGenerator.GetBytes(16);\n", // 9: no literal
            "    }\n", // 10
            "}\n",     // 11
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "WEAK-IV-GETTER"), vec![2, 5]);
}

#[test]
fn php_iv_getter_fires_on_the_return_line() {
    let dir = scratch("getter-php");
    std::fs::write(
        dir.join("Sealer.php"),
        concat!(
            "<?php\n",                                                       // 1
            "class Sealer {\n",                                              // 2
            "    public function legacyIv(): string {\n",                    // 3
            "        return hex2bin('0011aabbccddeeff0011aabbccddeeff');\n", // 4: fires
            "    }\n",                                                       // 5
            "\n",                                                            // 6
            "    public function freshIv(): string {\n",                     // 7
            "        return bin2hex(random_bytes(16));\n", // 8: no literal in the return
            "    }\n",                                     // 9
            "}\n",                                         // 10
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "WEAK-IV-GETTER"), vec![4]);
}

#[test]
fn ruby_iv_getter_fires_on_the_return_line() {
    let dir = scratch("getter-rb");
    std::fs::write(
        dir.join("sealer.rb"),
        concat!(
            "def legacy_nonce\n",                              // 1
            "  \"0011aabbccddeeff0011aabbccddeeff\"\n",        // 2: implicit return fires
            "end\n",                                           // 3
            "\n",                                              // 4
            "def explicit_iv\n",                               // 5
            "  return \"0011aabbccddeeff0011aabbccddeeff\"\n", // 6: explicit return fires
            "end\n",                                           // 7
            "\n",                                              // 8
            "def fresh_nonce\n",                               // 9
            "  SecureRandom.hex(16)\n",                        // 10: no literal in the return
            "end\n",                                           // 11
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "WEAK-IV-GETTER"), vec![2, 6]);
}

#[test]
fn javascript_iv_getter_fires_on_the_return_line() {
    let dir = scratch("getter-js");
    std::fs::write(
        dir.join("archive.js"),
        concat!(
            "function legacyArchiveIv() {\n",                       // 1
            "  return \"0011aabbccddeeff0011aabbccddeeff\";\n",     // 2: fires
            "}\n",                                                  // 3
            "\n",                                                   // 4
            "function freshArchiveIv() {\n",                        // 5
            "  return crypto.randomBytes(16).toString(\"hex\");\n", // 6: the literal is too short and random
            "}\n",                                                  // 7
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "WEAK-IV-GETTER"), vec![2]);
}

#[test]
fn typescript_iv_getter_fires_on_the_return_line() {
    let dir = scratch("getter-ts");
    std::fs::write(
        dir.join("archive.ts"),
        concat!(
            "export function legacyArchiveIv(): string {\n", // 1
            "  return \"0011aabbccddeeff0011aabbccddeeff\";\n", // 2: fires
            "}\n",                                           // 3
            "\n",                                            // 4
            "export function freshArchiveIv(): string {\n",  // 5
            "  return crypto.randomBytes(16).toString(\"hex\");\n", // 6: no finding
            "}\n",                                           // 7
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "WEAK-IV-GETTER"), vec![2]);
}

#[test]
fn rust_iv_getter_fires_on_the_return_line() {
    let dir = scratch("getter-rs");
    std::fs::write(
        dir.join("archive.rs"),
        concat!(
            "pub fn legacy_iv() -> &'static str {\n",             // 1
            "    return \"0011aabbccddeeff0011aabbccddeeff\";\n", // 2: fires
            "}\n",                                                // 3
            "\n",                                                 // 4
            "pub fn fresh_iv() -> [u8; 16] {\n",                  // 5
            "    let mut buf = [0u8; 16];\n",                     // 6
            "    getrandom::fill(&mut buf);\n",                   // 7
            "    return buf;\n",                                  // 8: no literal in the return
            "}\n",                                                // 9
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "WEAK-IV-GETTER"), vec![2]);
}

#[test]
fn c_iv_getter_fires_on_the_return_line() {
    let dir = scratch("getter-c");
    std::fs::write(
        dir.join("archive.c"),
        concat!(
            "#include <stddef.h>\n",                              // 1
            "\n",                                                 // 2
            "const char *legacy_iv(void) {\n",                    // 3
            "    return \"0011aabbccddeeff0011aabbccddeeff\";\n", // 4: fires
            "}\n",                                                // 5
            "\n",                                                 // 6
            "void fresh_iv(unsigned char *out) {\n",              // 7
            "    for (size_t i = 0; i < 16; i++) {\n",            // 8
            "        out[i] = (unsigned char)(i * 7);\n",         // 9
            "    }\n",                                            // 10
            "}\n",                                                // 11
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "WEAK-IV-GETTER"), vec![4]);
}

#[test]
fn cpp_iv_getter_fires_on_the_return_line() {
    let dir = scratch("getter-cpp");
    std::fs::write(
        dir.join("archive.cpp"),
        concat!(
            "#include <string>\n",                                // 1
            "\n",                                                 // 2
            "std::string legacy_iv() {\n",                        // 3
            "    return \"0011aabbccddeeff0011aabbccddeeff\";\n", // 4: fires
            "}\n",                                                // 5
            "\n",                                                 // 6
            "std::string fresh_iv() {\n",                         // 7
            "    std::string out(16, 'x');\n",                    // 8
            "    return out;\n",                                  // 9: no literal in the return
            "}\n",                                                // 10
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "WEAK-IV-GETTER"), vec![4]);
}

// --- the positional size ranges (Node Diffie-Hellman, mbed TLS) ---

/// The Diffie-Hellman positional fact reads a range now: any prime
/// below 2048 confirms the short-key candidate, whatever its exact
/// value.
#[test]
fn js_diffie_hellman_range_catches_non_listed_sizes() {
    let dir = scratch("range-dh");
    std::fs::write(
        dir.join("kex.js"),
        concat!(
            "const { createDiffieHellman } = require(\"crypto\");\n", // 1
            "\n",                                                     // 2
            "function legacyKex() {\n",                               // 3
            "  const dh = createDiffieHellman(1000);\n",              // 4: below 2048, fires
            "  return dh.generateKeys();\n",                          // 5
            "}\n",                                                    // 6
            "\n",                                                     // 7
            "function modernKex() {\n",                               // 8
            "  const dh = createDiffieHellman(2048);\n",              // 9: at the threshold, silent
            "  return dh.generateKeys();\n",                          // 10
            "}\n",                                                    // 11
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "SHORTKEY-DH-NODE"), vec![4]);
}

/// The mbed TLS positional facts read ranges: any size below 2048
/// confirms the short-key rule, any size from 2048 up confirms the
/// quantum-era rule, and under the RGS profile a 2048-bit key
/// falls below the profile threshold. Phase 4 folds the duplicate
/// into the report: a size a legacy regex rule also flags (1024
/// through SHORTKEY-ASYM, 2048 under rgs through SHORTKEY-RGS)
/// keeps the regex item alone, and a size no legacy rule lists
/// (1984) keeps the tree-produced finding.
#[test]
fn c_mbedtls_rsa_size_ranges_and_the_rgs_profile() {
    let dir = scratch("range-mbedtls");
    std::fs::write(
        dir.join("rotate.c"),
        concat!(
            "#include \"mbedtls/rsa.h\"\n",                                    // 1
            "\n",                                                              // 2
            "int rotate_undersized(void) {\n",                                 // 3
            "    mbedtls_rsa_context rsa;\n",                                  // 4
            "    return mbedtls_rsa_gen_key(&rsa, rng, NULL, 1024, 65537);\n", // 5: short key, twice
            "}\n",                                                             // 6
            "\n",                                                              // 7
            "int rotate_classical(void) {\n",                                  // 8
            "    mbedtls_rsa_context rsa;\n",                                  // 9
            "    return mbedtls_rsa_gen_key(&rsa, rng, NULL, 2048, 65537);\n", // 10: quantum era
            "}\n",                                                             // 11
            "\n",                                                              // 12
            "int rotate_strong(void) {\n",                                     // 13
            "    mbedtls_rsa_context rsa;\n",                                  // 14
            "    return mbedtls_rsa_gen_key(&rsa, rng, NULL, 3072, 65537);\n", // 15: quantum era
            "}\n",                                                             // 16
            "\n",                                                              // 17
            "int rotate_odd(void) {\n",                                        // 18
            "    mbedtls_rsa_context rsa;\n",                                  // 19
            "    return mbedtls_rsa_gen_key(&rsa, rng, NULL, 1984, 65537);\n", // 20: tree-only
            "}\n",                                                             // 21
        ),
    )
    .unwrap();
    let report = scan(&dir);
    // Line 5: SHORTKEY-ASYM flags the 1024-bit size through the
    // regex; the confirmed SHORTKEY-MBEDTLS-RSA candidate of the
    // same category collapses onto it (phase 4).
    assert_eq!(lines_of(&report, "SHORTKEY-ASYM"), vec![5]);
    assert_eq!(lines_of(&report, "QUANTUM-MBEDTLS-RSA"), vec![10, 15]);
    // Line 20: 1984 sits below 2048 but outside every legacy
    // rule's size list, so only the tree rule reports it - and
    // line 5 is absent from it, absorbed by the regex item.
    assert_eq!(
        lines_of(&report, "SHORTKEY-MBEDTLS-RSA"),
        vec![20],
        "only the odd size keeps the tree-produced short-key finding"
    );
    // The RGS profile: 2048 falls below the 3072-bit threshold and
    // the profile-scoped rule fires on the default-profile scan it
    // stays out of. The regex items of the profile (SHORTKEY-ASYM
    // at 1024, SHORTKEY-RGS at 2048) absorb their tree duplicates.
    let rgs = scan_with_profile(&dir, "rgs");
    assert_eq!(lines_of(&rgs, "SHORTKEY-ASYM"), vec![5]);
    assert_eq!(lines_of(&rgs, "SHORTKEY-RGS"), vec![10]);
    assert_eq!(
        lines_of(&rgs, "SHORTKEY-MBEDTLS-RSA-RGS"),
        vec![20],
        "under the RGS profile the odd size keeps the tree-produced finding"
    );
    assert!(
        lines_of(&report, "SHORTKEY-MBEDTLS-RSA-RGS").is_empty(),
        "the RGS rule stays out of the default profile"
    );
}

// --- the .NET JWT algorithm constants ---

/// The .NET SecurityAlgorithms JWT constants: the RS*/PS* shapes
/// fire the RSA rule, the ES* shape fires the ECDSA rule, prose
/// mentions stay silent through the discrimination analysis, and
/// the HMAC constant is not an asymmetric algorithm.
#[test]
fn csharp_security_algorithms_constants_fire_and_prose_stays_silent() {
    let dir = scratch("jwt-cs");
    std::fs::write(
        dir.join("Tokens.cs"),
        concat!(
            "public static class Tokens {\n",            // 1
            "    public string IssueRsa(string id) {\n", // 2
            "        var rsaCreds = new SigningCredentials(null, SecurityAlgorithms.RsaSha256);\n", // 3: fires
            "        var psCreds = new SigningCredentials(null, SecurityAlgorithms.RsaSsaPssSha384);\n", // 4: fires
            "        return rsaCreds.ToString() + psCreds.ToString() + id;\n", // 5
            "    }\n",                                                         // 6
            "\n",                                                              // 7
            "    public string IssueEs(string id) {\n",                        // 8
            "        var esCreds = new SigningCredentials(null, SecurityAlgorithms.EcdsaSha256);\n", // 9: fires
            "        return esCreds.ToString() + id;\n", // 10
            "    }\n",                                   // 11
            "\n",                                        // 12
            "    public string IssueHmac(string id) {\n", // 13
            "        var hsCreds = new SigningCredentials(null, SecurityAlgorithms.HmacSha256);\n", // 14: HMAC, silent
            "        return hsCreds.ToString() + id;\n", // 15
            "    }\n",                                   // 16
            "}\n",                                       // 17
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("Note.cs"),
        concat!(
            "using System;\n",                        // 1
            "\n",                                     // 2
            "public static class Note {\n",           // 3
            "    public static string History() {\n", // 4
            "        Console.WriteLine(\"tokens moved off SecurityAlgorithms.RsaSha256 in 2021\");\n", // 5: prose, silent
            "        return \"done\";\n", // 6
            "    }\n",                    // 7
            "}\n",                        // 8
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(lines_of(&report, "RSA-JWT-NET"), vec![3, 4]);
    assert_eq!(lines_of(&report, "QUANTUM-JWT-ES-NET"), vec![9]);
}

// --- fallback: no grammar opinion, no propagation finding ---

/// A file whose tree is contaminated past the threshold yields "no
/// opinion": the confirming candidate of the receiver-factory
/// analysis is dropped instead of firing on the padding marker
/// alone.
#[test]
fn an_unparsable_file_drops_its_propagation_candidates() {
    let dir = scratch("propagation-fallback");
    std::fs::write(
        dir.join("licensing.py"),
        concat!(
            "@@@ ]]] ))) ~~~ $$$ %%%\n",                                        // 1
            "((( !!! ^^^ *** ###\n",                                            // 2
            "@@@ ]]] ))) ~~~ $$$ %%%\n",                                        // 3
            "key = serialization.load_pem_private_key(data, password=None)\n",  // 4
            "return key.sign(document, padding.PKCS1v15(), hashes.SHA256())\n", // 5
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert!(
        lines_of(&report, "QUANTUM-PY-RSA-SIGN").is_empty(),
        "no opinion means no propagated finding"
    );
}
