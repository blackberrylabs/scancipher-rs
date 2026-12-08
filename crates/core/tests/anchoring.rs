//! Where a value finding sits (docs/arbitration-anchoring.md): on the
//! line that introduces the value, through `scan_repo`.

#![cfg(feature = "tree")]

use scancipher_core::models::{Location, Severity};
use scancipher_core::scan::{ScanOptions, scan_repo};

/// The lines of one category reported on one file.
fn lines_of(file: &str, text: &str, category: &str) -> Vec<u32> {
    let found = items_of(file, text, category);
    found.into_iter().map(|(line, _)| line).collect()
}

/// The line and severity of each item of one category, in line order.
fn items_of(file: &str, text: &str, category: &str) -> Vec<(u32, Severity)> {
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
    let mut found: Vec<(u32, Severity)> = report
        .items
        .iter()
        .filter(|item| item.category == category)
        .filter_map(|item| match &item.location {
            Location::Code { line, .. } => Some((*line, item.severity)),
            _ => None,
        })
        .collect();
    found.sort_by_key(|(line, _)| *line);
    found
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

// Seeds and generator objects: the finding sits on the line that
// introduces the weakness, once. These hold with and without `sink`.

const RND: &str = "insecure-randomness";

#[test]
fn python_named_seed_sits_on_the_constant() {
    let text = "import random\n\nSAMPLE_SEED = 20180417\n\ndef draw():\n    random.seed(SAMPLE_SEED)\n\ndef again():\n    random.seed(SAMPLE_SEED)\n";
    assert_eq!(lines_of("a.py", text, RND), [3]);
}

#[test]
fn java_set_seed_of_a_constant_sits_on_the_constant() {
    let text = "import java.security.SecureRandom;\n\nclass A {\n    private static final long SEED = 42L;\n\n    void f(SecureRandom rng) {\n        SecureRandom r = new SecureRandom();\n        r.setSeed(SEED);\n    }\n}\n";
    assert_eq!(lines_of("A.java", text, RND), [4]);
}

#[test]
fn java_set_seed_takes_a_named_byte_array_whatever_its_name() {
    let text = "import java.security.SecureRandom;\n\nclass A {\n    static final byte[] FIXED = { 4, 8, 15, 16 };\n\n    void f() throws Exception {\n        SecureRandom d = SecureRandom.getInstance(\"NativePRNG\");\n        d.setSeed(FIXED);\n    }\n}\n";
    assert_eq!(lines_of("A.java", text, RND), [4]);
}

/// One item for a constant, at the severity of its worst use.
#[test]
fn java_a_constant_keeps_the_severity_of_its_worst_use() {
    let text = "import java.security.SecureRandom;\n\nclass A {\n    static final long SEED = 42L;\n\n    void f() throws Exception {\n        new SecureRandom().setSeed(SEED);\n        SecureRandom d = SecureRandom.getInstance(\"SHA1PRNG\");\n        d.setSeed(SEED);\n    }\n}\n";
    let found: Vec<(u32, Severity)> = items_of("A.java", text, RND)
        .into_iter()
        .filter(|(line, _)| *line != 8)
        .collect();
    assert_eq!(found, [(4, Severity::High)]);
}

/// The generator is weak whatever its seed: the constructor keeps its
/// own finding, the seed's sits on the constant.
#[test]
fn java_new_random_of_a_constant_names_the_seed_and_the_constructor() {
    let text = "import java.util.Random;\n\nclass A {\n    private static final long SEED = 42L;\n\n    Random f() {\n        return new Random(SEED);\n    }\n}\n";
    assert_eq!(lines_of("A.java", text, RND), [4, 7]);
}

#[test]
fn c_srand_of_a_constant_sits_on_the_constant() {
    let text = "#include <stdlib.h>\n\nstatic const unsigned int SEED = 42;\n\nvoid f(void) {\n    srand(SEED);\n}\n";
    assert_eq!(lines_of("a.c", text, RND), [3]);
}

#[test]
fn go_new_source_of_a_constant_names_the_seed_and_the_constructor() {
    let text = "package main\n\nimport \"math/rand\"\n\nconst Seed = 42\n\nfunc f() int {\n\tr := rand.New(rand.NewSource(Seed))\n\treturn r.Intn(10)\n}\n";
    assert_eq!(lines_of("a.go", text, RND), [5, 8]);
}

#[test]
fn go_clock_seed_sits_where_the_clock_is_read() {
    let text = "package main\n\nimport (\n\tmrand \"math/rand\"\n\t\"time\"\n)\n\nfunc f() {\n\tseed := time.Now().Unix()\n\tmrand.Seed(seed)\n}\n";
    assert_eq!(lines_of("a.go", text, RND), [9]);
}

#[test]
fn csharp_new_random_of_a_constant_names_the_seed_and_the_constructor() {
    let text = "using System;\n\nclass A {\n    private const int Seed = 42;\n\n    Random F() {\n        return new Random(Seed);\n    }\n}\n";
    assert_eq!(lines_of("A.cs", text, RND), [4, 7]);
}

#[test]
fn js_seedrandom_of_a_constant_names_the_seed_and_the_constructor() {
    let text = "const seedrandom = require('seedrandom');\nconst SEED = 'abc123';\n\nfunction f() {\n  const rng = seedrandom(SEED);\n  return rng();\n}\n";
    assert_eq!(lines_of("a.js", text, RND), [2, 5]);
}

#[test]
fn java_a_generator_object_is_reported_at_its_constructor() {
    let text = "import java.util.Random;\n\nclass A {\n    private static final Random WEAK_RANDOM = new Random();\n\n    int f() {\n        return WEAK_RANDOM.nextInt(9);\n    }\n}\n";
    assert_eq!(lines_of("A.java", text, RND), [4]);
}

#[test]
fn csharp_a_generator_object_is_reported_at_its_constructor() {
    let text = "using System;\n\nclass A {\n    private static readonly Random WeakRandom = new Random();\n\n    int F() {\n        return WeakRandom.Next(9);\n    }\n}\n";
    assert_eq!(lines_of("A.cs", text, RND), [4]);
}

/// Another source of randomness on the use line keeps its finding, and
/// so does a generator the file does not construct.
#[test]
fn java_a_use_line_with_its_own_randomness_keeps_it() {
    let text = "import java.util.Random;\n\nclass A {\n    private static final Random WEAK_RANDOM = new Random();\n\n    double f() {\n        return WEAK_RANDOM.nextInt(9) + Math.random();\n    }\n}\n";
    assert_eq!(lines_of("A.java", text, RND), [4, 7]);
    let injected = "import java.util.Random;\n\nclass A {\n    int f(Random RANDOM) {\n        return RANDOM.nextInt(9);\n    }\n}\n";
    assert_eq!(lines_of("A.java", injected, RND), [5]);
}

#[test]
fn a_constant_never_used_as_a_seed_stays_silent() {
    let python =
        "import random\n\nSAMPLE_SEED = 20180417\n\ndef draw():\n    return SAMPLE_SEED + 1\n";
    assert!(lines_of("a.py", python, RND).is_empty());
    let java = "class A {\n    private static final long SEED = 42L;\n\n    long f() {\n        return SEED * 2;\n    }\n}\n";
    assert!(lines_of("A.java", java, RND).is_empty());
    let c = "#include <stdlib.h>\n\nstatic const unsigned int SEED = 42;\n\nunsigned f(void) {\n    return SEED;\n}\n";
    assert!(lines_of("a.c", c, RND).is_empty());
}

/// A seed from a parameter or a secure source is not a named constant.
#[test]
fn a_runtime_seed_stays_silent() {
    let text = "#include <stdlib.h>\n\nvoid f(unsigned int seed) {\n    srand48(seed);\n}\n";
    assert!(!lines_of("a.c", text, RND).contains(&3));
    let python =
        "import os\nimport random\n\nSEED = os.urandom(16)\n\ndef f():\n    random.seed(SEED)\n";
    assert!(lines_of("a.py", python, RND).is_empty());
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
