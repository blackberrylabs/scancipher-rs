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

// A name means what its scope binds it to.

const IV: &str = "weak-iv";

#[test]
fn rust_tuple_binding_is_not_another_functions_nonce() {
    let text = "const NONCE_BYTES: usize = 12;\n\npub fn seal(key: &[u8; 32], plain: &[u8]) -> Vec<u8> {\n    let cipher = ChaCha20Poly1305::new(key.into());\n    let mut nonce = [0u8; NONCE_BYTES];\n    OsRng.fill_bytes(&mut nonce);\n    cipher.encrypt(Nonce::from_slice(&nonce), plain).expect(\"seal\")\n}\n\npub fn open(key: &[u8; 32], sealed: &[u8]) -> Option<Vec<u8>> {\n    let cipher = ChaCha20Poly1305::new(key.into());\n    let (nonce, body) = sealed.split_at(NONCE_BYTES);\n    cipher.decrypt(Nonce::from_slice(nonce), body).ok()\n}\n";
    assert!(lines_of("a.rs", text, IV).is_empty());
}

#[test]
fn a_local_of_another_function_is_not_this_ones_iv() {
    let text = "fn fixed() -> Vec<u8> {\n    let nonce = [7u8; 12];\n    nonce.to_vec()\n}\n\nfn open(frame: &Frame, c: &Cipher, body: &[u8]) {\n    for nonce in frame.nonces() {\n        c.decrypt(Nonce::from_slice(nonce), body);\n    }\n}\n";
    assert_eq!(lines_of("a.rs", text, IV), [2]);
}

/// A destructured name hides a fixed constant of the same name: only
/// the constant is reported.
#[test]
fn a_destructured_name_shadows_a_fixed_constant() {
    let cases: [(&str, &str, u32); 8] = [
        (
            "a.rs",
            "const nonce: [u8; 12] = [7; 12];\n\nfn open(c: &Cipher, sealed: &[u8]) {\n    let (nonce, body) = sealed.split_at(12);\n    c.decrypt(Nonce::from_slice(nonce), body);\n}\n\nfn open_frame(c: &Cipher, f: Frame) {\n    let Frame { nonce, body } = f;\n    c.decrypt(Nonce::from_slice(nonce), body);\n}\n",
            1,
        ),
        (
            "a.py",
            "from Crypto.Cipher import AES\n\niv = b\"0123456789abcdef\"\n\ndef open_box(key, blob):\n    iv, body = split(blob)\n    return AES.new(key, AES.MODE_CBC, iv).decrypt(body)\n",
            3,
        ),
        (
            "a.js",
            "const iv = Buffer.from('0123456789abcdef');\n\nfunction open(key, blob) {\n  const [iv, body] = split(blob);\n  return crypto.createDecipheriv('aes-256-cbc', key, iv);\n}\n\nfunction openFrame(key, frame) {\n  const { iv } = frame;\n  return crypto.createDecipheriv('aes-256-cbc', key, iv);\n}\n",
            1,
        ),
        (
            "a.go",
            "package p\n\nvar iv = []byte(\"0123456789abcdef\")\n\nfunc open(b cipher.Block, blob []byte) {\n\tiv, body := split(blob)\n\tcipher.NewCBCDecrypter(b, iv).CryptBlocks(body, body)\n}\n",
            3,
        ),
        (
            "a.kt",
            "private val iv = byteArrayOf(1, 2, 3, 4)\n\nfun open(blob: ByteArray) {\n    val (iv, body) = split(blob)\n    IvParameterSpec(iv)\n}\n",
            1,
        ),
        (
            "A.cs",
            "class A {\n    static readonly byte[] iv = { 1, 2, 3, 4, 5, 6, 7, 8 };\n\n    void Open(Aes aes, byte[] blob) {\n        var (iv, body) = Split(blob);\n        aes.CreateDecryptor(aes.Key, iv);\n    }\n}\n",
            2,
        ),
        (
            "a.php",
            "<?php\nconst iv = '0123456789abcdef';\n\nfunction open_box($key, $blob) {\n    [$iv, $body] = split_blob($blob);\n    return openssl_decrypt($body, 'aes-256-cbc', $key, 0, $iv);\n}\n",
            2,
        ),
        (
            "a.rb",
            "iv = '0123456789abcdef'\n\ndef open_box(cipher, blob)\n  iv, body = split(blob)\n  cipher.iv = iv\nend\n",
            1,
        ),
    ];
    for (file, text, line) in cases {
        assert_eq!(lines_of(file, text, IV), [line], "{file}");
    }
}

#[test]
fn a_matched_element_of_a_list_is_still_fixed() {
    let text = "package p\n\nfunc seal(b cipher.Block) {\n\tn, iv := 4, []byte(\"0123456789abcdef\")\n\tcipher.NewCBCEncrypter(b, iv).CryptBlocks(nil, nil)\n\t_ = n\n}\n";
    assert_eq!(lines_of("a.go", text, IV), [4]);
}

#[test]
fn java_parameter_named_like_the_constant_carries_nothing() {
    let text = "class A {\n    private static final byte[] IV = {0, 0, 0, 0, 0, 0, 0, 0};\n\n    void with(byte[] iv, Cipher c) throws Exception {\n        c.init(1, IV, new IvParameterSpec(iv));\n    }\n}\n";
    assert_eq!(lines_of("A.java", text, IV), [2]);
}

#[test]
fn a_field_set_in_one_method_is_seen_from_another() {
    let text = "class A {\n    private byte[] spec;\n\n    A() {\n        spec = \"0123456789abcdef\".getBytes();\n    }\n\n    void seal(Cipher c) throws Exception {\n        c.init(1, key, new IvParameterSpec(spec));\n    }\n}\n";
    assert!(!lines_of("A.java", text, IV).is_empty());
}

#[test]
fn a_mode_call_on_a_c_array_constant_adds_no_second_item() {
    let text = "static unsigned char vendor_iv[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };\n\nint seal(mbedtls_des3_context *ctx, unsigned char *in, unsigned char *out) {\n    return mbedtls_des3_crypt_cbc(ctx, 1, 8, vendor_iv, in, out);\n}\n";
    assert_eq!(lines_of("a.c", text, IV), [1]);
}

// Typed declarations declare the name, not the type.

#[test]
fn go_typed_and_grouped_seeds_sit_on_the_declaration() {
    for (text, line) in [
        (
            "package p\n\nimport \"math/rand\"\n\nvar defaultSeed int64 = 20240101\n\nfunc a() { rand.Seed(defaultSeed) }\n",
            5,
        ),
        (
            "package p\n\nimport \"math/rand\"\n\nvar (\n\tother      string = \"x\"\n\tsampleSeed int64  = 7\n)\n\nfunc a() { rand.Seed(sampleSeed) }\n",
            7,
        ),
        (
            "package p\n\nimport \"math/rand\"\n\nconst (\n\tfixedSeed int64 = 99\n)\n\nfunc a() { rand.Seed(fixedSeed) }\n",
            6,
        ),
    ] {
        assert_eq!(lines_of("a.go", text, RND), [line], "{text}");
    }
}

#[test]
fn typed_iv_declarations_hold_the_finding() {
    let cases: [(&str, &str, u32); 6] = [
        (
            "a.go",
            "package p\n\nvar legacy []byte = []byte(\"0123456789abcdef\")\n\nfunc f(b cipher.Block) { cipher.NewCBCEncrypter(b, legacy) }\n",
            3,
        ),
        (
            "a.c",
            "static const uint8_t IV[16] = {1, 2, 3};\n\nvoid f(EVP_CIPHER_CTX *c, const unsigned char *k) {\n    EVP_EncryptInit_ex(c, EVP_aes_256_cbc(), NULL, k, IV);\n}\n",
            1,
        ),
        (
            "A.java",
            "class A {\n    private static final byte[] IV = {1, 2, 3, 4};\n    void f() throws Exception { new IvParameterSpec(IV); }\n}\n",
            2,
        ),
        (
            "a.rs",
            "const IV: [u8; 16] = [7; 16];\n\nfn f(k: &[u8]) { Enc::new_from_slices(k, &IV); }\n",
            1,
        ),
        (
            "a.kt",
            "val iv: ByteArray = byteArrayOf(1, 2, 3, 4)\n\nfun f() { IvParameterSpec(iv) }\n",
            1,
        ),
        (
            "a.ts",
            "const iv: Buffer = Buffer.from('0123456789abcdef');\n\nfunction f(k: Buffer) { return crypto.createCipheriv('aes-256-cbc', k, iv); }\n",
            1,
        ),
    ];
    for (file, text, line) in cases {
        assert_eq!(lines_of(file, text, IV), [line], "{file}");
    }
}

#[test]
fn a_deeply_nested_destructuring_pattern_does_not_overflow_the_stack() {
    let depth = 8000;
    let text = format!(
        "const {}iv{} = x;\nconst key = Buffer.alloc(16);\n",
        "[".repeat(depth),
        "]".repeat(depth)
    );
    // The file scans; the pattern beyond the depth bound binds nothing.
    let lines = lines_of("deep.js", &text, "weak-iv");
    assert!(lines.is_empty(), "{lines:?}");
}
