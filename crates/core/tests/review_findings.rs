//! Regression tests of the second independent review, through the
//! product (`scan_repo`): what a user's report shows, not one layer's
//! intermediate findings. The default build runs the engine and token
//! cases; the `sink` build runs them all.

#![cfg(feature = "tree")]

#[path = "../src/scratch.rs"]
mod scratch_guard;

use scratch_guard::Scratch;

use std::path::{Path, PathBuf};

use scancipher_core::models::{CryptoItem, Location, Severity};
use scancipher_core::scan::{ScanOptions, scan_repo};

/// Scan one file written under the target's temporary directory.
fn scan(tag: &str, name: &str, text: &str) -> Vec<CryptoItem> {
    let dir = Scratch::new_in(
        Path::new(env!("CARGO_TARGET_TMPDIR")),
        &format!("review-{tag}-{name}"),
    );
    std::fs::write(dir.join(name), text).expect("the sample writes");
    let options = ScanOptions {
        jobs: 1,
        progress: None,
    };
    scan_repo(&dir, &options).expect("the sample scans").items
}

fn found(items: &[CryptoItem], category: &str) -> Vec<(u32, String)> {
    items
        .iter()
        .filter(|item| item.category == category)
        .filter_map(|item| match &item.location {
            Location::Code { line, .. } => Some((*line, item.rule_id.clone())),
            _ => None,
        })
        .collect()
}

#[track_caller]
fn silent(tag: &str, name: &str, text: &str, category: &str) {
    let items = scan(tag, name, text);
    assert!(
        found(&items, category).is_empty(),
        "{name}: no {category} expected, got {:?}\n{text}",
        found(&items, category)
    );
}

#[track_caller]
fn reported(tag: &str, name: &str, text: &str, category: &str) {
    let items = scan(tag, name, text);
    assert!(
        !found(&items, category).is_empty(),
        "{name}: a {category} finding expected\n{text}"
    );
}

// ---- Seeds: a label is not material. ----

#[cfg(feature = "sink")]
#[test]
fn seed_named_labels_are_not_hardcoded_secrets() {
    let labels = [
        "fixture-v3-gamma",
        "gs://archive/seed-snapshots",
        "/var/lib/app/seeds/v4",
        "inventory-seed-2031",
        "seeds.catalog.v2",
        "load_test_seed_2029",
        "nightlySeedJob2030",
        "snapshot-20310415",
        "APP_SEED_V2",
    ];
    for (index, label) in labels.iter().enumerate() {
        let tag = format!("seed-label-{index}");
        silent(
            &tag,
            "s.py",
            &format!("SEED_REVISION = \"{label}\"\nDEMO_SEED = \"{label}\"\n"),
            "hardcoded-secret",
        );
        silent(
            &tag,
            "s.go",
            &format!("package main\n\nconst SeedIndex = \"{label}\"\n"),
            "hardcoded-secret",
        );
        silent(
            &tag,
            "S.cs",
            &format!("class A {{\n    const string SeedManifest = \"{label}\";\n}}\n"),
            "hardcoded-secret",
        );
        silent(
            &tag,
            "S.kt",
            &format!("const val RANDOM_SEED = \"{label}\"\n"),
            "hardcoded-secret",
        );
        silent(
            &tag,
            "m.py",
            &format!("SEEDS = {{\n    \"staging\": \"{label}\",\n}}\n"),
            "hardcoded-secret",
        );
    }
}

#[cfg(feature = "sink")]
#[test]
fn seed_material_is_still_reported_and_named_a_seed() {
    for (index, text) in [
        "DEVICE_SEED = \"q7Lm2Xv9Rt4Kb8Wz\"\n",
        "OTP_SEED = \"MZXW6YTB7QOR2LAE\"\n",
        "COUNTER_SEED = \"unit-000000042\"\n",
        "SEEDS = {\n    \"a\": \"q7Lm2Xv9Rt4Kb8Wz\",\n}\n",
    ]
    .iter()
    .enumerate()
    {
        let items = scan(&format!("seed-material-{index}"), "s.py", text);
        let seed = items
            .iter()
            .find(|item| item.rule_id == "SINK-SEED-HARDCODED-SECRET")
            .unwrap_or_else(|| panic!("a seed finding expected: {text}"));
        assert_eq!(seed.algorithm, "Seed", "{text}");
    }
}

// ---- setSeed on a cryptographic generator. ----

const JAVA_HEAD: &str = "import javax.crypto.Cipher;\nimport java.security.SecureRandom;\n";

#[test]
fn setseed_on_a_secure_generator_is_at_most_a_low_finding() {
    let secure = [
        "class A {\n    void f() {\n        SecureRandom entropy = new SecureRandom();\n        entropy.setSeed(424242L);\n    }\n}\n",
        "class A {\n    private final SecureRandom random = new SecureRandom();\n    void f() {\n        random.setSeed(424242);\n    }\n}\n",
        "class A {\n    void f(SecureRandom random) {\n        random.setSeed(424242);\n    }\n}\n",
        "class A {\n    void f() throws Exception {\n        var rng = SecureRandom.getInstanceStrong();\n        rng.setSeed(424242);\n    }\n}\n",
        "class A {\n    void f() {\n        new SecureRandom().setSeed(424242);\n    }\n}\n",
    ];
    for (index, body) in secure.iter().enumerate() {
        let text = format!("{JAVA_HEAD}{body}");
        let found = seed_severities(&format!("setseed-{index}"), "A.java", &text);
        assert_eq!(found, [Severity::Low], "{text}");
    }
    for (index, body) in [
        "fun f() {\n    val random = SecureRandom()\n    random.setSeed(424242L)\n}\n",
        "fun f(random: SecureRandom) {\n    random.setSeed(424242L)\n}\n",
    ]
    .iter()
    .enumerate()
    {
        let text =
            format!("import javax.crypto.Cipher\nimport java.security.SecureRandom\n\n{body}");
        let found = seed_severities(&format!("setseed-kt-{index}"), "A.kt", &text);
        assert_eq!(found, [Severity::Low], "{text}");
    }
    // An object nothing identifies as a generator.
    silent(
        "setseed-other",
        "A.java",
        &format!(
            "{JAVA_HEAD}class A {{\n    void f() {{\n        terrain.setSeed(7);\n    }}\n}}\n"
        ),
        "insecure-randomness",
    );
    silent(
        "setseed-py",
        "a.py",
        "import secrets\nimport hashlib\n\nrng = secrets.SystemRandom()\nrng.seed(424242)\n",
        "insecure-randomness",
    );
    // The non-cryptographic generator is still reported.
    reported(
        "setseed-plain",
        "A.java",
        &format!(
            "{JAVA_HEAD}class A {{\n    void f() {{\n        java.util.Random plain = new java.util.Random();\n        plain.setSeed(424242);\n    }}\n}}\n"
        ),
        "insecure-randomness",
    );
}

// ---- Random-filled buffers are not constant IVs. ----

#[test]
fn java_filled_buffers_are_not_weak_ivs_in_the_product() {
    silent(
        "fill-java",
        "A.java",
        "import javax.crypto.Cipher;\nimport javax.crypto.spec.IvParameterSpec;\nimport java.security.SecureRandom;\n\nclass A {\n    private static final int IV_BYTES = 16;\n    private static final SecureRandom SOURCE = new SecureRandom();\n\n    byte[] a() {\n        byte[] iv = new byte[16];\n        SOURCE.nextBytes(iv);\n        return iv;\n    }\n\n    byte[] b() {\n        byte[] nonce = new byte[IV_BYTES];\n        SOURCE.nextBytes(nonce);\n        return nonce;\n    }\n\n    IvParameterSpec c() {\n        byte[] block = new byte[16];\n        new SecureRandom().nextBytes(block);\n        return new IvParameterSpec(block);\n    }\n\n    IvParameterSpec d(byte[] message) {\n        byte[] nonce = new byte[12];\n        System.arraycopy(message, 0, nonce, 0, 12);\n        return new IvParameterSpec(nonce);\n    }\n}\n",
        "weak-iv",
    );
}

#[test]
fn filled_buffers_are_not_weak_ivs_in_other_languages() {
    for (index, (name, text)) in [
        (
            "a.js",
            "const crypto = require('crypto');\nfunction a(key) {\n  const iv = Buffer.alloc(16);\n  crypto.randomFillSync(iv);\n  return crypto.createCipheriv('aes-256-gcm', key, iv);\n}\n",
        ),
        (
            "b.js",
            "function b(subtle) {\n  const iv = Buffer.alloc(12);\n  globalThis.crypto.getRandomValues(iv);\n  return subtle.encrypt({ name: 'AES-GCM', iv }, k, d);\n}\n",
        ),
        (
            "A.cs",
            "using System.Security.Cryptography;\nclass A {\n    void F() {\n        var nonce = new byte[12];\n        RandomNumberGenerator.Fill(nonce);\n        var iv = new byte[16];\n        using var rng = RandomNumberGenerator.Create();\n        rng.GetBytes(iv);\n    }\n}\n",
        ),
        (
            "A.kt",
            "import javax.crypto.Cipher\nimport javax.crypto.spec.IvParameterSpec\n\nfun a(): IvParameterSpec {\n    val iv = ByteArray(16)\n    SecureRandom().nextBytes(iv)\n    return IvParameterSpec(iv)\n}\n",
        ),
        (
            "a.py",
            "from Crypto.Cipher import AES\n\n\ndef a(source, key):\n    iv = bytearray(16)\n    source.readinto(iv)\n    return AES.new(key, AES.MODE_CBC, iv)\n",
        ),
        (
            "a.c",
            "#include <openssl/evp.h>\nvoid a(EVP_CIPHER_CTX *ctx, const unsigned char *key) {\n    unsigned char iv[16] = {0};\n    RAND_bytes(iv, sizeof(iv));\n    EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv);\n}\nvoid b(void) {\n    unsigned char nonce[24] = {0};\n    randombytes_buf(nonce, sizeof nonce);\n}\n",
        ),
    ]
    .iter()
    .enumerate()
    {
        silent(&format!("fill-{index}"), name, text, "weak-iv");
    }
}

#[test]
fn a_buffer_not_filled_in_time_stays_a_weak_iv() {
    for (index, (name, body)) in [
        // Never filled.
        ("A.java", "byte[] iv = new byte[16];\n        return new IvParameterSpec(iv);"),
        // Used before the fill.
        ("A.java", "byte[] iv = new byte[16];\n        use(new IvParameterSpec(iv));\n        new SecureRandom().nextBytes(iv);\n        return null;"),
        // Filled by a non-cryptographic generator.
        ("A.java", "byte[] iv = new byte[16];\n        new java.util.Random(7).nextBytes(iv);\n        return new IvParameterSpec(iv);"),
        // A constant overwrite is no random fill.
        ("A.java", "byte[] iv = new byte[16];\n        Arrays.fill(iv, (byte) 0);\n        return new IvParameterSpec(iv);"),
    ]
    .iter()
    .enumerate()
    {
        reported(
            &format!("unfilled-{index}"),
            name,
            &format!(
                "import javax.crypto.Cipher;\nimport javax.crypto.spec.IvParameterSpec;\n\nclass A {{\n    IvParameterSpec f() {{\n        {body}\n    }}\n}}\n"
            ),
            "weak-iv",
        );
    }
    // A fill in a sibling function does not reach this buffer.
    reported(
        "unfilled-sibling",
        "a.js",
        "const crypto = require('crypto');\nfunction a() {\n  const iv = Buffer.alloc(16, 0);\n  return iv;\n}\nfunction b() {\n  const iv = Buffer.alloc(16);\n  crypto.randomFillSync(iv);\n  return iv;\n}\n",
        "weak-iv",
    );
}

/// A generated file reusing one buffer name thousands of times must
/// scan in bounded time: past the per-name bound nothing is followed.
#[test]
fn many_fills_of_one_name_are_bounded() {
    let mut text = String::from("const crypto = require('crypto');\n");
    for _ in 0..5_000 {
        text.push_str("{ const iv = Buffer.alloc(16); crypto.randomFillSync(iv); use(iv); }\n");
    }
    let started = std::time::Instant::now();
    let _ = scan("many-fills", "a.js", &text);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(60),
        "took {:?}",
        started.elapsed()
    );
}

// ---- Placeholders passed as arguments. ----

#[cfg(feature = "sink")]
#[test]
fn angle_bracket_placeholder_argument_is_not_a_sink_finding() {
    for (index, (name, text)) in [
        (
            "a.py",
            "import hmac\nmac = hmac.new(\"<paste-your-signing-key>\", data, \"sha256\")\n",
        ),
        (
            "a.js",
            "const mac = crypto.createHmac(\"sha256\", \"<paste-your-signing-key>\");\n",
        ),
        (
            "A.java",
            "class A {\n    void f() {\n        new SecretKeySpec(\"<paste-your-signing-key>\".getBytes(), \"HmacSHA256\");\n    }\n}\n",
        ),
        (
            "a.go",
            "package main\n\nfunc f() {\n\tmac := hmac.New(sha256.New, []byte(\"<paste-your-signing-key>\"))\n\t_ = mac\n}\n",
        ),
        (
            "a.php",
            "<?php\n$mac = hash_hmac('sha256', $data, '<paste-your-signing-key>');\n",
        ),
        (
            "a.rb",
            "mac = OpenSSL::HMAC.hexdigest('SHA256', '<paste-your-signing-key>', data)\n",
        ),
    ]
    .iter()
    .enumerate()
    {
        let items = scan(&format!("placeholder-{index}"), name, text);
        let sink: Vec<&str> = items
            .iter()
            .filter(|item| item.rule_id.starts_with("SINK-"))
            .map(|item| item.rule_id.as_str())
            .collect();
        assert!(sink.is_empty(), "{name}: {sink:?}\n{text}");
    }
}

// ---- Excerpts: glued vocabulary is not a spelling. ----

#[test]
fn glued_vocabulary_literals_do_not_survive_in_excerpts() {
    for (index, literal) in ["cbcdes", "ecbctrcfbgcm", "aescryptodes", "sha256hmac"]
        .iter()
        .enumerate()
    {
        let items = scan(
            &format!("excerpt-{index}"),
            "a.js",
            &format!("const c = crypto.createCipheriv('des-ecb', '{literal}', null);\n"),
        );
        assert!(!items.is_empty(), "the call is reported");
        let json = serde_json::to_string(&items).expect("items serialize");
        assert!(!json.contains(literal), "{literal} left in clear: {json}");
    }
}

// ---- Only the IV argument is judged as an IV. ----

/// Each body is one file: with a random or runtime IV beside a
/// constant key nothing is a weak IV; with a constant IV beside a
/// runtime key the IV line is reported.
#[track_caller]
fn iv_role(tag: &str, name: &str, head: &str, random: &[&str], fixed: &[&str]) {
    for (index, body) in random.iter().enumerate() {
        silent(
            &format!("{tag}-random-{index}"),
            name,
            &format!("{head}{body}"),
            "weak-iv",
        );
    }
    for (index, body) in fixed.iter().enumerate() {
        reported(
            &format!("{tag}-fixed-{index}"),
            name,
            &format!("{head}{body}"),
            "weak-iv",
        );
    }
}

#[test]
fn node_cipheriv_judges_the_iv_argument_only() {
    iv_role(
        "iv-node",
        "a.js",
        "const crypto = require('crypto');\nconst MASTER = 'k3k3k3k3k3k3k3k3';\n",
        &[
            "module.exports = () => crypto.createCipheriv('aes-128-cbc', MASTER, crypto.randomBytes(16));\n",
            "function f() {\n  const salt16 = crypto.randomBytes(16);\n  return crypto.createCipheriv('aes-128-cbc', MASTER, salt16);\n}\n",
            "function f() {\n  const iv = crypto.randomBytes(16);\n  return crypto.createDecipheriv('aes-128-cbc', 'k3k3k3k3k3k3k3k3', iv);\n}\n",
            "function f(data) {\n  return crypto.createCipheriv('aes-128-cbc', MASTER, crypto.randomBytes(16)).update(data);\n}\n",
        ],
        &[
            "function f(k) {\n  return crypto.createCipheriv('aes-128-cbc', k, 'p0p0p0p0p0p0p0p0');\n}\n",
            "const START = 'p0p0p0p0p0p0p0p0';\nfunction f(k) {\n  return crypto.createDecipheriv('aes-128-cbc', k, START);\n}\n",
            "function f(k, d) {\n  return crypto.createCipheriv('aes-128-cbc', k, 'p0p0p0p0p0p0p0p0').update(d);\n}\n",
            // A mode word in the name does not make it the algorithm.
            "const OLD_CBC_START = 'p0p0p0p0p0p0p0p0';\nfunction f(k) {\n  return crypto.createCipheriv('aes-128-cbc', k, OLD_CBC_START);\n}\n",
        ],
    );
}

#[test]
fn java_parameter_specs_judge_the_iv_argument_only() {
    iv_role(
        "iv-java",
        "A.java",
        "import javax.crypto.Cipher;\nimport javax.crypto.spec.*;\n\nclass A {\n    static final byte[] MASTER = \"k3k3k3k3k3k3k3k3\".getBytes();\n    static final byte[] START = \"p0p0p0p0p0p0p0p0\".getBytes();\n",
        &[
            "    void f(Cipher c, byte[] fresh) throws Exception {\n        c.init(1, new SecretKeySpec(MASTER, \"AES\"), new IvParameterSpec(fresh));\n    }\n}\n",
            "    void f(Cipher c, byte[] fresh) throws Exception {\n        c.init(1, new SecretKeySpec(MASTER, \"AES\"), new GCMParameterSpec(128, fresh));\n    }\n}\n",
        ],
        &[
            "    Object f() {\n        return new IvParameterSpec(START);\n    }\n}\n",
            "    Object f() {\n        return new GCMParameterSpec(128, START);\n    }\n}\n",
        ],
    );
}

#[test]
fn python_ciphers_judge_the_iv_argument_only() {
    iv_role(
        "iv-py",
        "a.py",
        "import os\nfrom Crypto.Cipher import AES\nfrom cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n\nMASTER = b\"k3k3k3k3k3k3k3k3\"\nSTART = b\"p0p0p0p0p0p0p0p0\"\n\n",
        &[
            "def f():\n    return AES.new(MASTER, AES.MODE_CBC, os.urandom(16))\n",
            "def f():\n    return AES.new(b\"k3k3k3k3k3k3k3k3\", AES.MODE_CBC, iv=os.urandom(16))\n",
            "def f():\n    return Cipher(algorithms.AES(MASTER), modes.CBC(os.urandom(16)))\n",
            "def f(fresh):\n    return Cipher(algorithms.AES(b\"k3k3k3k3k3k3k3k3\"), modes.CBC(fresh))\n",
        ],
        &[
            "def f(k):\n    return AES.new(k, AES.MODE_CBC, START)\n",
            "def f(k):\n    return Cipher(algorithms.AES(k), modes.CBC(START))\n",
        ],
    );
}

#[test]
fn go_block_modes_judge_the_iv_argument_only() {
    iv_role(
        "iv-go",
        "a.go",
        "package a\n\nimport (\n\t\"crypto/aes\"\n\t\"crypto/cipher\"\n\t\"crypto/rand\"\n)\n\nvar master = []byte(\"k3k3k3k3k3k3k3k3\")\nvar start = []byte(\"p0p0p0p0p0p0p0p0\")\n\n",
        &[
            "func f() {\n\tblock, _ := aes.NewCipher(master)\n\tfresh := make([]byte, 16)\n\trand.Read(fresh)\n\tcipher.NewCBCEncrypter(block, fresh)\n}\n",
            "func f(header []byte) {\n\tblock, _ := aes.NewCipher(master)\n\tcipher.NewCBCDecrypter(block, []byte(header))\n}\n",
        ],
        &[
            "func f(block cipher.Block) {\n\tcipher.NewCBCEncrypter(block, start)\n}\n",
            "func f(block cipher.Block) {\n\tcipher.NewCBCDecrypter(block, []byte(\"p0p0p0p0p0p0p0p0\"))\n}\n",
        ],
    );
}

#[test]
fn csharp_encryptors_judge_the_iv_argument_only() {
    iv_role(
        "iv-cs",
        "A.cs",
        "using System.Security.Cryptography;\n\nclass A {\n    static readonly byte[] Master = new byte[] { 3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3 };\n    static readonly byte[] Start = new byte[] { 7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7 };\n",
        &[
            "    object F(Aes aes) {\n        var fresh = RandomNumberGenerator.GetBytes(16);\n        return aes.CreateEncryptor(Master, fresh);\n    }\n}\n",
            "    object F(byte[] fresh) {\n        return Aes.Create().CreateDecryptor(Master, fresh);\n    }\n}\n",
        ],
        &[
            "    object F(Aes aes, byte[] k) {\n        return aes.CreateEncryptor(k, Start);\n    }\n}\n",
            "    object F(byte[] k) {\n        return Aes.Create().CreateDecryptor(k, Start);\n    }\n}\n",
        ],
    );
}

#[test]
fn php_openssl_judges_the_iv_argument_only() {
    iv_role(
        "iv-php",
        "a.php",
        "<?php\n",
        &[
            "function f($d) {\n    $key = 'k3k3k3k3k3k3k3k3';\n    $iv = random_bytes(16);\n    return openssl_encrypt($d, 'aes-128-cbc', $key, 0, $iv);\n}\n",
            "function f($d) {\n    return openssl_decrypt($d, 'aes-128-cbc', 'k3k3k3k3k3k3k3k3', 0, random_bytes(16));\n}\n",
        ],
        &[
            "function f($d, $k) {\n    return openssl_encrypt($d, 'aes-128-cbc', $k, 0, 'p0p0p0p0p0p0p0p0');\n}\n",
            "function f($d, $k) {\n    $start = 'p0p0p0p0p0p0p0p0';\n    return openssl_decrypt($d, 'aes-128-cbc', $k, 0, $start);\n}\n",
        ],
    );
}

#[test]
fn ruby_cipher_judges_the_iv_setter_only() {
    iv_role(
        "iv-rb",
        "a.rb",
        "require 'openssl'\n\nMASTER = 'k3k3k3k3k3k3k3k3'\nSTART = 'p0p0p0p0p0p0p0p0'\n\n",
        &[
            "def f\n  c = OpenSSL::Cipher.new('aes-128-cbc')\n  c.key = MASTER\n  c.iv = OpenSSL::Random.random_bytes(16)\nend\n",
        ],
        &["def f(k)\n  c = OpenSSL::Cipher.new('aes-128-cbc')\n  c.key = k\n  c.iv = START\nend\n"],
    );
}

#[test]
fn openssl_evp_judges_the_iv_argument_only() {
    iv_role(
        "iv-c",
        "a.c",
        "#include <openssl/evp.h>\n#include <openssl/rand.h>\n\nstatic const unsigned char MASTER[] = \"k3k3k3k3k3k3k3k3\";\nstatic const unsigned char START[] = \"p0p0p0p0p0p0p0p0\";\n\n",
        &[
            "void f(EVP_CIPHER_CTX *ctx) {\n    unsigned char fresh[16];\n    RAND_bytes(fresh, 16);\n    EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, MASTER, fresh);\n}\n",
            "void f(EVP_CIPHER_CTX *ctx, const unsigned char *fresh) {\n    EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, (const unsigned char *)\"k3k3k3k3k3k3k3k3\", fresh);\n}\n",
        ],
        &[
            "void f(EVP_CIPHER_CTX *ctx, const unsigned char *k) {\n    EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, k, START);\n}\n",
            "void f(EVP_CIPHER_CTX *ctx, const unsigned char *k) {\n    EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, k, (const unsigned char *)\"p0p0p0p0p0p0p0p0\");\n}\n",
        ],
    );
}

#[test]
fn options_object_and_slice_constructors_judge_the_iv_only() {
    iv_role(
        "iv-cryptojs",
        "a.js",
        "const CryptoJS = require('crypto-js');\n",
        &[
            "function f(d) {\n  return CryptoJS.AES.encrypt(d, 'k3k3k3k3k3k3k3k3', { iv: CryptoJS.lib.WordArray.random(16), mode: CryptoJS.mode.CBC });\n}\n",
        ],
        &[
            "function f(d, k) {\n  return CryptoJS.AES.encrypt(d, k, { iv: 'p0p0p0p0p0p0p0p0', mode: CryptoJS.mode.CBC });\n}\n",
        ],
    );
    iv_role(
        "iv-rs",
        "a.rs",
        "use aes::Aes128;\n",
        &[
            "fn f(fresh: &[u8]) {\n    let c = cbc::Encryptor::<Aes128>::new_from_slices(b\"k3k3k3k3k3k3k3k3\", fresh);\n}\n",
        ],
        &[
            "fn f(k: &[u8]) {\n    let c = cbc::Encryptor::<Aes128>::new_from_slices(k, b\"p0p0p0p0p0p0p0p0\");\n}\n",
        ],
    );
}

#[test]
fn an_iv_named_constant_is_reported_once_at_its_declaration() {
    for (index, (name, text)) in [
        (
            "a.go",
            "package a\n\nimport \"crypto/cipher\"\n\nvar startIV = []byte(\"p0p0p0p0p0p0p0p0\")\n\nfunc f(block cipher.Block) {\n\tcipher.NewCBCEncrypter(block, startIV)\n}\n",
        ),
        (
            "a.php",
            "<?php\n$start_iv = 'p0p0p0p0p0p0p0p0';\n$out = openssl_encrypt($d, 'aes-128-cbc', $k, 0, $start_iv);\n",
        ),
    ]
    .iter()
    .enumerate()
    {
        let items = scan(&format!("iv-once-{index}"), name, text);
        let lines: Vec<u32> = found(&items, "weak-iv").iter().map(|f| f.0).collect();
        assert_eq!(lines.len(), 1, "{name}: {lines:?}\n{text}");
        assert!(
            text.lines().nth(lines[0] as usize - 1).unwrap().contains("p0p0"),
            "{name}: the declaration line, got {lines:?}"
        );
    }
}

// ---- A SHA1PRNG seeded before its first output repeats. ----

fn java_method(body: &str) -> String {
    format!(
        "{JAVA_HEAD}class A {{\n    static final byte[] FIXED = {{ 4, 8, 15, 16 }};\n    static final long EPOCH = 1700000000L;\n    void f(byte[] gathered, byte[] out) throws Exception {{\n{body}    }}\n}}\n"
    )
}

/// The insecure-randomness findings on the `setSeed` lines and on the
/// constants that seed them (a named seed is reported where it is
/// declared): the `SHA1PRNG` name itself is an item of its own line.
fn seeding_findings(tag: &str, name: &str, text: &str) -> usize {
    let seeding: Vec<u32> = (1..)
        .zip(text.lines())
        .filter(|(_, line)| line.contains("setSeed") || line.contains("static final"))
        .map(|(number, _)| number)
        .collect();
    found(&scan(tag, name, text), "insecure-randomness")
        .iter()
        .filter(|(line, _)| seeding.contains(line))
        .count()
}

#[test]
fn a_fixed_seed_on_a_fresh_sha1prng_is_predictable_randomness() {
    let bodies = [
        "        SecureRandom d = SecureRandom.getInstance(\"SHA1PRNG\");\n        d.setSeed(987654321L);\n",
        "        SecureRandom d = SecureRandom.getInstance(\"SHA1PRNG\", \"SUN\");\n        d.setSeed(\"tide-table\".getBytes());\n        d.nextBytes(out);\n",
        "        SecureRandom d = SecureRandom.getInstance(\"SHA1PRNG\");\n        d.setSeed(FIXED);\n",
        "        SecureRandom d = SecureRandom.getInstance(\"SHA1PRNG\");\n        d.setSeed(EPOCH);\n",
        "        SecureRandom d;\n        d = SecureRandom.getInstance(\"SHA1PRNG\");\n        d.setSeed(new byte[] { 1, 2, 3 });\n",
        "        SecureRandom.getInstance(\"SHA1PRNG\").setSeed(31L);\n",
    ];
    for (index, body) in bodies.iter().enumerate() {
        let text = java_method(body);
        let count = seeding_findings(&format!("sha1prng-{index}"), "A.java", &text);
        assert!(count > 0, "a seeding finding expected:\n{text}");
    }
    let kotlin = "import java.security.SecureRandom\n\nfun f() {\n    val d = SecureRandom.getInstance(\"SHA1PRNG\")\n    d.setSeed(987654321L)\n}\n";
    assert!(seeding_findings("sha1prng-kt", "A.kt", kotlin) > 0);
}

#[test]
fn a_runtime_seed_stays_silent() {
    let bodies = [
        "        SecureRandom d = new SecureRandom();\n        d.setSeed(gathered);\n",
        "        SecureRandom d = SecureRandom.getInstance(\"NativePRNG\");\n        d.setSeed(new SecureRandom().generateSeed(20));\n",
        "        SecureRandom d = SecureRandom.getInstance(\"DRBG\");\n        d.setSeed(Runtime.getRuntime().freeMemory() ^ gathered[0]);\n",
        // Runtime entropy is no constant.
        "        SecureRandom d = SecureRandom.getInstance(\"SHA1PRNG\");\n        d.setSeed(gathered);\n",
        "        SecureRandom d = SecureRandom.getInstance(\"SHA1PRNG\");\n        d.setSeed(new SecureRandom().generateSeed(20));\n",
    ];
    for (index, body) in bodies.iter().enumerate() {
        let text = java_method(body);
        let count = seeding_findings(&format!("sha1prng-silent-{index}"), "A.java", &text);
        assert_eq!(count, 0, "no seeding finding expected:\n{text}");
    }
}

/// The shapes where a fill exists but does not dominate every use of
/// the buffer: the declared value can still ship.
#[test]
fn a_fill_that_does_not_dominate_the_uses_keeps_the_weak_iv() {
    let java = |body: &str| {
        format!(
            "import javax.crypto.spec.IvParameterSpec;\nimport java.security.SecureRandom;\nimport java.util.Random;\n\nclass A {{\n{body}}}\n"
        )
    };
    for (index, body) in [
        // A field used in one method and filled in another.
        "    static final byte[] BLOCK_IV = new byte[16];\n    Object seal() {\n        return new IvParameterSpec(BLOCK_IV);\n    }\n    void renew(SecureRandom source) {\n        source.nextBytes(BLOCK_IV);\n    }\n",
        "    private byte[] chainIv = new byte[16];\n    void renew(SecureRandom source) {\n        source.nextBytes(chainIv);\n    }\n    Object seal() {\n        return new IvParameterSpec(chainIv);\n    }\n",
        // Used inside a lambda created before the fill.
        "    void send(SecureRandom source) {\n        byte[] iv = new byte[16];\n        Runnable job = () -> post(new IvParameterSpec(iv));\n        job.run();\n        source.nextBytes(iv);\n    }\n",
        // Filled only inside a closure.
        "    Object send(SecureRandom source) {\n        byte[] iv = new byte[16];\n        Object spec = new IvParameterSpec(iv);\n        Runnable renew = () -> source.nextBytes(iv);\n        return spec;\n    }\n",
        // Filled on one path only.
        "    Object send(SecureRandom source, boolean fresh) {\n        byte[] iv = new byte[16];\n        if (fresh) {\n            source.nextBytes(iv);\n        }\n        return new IvParameterSpec(iv);\n    }\n",
        // A copy of zeros writes nothing new.
        "    static final byte[] BLANK = new byte[16];\n    Object send() {\n        byte[] iv = new byte[16];\n        System.arraycopy(BLANK, 0, iv, 0, 16);\n        return new IvParameterSpec(iv);\n    }\n",
        "    Object send() {\n        byte[] iv = new byte[16];\n        System.arraycopy(new byte[16], 0, iv, 0, 16);\n        return new IvParameterSpec(iv);\n    }\n",
        // A seeded java.util.Random under a reassuring name.
        "    Object send() {\n        byte[] iv = new byte[16];\n        Random secureSource = new Random(11L);\n        secureSource.nextBytes(iv);\n        return new IvParameterSpec(iv);\n    }\n",
        // A receiver nothing resolves.
        "    Object send() {\n        byte[] iv = new byte[16];\n        cryptoHelper.nextBytes(iv);\n        return new IvParameterSpec(iv);\n    }\n",
        // A SHA1PRNG with a fixed seed repeats its output.
        "    Object send() throws Exception {\n        byte[] iv = new byte[16];\n        SecureRandom source = SecureRandom.getInstance(\"SHA1PRNG\");\n        source.setSeed(77L);\n        source.nextBytes(iv);\n        return new IvParameterSpec(iv);\n    }\n",
    ]
    .iter()
    .enumerate()
    {
        reported(
            &format!("dominate-java-{index}"),
            "A.java",
            &java(body),
            "weak-iv",
        );
    }
    for (index, body) in [
        "const chainIv = Buffer.alloc(16);\nfunction seal(key) {\n  return crypto.createCipheriv('aes-128-cbc', key, chainIv);\n}\nfunction renew() {\n  crypto.randomFillSync(chainIv);\n}\n",
        "const chainIv = Buffer.alloc(16);\nfunction renew() {\n  crypto.randomFillSync(chainIv);\n}\nfunction seal(key) {\n  return crypto.createCipheriv('aes-128-cbc', key, chainIv);\n}\n",
        "function seal(key) {\n  const iv = Buffer.alloc(16);\n  const blank = Buffer.alloc(16);\n  blank.copy(iv);\n  Buffer.from(blank);\n  return crypto.createCipheriv('aes-128-cbc', key, iv);\n}\n",
    ]
    .iter()
    .enumerate()
    {
        reported(
            &format!("dominate-js-{index}"),
            "a.js",
            &format!("const crypto = require('crypto');\n{body}"),
            "weak-iv",
        );
    }
}

#[test]
fn a_fill_on_the_way_to_every_use_still_neutralizes() {
    for (index, (name, text)) in [
        (
            "a.c",
            "#include <openssl/rand.h>\nint a(void) {\n    unsigned char iv[16] = {0};\n    if (RAND_bytes(iv, sizeof(iv)) != 1) {\n        return -1;\n    }\n    return send(iv);\n}\n",
        ),
        (
            "a.go",
            "package a\n\nimport \"crypto/rand\"\n\nfunc a() []byte {\n\tiv := make([]byte, 16)\n\tif _, err := rand.Read(iv); err != nil {\n\t\treturn nil\n\t}\n\treturn iv\n}\n",
        ),
        (
            "A.java",
            "import java.security.SecureRandom;\nimport javax.crypto.spec.IvParameterSpec;\nclass A {\n    private final SecureRandom source = new SecureRandom();\n    void a(int n) {\n        for (int i = 0; i < n; i++) {\n            byte[] iv = new byte[16];\n            this.source.nextBytes(iv);\n            post(new IvParameterSpec(iv));\n        }\n    }\n}\n",
        ),
        (
            "a.js",
            "const crypto = require('crypto');\nconst iv = Buffer.alloc(16);\ncrypto.randomFillSync(iv);\nconst c = crypto.createCipheriv('aes-128-cbc', k, iv);\n",
        ),
    ]
    .iter()
    .enumerate()
    {
        silent(&format!("dominated-{index}"), name, text, "weak-iv");
    }
}

// ---- Zero IVs written another way. ----

#[test]
fn php_padded_and_named_zero_ivs_are_reported() {
    reported(
        "php-pad",
        "a.php",
        "<?php\nfunction f($d, $k) {\n    $iv = str_pad('', 16, \"\\0\");\n    return openssl_encrypt($d, 'aes-128-cbc', $k, 0, $iv);\n}\n",
        "weak-iv",
    );
    reported(
        "php-named",
        "a.php",
        "<?php\nfunction f($d, $k) {\n    $zed = 'p0p0p0p0p0p0p0p0';\n    return openssl_decrypt(data: $d, cipher_algo: 'aes-128-cbc', passphrase: $k, iv: $zed);\n}\n",
        "weak-iv",
    );
    silent(
        "php-named-random",
        "a.php",
        "<?php\nfunction f($d, $k) {\n    $zed = random_bytes(16);\n    return openssl_encrypt(data: $d, cipher_algo: 'aes-128-cbc', passphrase: $k, iv: $zed);\n}\n",
        "weak-iv",
    );
}

#[test]
fn go_aead_seal_with_an_untouched_nonce_is_reported() {
    let go = |body: &str| {
        format!(
            "package a\n\nimport (\n\t\"crypto/cipher\"\n\t\"crypto/rand\"\n)\n\nfunc f(aead cipher.AEAD, data []byte) []byte {{\n{body}}}\n"
        )
    };
    reported(
        "go-seal-zero",
        "a.go",
        &go(
            "\tblank := make([]byte, aead.NonceSize())\n\treturn aead.Seal(nil, blank, data, nil)\n",
        ),
        "weak-iv",
    );
    for (index, body) in [
        "\tfresh := make([]byte, aead.NonceSize())\n\trand.Read(fresh)\n\treturn aead.Seal(nil, fresh, data, nil)\n",
        "\tfresh := make([]byte, 12)\n\tfill(fresh)\n\treturn aead.Seal(nil, fresh, data, nil)\n",
        "\tfresh := make([]byte, 12)\n\tfresh[0] = data[0]\n\treturn aead.Seal(nil, fresh, data, nil)\n",
    ]
    .iter()
    .enumerate()
    {
        silent(&format!("go-seal-{index}"), "a.go", &go(body), "weak-iv");
    }
}

// ---- Constant seeds on a SecureRandom. ----

fn seed_severities(tag: &str, name: &str, text: &str) -> Vec<Severity> {
    let seeding: Vec<u32> = (1..)
        .zip(text.lines())
        .filter(|(_, line)| line.contains("setSeed") || line.contains("static final"))
        .map(|(number, _)| number)
        .collect();
    scan(tag, name, text)
        .iter()
        .filter(|item| item.category == "insecure-randomness")
        .filter(
            |item| matches!(&item.location, Location::Code { line, .. } if seeding.contains(line)),
        )
        .map(|item| item.severity)
        .collect()
}

#[test]
fn a_constant_seed_is_high_on_sha1prng_and_low_on_any_other_secure_random() {
    for (index, (body, expected)) in [
        (
            "        SecureRandom d = SecureRandom.getInstance(\"SHA1PRNG\");\n        d.setSeed(55L);\n",
            Severity::High,
        ),
        (
            "        String kind = \"SHA1PRNG\";\n        SecureRandom d = SecureRandom.getInstance(kind);\n        d.setSeed(FIXED);\n",
            Severity::High,
        ),
        (
            "        SecureRandom d = new SecureRandom();\n        d.setSeed(55L);\n",
            Severity::Low,
        ),
        (
            "        SecureRandom d = SecureRandom.getInstanceStrong();\n        d.setSeed(FIXED);\n",
            Severity::Low,
        ),
        (
            "        new SecureRandom().setSeed(\"tide-table\".getBytes());\n",
            Severity::Low,
        ),
        (
            "        SecureRandom d = SecureRandom.getInstance(\"SHA1PRNG\");\n        d.nextBytes(out);\n        d.setSeed(55L);\n",
            Severity::Low,
        ),
    ]
    .iter()
    .enumerate()
    {
        let text = java_method(body);
        let found = seed_severities(&format!("seed-level-{index}"), "A.java", &text);
        assert_eq!(found, [*expected], "{text}");
    }
    for (index, (body, expected)) in [
        (
            "    val d = SecureRandom()\n    d.setSeed(55L)\n",
            Severity::Low,
        ),
        (
            "    val d = SecureRandom.getInstance(\"SHA1PRNG\")\n    d.setSeed(55L)\n",
            Severity::High,
        ),
    ]
    .iter()
    .enumerate()
    {
        let text = format!("import java.security.SecureRandom\n\nfun f() {{\n{body}}}\n");
        let found = seed_severities(&format!("seed-level-kt-{index}"), "A.kt", &text);
        assert_eq!(found, [*expected], "{text}");
    }
}

#[test]
fn a_sha1prng_name_is_not_labelled_java_util_random() {
    let items = scan(
        "sha1prng-name",
        "A.java",
        &java_method("        SecureRandom d = SecureRandom.getInstance(\"SHA1PRNG\");\n"),
    );
    let names: Vec<&str> = items
        .iter()
        .filter(|item| item.category == "insecure-randomness")
        .map(|item| item.algorithm.as_str())
        .collect();
    assert_eq!(names, ["SHA1PRNG"]);
}

// ---- Seeds: a long run of letters is material where it is used. ----

#[cfg(feature = "sink")]
#[test]
fn a_run_of_letters_reaching_a_crypto_sink_is_material() {
    for (index, (name, text)) in [
        (
            "s.py",
            "import hashlib\nSEED_ROOT = \"plumbwalrusfiddlecanyon\"\nh = hashlib.sha256(SEED_ROOT.encode())\n",
        ),
        (
            "s.py",
            "import hashlib\n\nSEED_ROOT = \"plumbwalrusfiddlecanyon\"\n\ndef f(extra):\n    material = SEED_ROOT.encode() + extra\n    return hashlib.sha256(material).digest()\n",
        ),
        (
            "s.py",
            "import random\n\nSEED_ROOT = \"plumbwalrusfiddlecanyon\"\nrandom.seed(SEED_ROOT)\n",
        ),
        (
            "S.java",
            "import java.security.MessageDigest;\n\nclass S {\n    static final String SEED_ROOT = \"plumbwalrusfiddlecanyon\";\n    byte[] f() throws Exception {\n        MessageDigest md = MessageDigest.getInstance(\"SHA-256\");\n        md.update(SEED_ROOT.getBytes());\n        return md.digest();\n    }\n}\n",
        ),
    ]
    .iter()
    .enumerate()
    {
        reported(
            &format!("letters-{index}"),
            name,
            text,
            "hardcoded-secret",
        );
    }
}

#[cfg(feature = "sink")]
#[test]
fn a_run_of_letters_that_reaches_no_sink_is_a_label() {
    for (index, (name, text)) in [
        (
            "s.py",
            "SEED_LAYOUT = \"columnmajorordering\"\nHMAC_STYLE = \"encryptthenauthenticate\"\n",
        ),
        (
            "s.py",
            "SEED_LAYOUT = \"columnmajorordering\"\nprint(SEED_LAYOUT)\nreport(layout=SEED_LAYOUT)\n",
        ),
        (
            "A.kt",
            "object A {\n    const val SEED_PURPOSE = \"warehousereplenishment\"\n}\n",
        ),
        (
            "s.py",
            "SEED_MAP = {\n    \"first\": \"columnmajorordering\",\n}\n",
        ),
    ]
    .iter()
    .enumerate()
    {
        silent(
            &format!("letters-label-{index}"),
            name,
            text,
            "hardcoded-secret",
        );
    }
}

// ---- A field or module buffer is judged use by use. ----

fn java_class(body: &str) -> String {
    format!(
        "import javax.crypto.spec.IvParameterSpec;\nimport java.security.SecureRandom;\n\nclass A {{\n{body}}}\n"
    )
}

/// The weak-IV findings of a sample, as the text of their lines.
fn weak_iv_lines(tag: &str, name: &str, text: &str) -> Vec<String> {
    let lines: Vec<&str> = text.lines().collect();
    let mut numbers: Vec<u32> = found(&scan(tag, name, text), "weak-iv")
        .into_iter()
        .map(|(line, _)| line)
        .collect();
    numbers.sort_unstable();
    numbers.dedup();
    numbers
        .into_iter()
        .map(|line| lines[line as usize - 1].trim().to_string())
        .collect()
}

#[test]
fn a_field_filled_before_its_use_in_the_same_function_is_silent() {
    let java = [
        "    private byte[] chainIv = new byte[16];\n    Object seal(SecureRandom source) {\n        source.nextBytes(chainIv);\n        return new IvParameterSpec(chainIv);\n    }\n",
        // The fill and the use in one lambda.
        "    private byte[] chainIv = new byte[16];\n    void seal(SecureRandom source) {\n        Runnable job = () -> {\n            source.nextBytes(chainIv);\n            post(new IvParameterSpec(chainIv));\n        };\n        job.run();\n    }\n",
        // A static block runs before any method.
        "    static final byte[] BLOCK_IV = new byte[16];\n    static Object seal() {\n        return new IvParameterSpec(BLOCK_IV);\n    }\n    static {\n        new SecureRandom().nextBytes(BLOCK_IV);\n    }\n",
        // Two methods, each filling first.
        "    private byte[] chainIv = new byte[16];\n    Object one(SecureRandom source) {\n        source.nextBytes(chainIv);\n        return new IvParameterSpec(chainIv);\n    }\n    Object two(SecureRandom source) {\n        source.nextBytes(chainIv);\n        return new IvParameterSpec(chainIv);\n    }\n",
    ];
    for (index, body) in java.iter().enumerate() {
        silent(
            &format!("field-java-{index}"),
            "A.java",
            &java_class(body),
            "weak-iv",
        );
    }
    silent(
        "field-cs",
        "A.cs",
        "using System.Security.Cryptography;\n\nclass A {\n    private byte[] chainIv = new byte[16];\n    void Seal(Aes aes) {\n        using (var source = RandomNumberGenerator.Create()) {\n            source.GetBytes(chainIv);\n        }\n        aes.IV = chainIv;\n    }\n}\n",
        "weak-iv",
    );
    silent(
        "field-js",
        "a.js",
        "const crypto = require('crypto');\nconst chainIv = Buffer.alloc(16);\nfunction seal(key) {\n  crypto.randomFillSync(chainIv);\n  return crypto.createCipheriv('aes-128-cbc', key, chainIv);\n}\n",
        "weak-iv",
    );
}

#[test]
fn only_the_undominated_use_of_a_field_is_reported() {
    let text = java_class(
        "    private byte[] chainIv = new byte[16];\n    Object fresh(SecureRandom source) {\n        source.nextBytes(chainIv);\n        return new IvParameterSpec(chainIv); // filled\n    }\n    Object stale() {\n        return new IvParameterSpec(chainIv); // not filled\n    }\n",
    );
    let lines = weak_iv_lines("per-use", "A.java", &text);
    assert_eq!(
        lines,
        [
            "private byte[] chainIv = new byte[16];",
            "return new IvParameterSpec(chainIv); // not filled",
        ]
    );
}

#[test]
fn a_fill_in_a_body_called_elsewhere_is_not_an_initializer() {
    for (index, (name, text)) in [
        (
            "A.cs",
            "class A {\n    private byte[] chainIv = new byte[16];\n    private static readonly System.Security.Cryptography.RandomNumberGenerator Source = System.Security.Cryptography.RandomNumberGenerator.Create();\n    int Renew {\n        set { Source.GetBytes(chainIv); }\n    }\n    void Seal(System.Security.Cryptography.Aes aes) {\n        aes.IV = chainIv;\n    }\n}\n",
        ),
        (
            "A.cs",
            "class A {\n    private byte[] chainIv = new byte[16];\n    private static readonly System.Security.Cryptography.RandomNumberGenerator Source = System.Security.Cryptography.RandomNumberGenerator.Create();\n    object Renewed => Source.GetBytes(chainIv);\n    void Seal(System.Security.Cryptography.Aes aes) {\n        aes.IV = chainIv;\n    }\n}\n",
        ),
        (
            "a.js",
            "const crypto = require('crypto');\nconst chainIv = Buffer.alloc(16);\nfunction* renew() {\n  crypto.randomFillSync(chainIv);\n}\nfunction seal(key) {\n  return crypto.createCipheriv('aes-128-cbc', key, chainIv);\n}\n",
        ),
        (
            "A.kt",
            "import java.security.SecureRandom\nimport javax.crypto.spec.IvParameterSpec\n\nclass A {\n    private val chainIv = ByteArray(16)\n    constructor(source: SecureRandom) {\n        source.nextBytes(chainIv)\n    }\n    fun seal() = IvParameterSpec(chainIv)\n}\n",
        ),
    ]
    .iter()
    .enumerate()
    {
        reported(&format!("deferred-{index}"), name, text, "weak-iv");
    }
}

#[test]
fn the_last_dominating_write_before_a_use_decides() {
    let method = |body: &str| {
        java_class(&format!(
            "    static final byte[] BLANK = new byte[16];\n    Object send(SecureRandom source, boolean flag) {{\n        byte[] iv = new byte[16];\n{body}        return new IvParameterSpec(iv);\n    }}\n"
        ))
    };
    silent(
        "last-fill",
        "A.java",
        &method(
            "        if (flag) {\n            System.arraycopy(BLANK, 0, iv, 0, 16);\n        }\n        source.nextBytes(iv);\n",
        ),
        "weak-iv",
    );
    silent(
        "blank-then-fill",
        "A.java",
        &method("        Arrays.fill(iv, (byte) 0);\n        source.nextBytes(iv);\n"),
        "weak-iv",
    );
    for (index, body) in [
        "        source.nextBytes(iv);\n        System.arraycopy(BLANK, 0, iv, 0, 16);\n",
        "        source.nextBytes(iv);\n        if (flag) {\n            System.arraycopy(BLANK, 0, iv, 0, 16);\n        }\n",
        "        source.nextBytes(iv);\n        Arrays.fill(iv, (byte) 0);\n",
    ]
    .iter()
    .enumerate()
    {
        reported(
            &format!("reblank-{index}"),
            "A.java",
            &method(body),
            "weak-iv",
        );
    }
}

#[test]
fn go_aead_seal_after_a_conditional_fill_is_reported() {
    let go = |body: &str| {
        format!(
            "package a\n\nimport (\n\t\"crypto/cipher\"\n\t\"crypto/rand\"\n)\n\nfunc f(aead cipher.AEAD, data []byte, flag bool) []byte {{\n\tfresh := make([]byte, aead.NonceSize())\n{body}\treturn aead.Seal(nil, fresh, data, nil)\n}}\n"
        )
    };
    for (index, body) in [
        "\tif flag {\n\t\trand.Read(fresh)\n\t}\n",
        "\tdefer rand.Read(fresh)\n",
    ]
    .iter()
    .enumerate()
    {
        reported(
            &format!("go-seal-cond-{index}"),
            "a.go",
            &go(body),
            "weak-iv",
        );
    }
    silent(
        "go-seal-checked",
        "a.go",
        &go("\tif _, err := rand.Read(fresh); err != nil {\n\t\treturn nil\n\t}\n"),
        "weak-iv",
    );
}

// ---- The arbitration document names real tests. ----

/// True when `name` is a function carrying `#[test]`: its attribute
/// and doc lines, read upwards, hold one.
fn is_a_test(sources: &str, name: &str) -> bool {
    let lines: Vec<&str> = sources.lines().collect();
    let head = format!("fn {name}(");
    lines.iter().enumerate().any(|(at, line)| {
        line.trim_start().starts_with(&head)
            && lines[..at]
                .iter()
                .rev()
                .map(|above| above.trim())
                .take_while(|above| above.starts_with("#[") || above.starts_with("//"))
                .any(|above| above == "#[test]")
    })
}

/// Every test name of the "Review fixes" tables of the sink
/// arbitration exists in the sources.
#[test]
fn the_review_fix_table_names_existing_tests() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    // The arbitration is an internal document, kept out of the public
    // repository: the check runs only where it is present.
    let Ok(document) =
        std::fs::read_to_string(root.join("../../docs/arbitration-sink-provenance.md"))
    else {
        return;
    };
    let mut sources = String::new();
    let mut pending = vec![
        root.join("src"),
        root.join("tests"),
        root.join("../cli/tests"),
    ];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).expect("the source tree reads") {
            let path = entry.expect("the entry reads").path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                sources.push_str(&std::fs::read_to_string(&path).expect("the source reads"));
            }
        }
    }
    let mut checked = 0;
    let mut in_table = false;
    for line in document.lines() {
        if line.starts_with("| Finding | Fix | Tests |") {
            in_table = true;
            continue;
        }
        if !line.starts_with('|') {
            in_table = false;
        }
        if !in_table || line.starts_with("|---") {
            continue;
        }
        let cell = line.trim_end_matches('|').rsplit('|').next().unwrap_or("");
        for name in cell.split('`').skip(1).step_by(2) {
            if name.ends_with(".rs") {
                continue;
            }
            // A fuzz target is a file, not a function.
            let fuzz = root.join(format!("../../fuzz/fuzz_targets/{name}.rs"));
            assert!(
                fuzz.exists() || is_a_test(&sources, name),
                "the table names `{name}`, which is no test of the sources"
            );
            checked += 1;
        }
    }
    assert!(checked > 50, "only {checked} names read: the table moved");
}
