//! Regression tests of the second independent review, through the
//! product (`scan_repo`): what a user's report shows, not one layer's
//! intermediate findings. The default build runs the engine and token
//! cases; the `sink` build runs them all.

#![cfg(feature = "tree")]

use std::path::PathBuf;

use scancipher_core::models::{CryptoItem, Location};
use scancipher_core::scan::{ScanOptions, scan_repo};

/// Scan one file written under the target's temporary directory.
fn scan(tag: &str, name: &str, text: &str) -> Vec<CryptoItem> {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("review-{tag}-{name}.d"));
    std::fs::create_dir_all(&dir).expect("the scratch corpus creates");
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
fn setseed_on_a_secure_generator_is_not_predictable_randomness() {
    let secure = [
        "class A {\n    void f() {\n        SecureRandom entropy = new SecureRandom();\n        entropy.setSeed(424242L);\n    }\n}\n",
        "class A {\n    private final SecureRandom random = new SecureRandom();\n    void f() {\n        random.setSeed(424242);\n    }\n}\n",
        "class A {\n    void f(SecureRandom random) {\n        random.setSeed(424242);\n    }\n}\n",
        "class A {\n    void f() throws Exception {\n        var rng = SecureRandom.getInstanceStrong();\n        rng.setSeed(424242);\n    }\n}\n",
        "class A {\n    void f() {\n        new SecureRandom().setSeed(424242);\n    }\n}\n",
        // An object nothing identifies as a generator.
        "class A {\n    void f() {\n        terrain.setSeed(7);\n    }\n}\n",
    ];
    for (index, body) in secure.iter().enumerate() {
        silent(
            &format!("setseed-{index}"),
            "A.java",
            &format!("{JAVA_HEAD}{body}"),
            "insecure-randomness",
        );
    }
    for (index, body) in [
        "fun f() {\n    val random = SecureRandom()\n    random.setSeed(424242L)\n}\n",
        "fun f(random: SecureRandom) {\n    random.setSeed(424242L)\n}\n",
    ]
    .iter()
    .enumerate()
    {
        silent(
            &format!("setseed-kt-{index}"),
            "A.kt",
            &format!("import javax.crypto.Cipher\nimport java.security.SecureRandom\n\n{body}"),
            "insecure-randomness",
        );
    }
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

// ---- The arbitration document names real tests. ----

/// Every test name of the "Review fixes" tables of the sink
/// arbitration exists in the sources.
#[test]
fn the_review_fix_table_names_existing_tests() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let document = std::fs::read_to_string(root.join("../../docs/arbitration-sink-provenance.md"))
        .expect("the arbitration reads");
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
                fuzz.exists() || sources.contains(&format!("fn {name}(")),
                "the table names `{name}`, which is no test of the sources"
            );
            checked += 1;
        }
    }
    assert!(checked > 50, "only {checked} names read: the table moved");
}
