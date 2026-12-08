//! A finding names the algorithm its line uses, so the report
//! recommends the right migration: a rule that covers several
//! algorithms reports the one it matched.

use std::collections::BTreeSet;

use scancipher_core::models::{CryptoItem, Location};
use scancipher_core::scan::{ScanOptions, scan_repo};

/// The findings of a one-file project.
fn findings(file: &str, lines: &[&str]) -> Vec<CryptoItem> {
    let dir = std::env::temp_dir().join(format!(
        "scancipher-algorithm-names-{}-{}",
        std::process::id(),
        file.replace('.', "-")
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(file), lines.join("\n")).unwrap();
    scan_repo(&dir, &ScanOptions::default())
        .expect("the fixture scans")
        .items
}

fn on_line(items: &[CryptoItem], number: usize) -> impl Iterator<Item = &CryptoItem> {
    items.iter().filter(
        move |item| matches!(&item.location, Location::Code { line, .. } if *line as usize == number),
    )
}

/// Every line is reported, and every finding on it carries the
/// expected algorithm.
fn assert_names(file: &str, cases: &[(&str, &str)]) {
    let lines: Vec<&str> = cases.iter().map(|(line, _)| *line).collect();
    let items = findings(file, &lines);
    for (index, (line, expected)) in cases.iter().enumerate() {
        let names: BTreeSet<&str> = on_line(&items, index + 1)
            .map(|item| item.algorithm.as_str())
            .collect();
        assert_eq!(names, BTreeSet::from([*expected]), "{file}: {line}");
    }
}

#[test]
fn jca_signatures_name_dsa_or_ecc() {
    assert_names(
        "Sign.java",
        &[
            (
                r#"Signature a = Signature.getInstance("SHA256withDSA");"#,
                "DSA",
            ),
            (
                r#"Signature b = Signature.getInstance("NONEwithDSA");"#,
                "DSA",
            ),
            (
                r#"Signature c = Signature.getInstance("SHA256withECDSA");"#,
                "ECC",
            ),
        ],
    );
}

#[test]
fn ruby_pkey_classes_name_their_algorithm_and_advice() {
    let cases = [
        ("a = OpenSSL::PKey::DH.new(2048)", "DH"),
        ("b = OpenSSL::PKey::DSA.new(2048)", "DSA"),
        (r#"c = OpenSSL::PKey::EC.new("prime256v1")"#, "ECC"),
        ("d = OpenSSL::PKey::RSA.new(2048)", "RSA"),
        ("e = OpenSSL::PKey::DH.new(1024)", "DH"),
        ("f = OpenSSL::PKey::DSA.new(1024)", "DSA"),
    ];
    assert_names("keys.rb", &cases);
    let items = findings("advice.rb", &["b = OpenSSL::PKey::DSA.new(2048)"]);
    assert!(!items.is_empty());
    for item in items {
        assert_eq!(
            item.migration.as_deref(),
            Some("ML-DSA-65"),
            "{}",
            item.rule_id
        );
        assert!(!item.recommendation.contains("RSA"), "{}", item.rule_id);
    }
}

#[test]
fn php_rsa_encryption_functions_are_reported() {
    let items = findings(
        "seal.php",
        &[
            "<?php",
            "openssl_public_encrypt($data, $out, $key);",
            "openssl_private_decrypt($out, $plain, $private);",
            "openssl_private_encrypt($data, $out, $private);",
            "openssl_public_decrypt($out, $plain, $key);",
        ],
    );
    for number in 2..=5 {
        let item = on_line(&items, number)
            .next()
            .expect("the call is reported");
        assert_eq!(item.algorithm, "RSA");
        assert_eq!(item.category, "quantum-risk");
        assert!(item.migration.as_deref().unwrap().starts_with("ML-KEM"));
    }
}

#[test]
fn php_key_type_names_the_generated_key() {
    assert_names(
        "keys.php",
        &[
            (
                "<?php openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_DSA]);",
                "DSA",
            ),
            (
                "<?php openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_DH]);",
                "DH",
            ),
            (
                "<?php openssl_pkey_new(['curve_name' => 'secp521r1']);",
                "ECC",
            ),
            ("<?php openssl_pkey_new();", "RSA"),
            (
                "<?php openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC]);",
                "ECC",
            ),
            // The key type is read in the call's own arguments: a later
            // mention on the line, or another array key, names nothing.
            (
                "<?php $k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA]); // curve_name is set per key below",
                "RSA",
            ),
            (
                "<?php openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_DSA, 'note' => OPENSSL_KEYTYPE_EC]);",
                "DSA",
            ),
        ],
    );
}

#[test]
fn evp_key_types_are_named() {
    assert_names(
        "evp.c",
        &[
            ("a = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);", "RSA"),
            ("b = EVP_PKEY_CTX_new_id(EVP_PKEY_DSA, NULL);", "DSA"),
            ("c = EVP_PKEY_CTX_new_id(EVP_PKEY_DH, NULL);", "DH"),
            ("d = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);", "X25519"),
            ("e = EVP_PKEY_CTX_new_id(EVP_PKEY_X448, NULL);", "X448"),
            ("f = EVP_PKEY_CTX_new_id(EVP_PKEY_ED448, NULL);", "EdDSA"),
            ("g = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);", "ECC"),
        ],
    );
}

#[test]
fn dotnet_classes_are_named() {
    assert_names(
        "Keys.cs",
        &[
            ("var a = new DSACryptoServiceProvider();", "DSA"),
            ("var b = new DSACryptoServiceProvider(1024);", "DSA"),
            ("var c = new ECDsaCng();", "ECC"),
            ("var d = new ECDiffieHellmanCng();", "ECDH"),
            ("var e = new ECDiffieHellman();", "ECDH"),
            ("using var f = DSA.Create();", "DSA"),
            ("var g = new RSACryptoServiceProvider();", "RSA"),
        ],
    );
}

#[test]
fn javascript_schemes_are_named() {
    assert_names(
        "keys.js",
        &[
            ("crypto.subtle.sign({ name: 'ECDSA' }, key, data);", "ECC"),
            (
                "crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, key, 256);",
                "ECDH",
            ),
            ("crypto.generateKeyPairSync('dsa');", "DSA"),
            (
                "crypto.generateKeyPairSync('dsa', { modulusLength: 1024 });",
                "DSA",
            ),
            (
                "crypto.generateKeyPairSync('dsa', { modulusLength: 2048 });",
                "DSA",
            ),
            (
                "crypto.generateKeyPairSync('dh', { primeLength: 2048 });",
                "DH",
            ),
        ],
    );
}

#[test]
fn key_sizes_keep_the_algorithm_that_introduces_them() {
    assert_names(
        "keys.py",
        &[
            ("a = dsa.generate_private_key(key_size=2048)", "DSA"),
            ("b = dsa.generate_private_key(key_size=1024)", "DSA"),
            (
                "c = dh.generate_parameters(generator=2, key_size=2048)",
                "DH",
            ),
            (
                "d = dh.generate_parameters(generator=2, key_size=1024)",
                "DH",
            ),
            (
                "e = rsa.generate_private_key(public_exponent=65537, key_size=1024)",
                "RSA",
            ),
        ],
    );
}

#[test]
fn rust_paths_are_named() {
    assert_names(
        "keys.rs",
        &[
            (
                "let a = dsa::SigningKey::generate(&mut rng, components);",
                "DSA",
            ),
            (
                "let b = rsa::pkcs1v15::SigningKey::new(private_key);",
                "RSA",
            ),
            (
                "let c = ed25519_dalek::SigningKey::generate(&mut rng);",
                "EdDSA",
            ),
            ("key.verify(&ECDSA_P256_SHA256_FIXED, msg, sig)?;", "ECC"),
            ("let e = &signature::ED25519;", "EdDSA"),
            (
                "let f = p256::ecdh::EphemeralSecret::random(&mut rng);",
                "ECDH",
            ),
            ("let g = P256::EphemeralSecret::random(&mut rng);", "ECDH"),
        ],
    );
}

#[test]
fn ecb_and_hybrid_findings_name_what_they_match() {
    assert_names(
        "modes.php",
        &[(
            "<?php openssl_encrypt($data, 'aes-128-ecb', $key);",
            "AES-ECB",
        )],
    );
    let items = findings(
        "other.php",
        &[
            "<?php openssl_encrypt($data, 'BF-ECB', $key);",
            "<?php openssl_encrypt($data, 'SM4-ECB', $key);",
            "<?php $group = 'secp256r1mlkem768';",
        ],
    );
    for number in 1..=2 {
        let mode = on_line(&items, number)
            .find(|item| item.rule_id == "ECB-MODE")
            .expect("the mode is reported");
        assert_eq!(mode.algorithm, "ECB");
    }
    let hybrid = on_line(&items, 3)
        .find(|item| item.rule_id == "PQC-HYBRID-TLS")
        .expect("the hybrid is reported");
    assert_eq!(hybrid.algorithm, "SecP256r1MLKEM768");
}

/// The generator's declaration names the algorithm of a size set on
/// it, whether or not the receiver's name opens a line rule.
#[cfg(feature = "tree")]
#[test]
fn a_size_set_on_a_declared_generator_names_it() {
    let items = findings(
        "Gen.java",
        &[
            "class Gen { void f() throws Exception {",
            r#"KeyPairGenerator d = KeyPairGenerator.getInstance("DSA");"#,
            "d.initialize(2048);",
            r#"KeyPairGenerator h = KeyPairGenerator.getInstance("DH");"#,
            "h.initialize(1024);",
            r#"KeyPairGenerator kpg = KeyPairGenerator.getInstance("DSA");"#,
            "kpg.initialize(4096);",
            r#"KeyPairGenerator keyGen = KeyPairGenerator.getInstance("DiffieHellman");"#,
            "keyGen.initialize(1024);",
            "} }",
        ],
    );
    for (number, expected) in [(3, "DSA"), (5, "DH"), (7, "DSA"), (9, "DH")] {
        let names: BTreeSet<&str> = on_line(&items, number)
            .map(|item| item.algorithm.as_str())
            .collect();
        assert_eq!(names, BTreeSet::from([expected]), "line {number}");
    }
}

/// `ECDsa` and `ML-DSA` are one name each: their `dsa` tail is not a
/// DSA use.
#[cfg(feature = "tree")]
#[test]
fn the_tail_of_a_longer_name_is_not_dsa() {
    for (file, line) in [
        ("A.cs", "var a = new ECDsa();"),
        ("B.cs", "public ECDsa DeviceKey()"),
        (
            "C.cs",
            "using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);",
        ),
        (
            "d.js",
            r#"jwt.verify(token, key, { algorithms: ["ML-DSA-65"] });"#,
        ),
        ("e.py", r#"PQC_HASH_SIG = "SLH-DSA""#),
    ] {
        let items = findings(file, &[line]);
        assert!(
            items.iter().all(|item| item.algorithm != "DSA"),
            "{file}: {line}"
        );
    }
}
