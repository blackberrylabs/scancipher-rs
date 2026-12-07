//! Phase 3 exit criteria: a throwaway private key generated at test
//! time is detected and its bytes never reach any surface; the item
//! id hash excludes the secret; annotated `long` paths yield high
//! priority and long-lived exposure; known dependencies are
//! inventoried with the `dependency` marking; profiles and dated
//! suppressions behave as specified; the golden reports of the
//! labeled corpus validate against the pinned schemas.

use std::path::{Path, PathBuf};
use std::process::Command;

use scancipher_core::config::ScanConfig;
use scancipher_core::export::{to_cbom, to_sarif};
use scancipher_core::models::{
    CryptoItem, DataLifetime, Evidence, Location, MigrationPriority, Origin, PqcState,
    QuantumExposure, ScanReport, Severity,
};
use scancipher_core::scan::{ScanOptions, scan_repo};
use serde_json::Value;

fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("scancipher-p3-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn scan(dir: &Path) -> ScanReport {
    scan_repo(dir, &ScanOptions::default()).expect("the fixture scans")
}

fn corpus_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/labeled")
}

// --- exit criterion: throwaway private key ---

/// Generate a throwaway RSA key with openssl, at test time: never
/// committed, never reused.
fn throwaway_key() -> Option<String> {
    // openssl is a test-time convenience, not a build dependency: when
    // the binary is absent (Windows runners, minimal images) the
    // throwaway-key tests skip with a notice instead of failing.
    let output = match Command::new("openssl").args(["genrsa", "2048"]).output() {
        Ok(output) if output.status.success() => output,
        _ => {
            eprintln!("openssl not available: skipping the throwaway-key test");
            return None;
        }
    };
    Some(String::from_utf8(output.stdout).expect("openssl output is UTF-8"))
}

/// The base64 body of a PEM key, without header, footer and newlines.
fn pem_body(pem: &str) -> String {
    pem.lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<String>()
}

#[test]
fn throwaway_private_key_is_detected_and_never_surfaces() {
    let dir = scratch_dir("secret");
    let Some(key) = throwaway_key() else { return };
    std::fs::write(dir.join("server.pem"), &key).unwrap();
    let report = scan(&dir);

    let item = report
        .items
        .iter()
        .find(|i| i.rule_id == "SECRET-PEM-PRIVATE")
        .expect("the private key is detected");
    assert_eq!(item.severity, Severity::Critical);
    assert_eq!(item.category, "hardcoded-secret");
    match &item.evidence {
        Some(Evidence::Secret { kind, .. }) => assert_eq!(kind, "pem-private-key"),
        other => panic!("evidence must be redacted, got {other:?}"),
    }

    // Every produced surface: the report, its CBOM, its SARIF, the
    // item ids and the debug dump. No window of 6 characters of the
    // key body may appear in any of them.
    let surfaces = [
        serde_json::to_string(&report).unwrap(),
        serde_json::to_string(&to_cbom(&report)).unwrap(),
        serde_json::to_string(&to_sarif(&report)).unwrap(),
        report.items.iter().map(|i| i.id.clone()).collect(),
        format!("{:?}", report.items),
    ];
    let body = pem_body(&key);
    assert!(body.len() > 100, "the generated key has a real body");
    for window in body.as_bytes().windows(6) {
        let window = String::from_utf8_lossy(window);
        for surface in &surfaces {
            assert!(
                !surface.contains(window.as_ref()),
                "secret bytes surfaced: {window}"
            );
        }
    }
}

#[test]
fn secret_item_ids_exclude_the_secret_bytes() {
    // Two different throwaway keys, same path, same length of body:
    // identical item ids. The hash never sees the bytes.
    let dir = scratch_dir("ids");
    let Some(first_key) = throwaway_key() else {
        return;
    };
    std::fs::write(dir.join("server.pem"), first_key).unwrap();
    let first = scan(&dir)
        .items
        .iter()
        .find(|i| i.rule_id == "SECRET-PEM-PRIVATE")
        .expect("detected")
        .id
        .clone();
    let Some(second_key) = throwaway_key() else {
        return;
    };
    std::fs::write(dir.join("server.pem"), second_key).unwrap();
    let second = scan(&dir)
        .items
        .iter()
        .find(|i| i.rule_id == "SECRET-PEM-PRIVATE")
        .expect("detected")
        .id
        .clone();
    assert_eq!(first, second, "the id hash excludes the secret bytes");
}

// --- exit criterion: `long` annotation ---

#[test]
fn long_annotated_path_yields_high_priority_and_long_lived_exposure() {
    let dir = scratch_dir("lifetime");
    std::fs::write(
        dir.join(".scancipher.toml"),
        "[lifetime]\n\"keys/\" = \"long\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(dir.join("keys")).unwrap();
    std::fs::write(
        dir.join("keys/rsa_util.py"),
        "from Crypto.PublicKey import RSA\nkey = RSA.generate(3072)\n",
    )
    .unwrap();
    let report = scan(&dir);
    let item = report
        .items
        .iter()
        .find(|i| i.rule_id == "RSA-GEN")
        .expect("the RSA usage is detected");
    assert_eq!(item.data_lifetime, Some(DataLifetime::Long));
    assert_eq!(item.migration_priority, Some(MigrationPriority::High));
    assert_eq!(report.quantum.exposure, QuantumExposure::LongLived);
    // Both the import and the generation sit on the annotated path.
    assert_eq!(report.quantum.migration_priorities.high, 2);
}

// --- exit criterion: dependency inventory ---

#[test]
fn known_cryptographic_dependencies_are_inventoried() {
    let dir = scratch_dir("deps");
    std::fs::write(
        dir.join("Cargo.lock"),
        "# This file is automatically @generated by Cargo.\nversion = 4\n\n[[package]]\nname = \"rustls\"\nversion = \"0.23.22\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.219\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("package-lock.json"),
        "{\n  \"packages\": {\n    \"node_modules/crypto-js\": {\"version\": \"4.2.0\"}\n  }\n}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("go.sum"),
        "golang.org/x/crypto v0.31.0 h1:uh8y5+hN4Nv0U\n",
    )
    .unwrap();
    std::fs::write(dir.join("requirements.txt"), "cryptography==42.0.8\n").unwrap();
    std::fs::write(
        dir.join("pom.xml"),
        "<project><dependencies><dependency>\n<groupId>org.bouncycastle</groupId>\n<artifactId>bcprov-jdk18on</artifactId>\n<version>1.78</version>\n</dependency></dependencies></project>\n",
    )
    .unwrap();

    let report = scan(&dir);
    let dependencies: Vec<&CryptoItem> = report
        .items
        .iter()
        .filter(|i| i.origin == Origin::Dependency)
        .collect();
    assert_eq!(dependencies.len(), 5, "one known library per manager");
    let rustls = dependencies
        .iter()
        .find(|i| i.rule_id == "DEP-CARGO")
        .expect("the Cargo.lock dependency is inventoried");
    assert_eq!(rustls.algorithm, "rustls");
    assert!(matches!(rustls.evidence, Some(Evidence::Pattern { .. })));
    for item in &dependencies {
        assert_eq!(item.severity, Severity::Info);
        assert_eq!(item.category, "dependency");
    }
}

// --- profiles and dated suppressions ---

#[test]
fn quantum_profile_raises_classical_asymmetric_to_medium() {
    let dir = scratch_dir("profile");
    std::fs::create_dir_all(dir.join("sign")).unwrap();
    std::fs::write(dir.join("sign/ed25519.py"), "sig = ed25519.sign(message)\n").unwrap();
    let default = scan(&dir);
    let item = default
        .items
        .iter()
        .find(|i| i.rule_id == "EDDSA-GENERIC")
        .expect("detected under the default profile");
    assert_eq!(item.severity, Severity::Info);

    std::fs::write(dir.join(".scancipher.toml"), "profile = \"quantum\"\n").unwrap();
    let raised = scan(&dir);
    let item = raised
        .items
        .iter()
        .find(|i| i.rule_id == "EDDSA-GENERIC")
        .expect("detected under the quantum profile");
    assert_eq!(item.severity, Severity::Medium);
}

#[test]
fn rgs_profile_flags_2048_bit_keys() {
    let dir = scratch_dir("rgs");
    std::fs::write(dir.join("keys.py"), "key = RSA.generate(2048)\n").unwrap();
    let default = scan(&dir);
    assert!(
        default.items.iter().all(|i| i.rule_id != "SHORTKEY-RGS"),
        "the RGS rule is inactive under the default profile"
    );
    std::fs::write(dir.join(".scancipher.toml"), "profile = \"rgs\"\n").unwrap();
    let rgs = scan(&dir);
    let item = rgs
        .items
        .iter()
        .find(|i| i.rule_id == "SHORTKEY-RGS")
        .expect("the RGS rule fires under the rgs profile");
    assert_eq!(item.referential.as_deref(), Some("RGS"));
    assert!(!item.breakable_today, "2048-bit RSA is not breakable today");
}

#[test]
fn dated_suppressions_count_and_expire() {
    let dir = scratch_dir("suppress");
    std::fs::write(
        dir.join("legacy.py"),
        "import hashlib\nh = hashlib.md5(b\"x\")\n",
    )
    .unwrap();

    // Active suppression: the finding disappears, counted without
    // detail.
    std::fs::write(
        dir.join(".scancipher.toml"),
        "[[suppress]]\nrule = \"MD5-CALL\"\nuntil = \"2099-12-31\"\nreason = \"legacy checksum\"\n",
    )
    .unwrap();
    let suppressed = scan(&dir);
    assert!(
        !suppressed.items.iter().any(|i| i.rule_id == "MD5-CALL"),
        "the active suppression removes the finding"
    );
    assert_eq!(suppressed.summary.suppressed, 1);
    assert_eq!(
        suppressed.summary.high, 0,
        "the summary counts it nowhere else"
    );

    // Expired suppression: the finding reappears.
    std::fs::write(
        dir.join(".scancipher.toml"),
        "[[suppress]]\nrule = \"MD5-CALL\"\nuntil = \"2020-01-01\"\n",
    )
    .unwrap();
    let expired = scan(&dir);
    assert!(
        expired.items.iter().any(|i| i.rule_id == "MD5-CALL"),
        "the expired suppression lets the finding reappear"
    );
    assert_eq!(expired.summary.suppressed, 0);
}

/// A `[[suppress]]` entry with a `path` only silences findings under
/// that path (component-prefix, like `[exclude]`); without one it is
/// project-wide. An expired scoped suppression lets the finding back,
/// and an unknown field in an entry is refused.
#[test]
fn path_scoped_suppressions_scope_by_file() {
    let dir = scratch_dir("scoped-suppress");
    for module in ["src/legacy", "src/new"] {
        std::fs::create_dir_all(dir.join(module)).unwrap();
        std::fs::write(
            dir.join(module).join("weak.py"),
            "import hashlib\nh = hashlib.md5(b\"x\")\n",
        )
        .unwrap();
    }

    // Scoped: only src/legacy is silenced, src/new keeps reporting.
    std::fs::write(
        dir.join(".scancipher.toml"),
        "[[suppress]]\nrule = \"MD5-CALL\"\nuntil = \"2099-12-31\"\npath = \"src/legacy\"\nreason = \"legacy module\"\n",
    )
    .unwrap();
    let scoped = scan(&dir);
    let files: Vec<&str> = scoped
        .items
        .iter()
        .filter(|i| i.rule_id == "MD5-CALL")
        .map(|i| match &i.location {
            Location::Code { file, .. } => file.as_str(),
            _ => "",
        })
        .collect();
    assert_eq!(files, vec!["src/new/weak.py"], "only src/legacy is scoped");
    assert_eq!(scoped.summary.suppressed, 1);

    // Expired scoped suppression: the legacy finding comes back.
    std::fs::write(
        dir.join(".scancipher.toml"),
        "[[suppress]]\nrule = \"MD5-CALL\"\nuntil = \"2020-01-01\"\npath = \"src/legacy\"\n",
    )
    .unwrap();
    let expired = scan(&dir);
    assert_eq!(expired.summary.suppressed, 0);
    assert_eq!(
        expired
            .items
            .iter()
            .filter(|i| i.rule_id == "MD5-CALL")
            .count(),
        2,
        "the expired scoped suppression lets the legacy finding reappear"
    );

    // Unscoped: the suppression is project-wide again.
    std::fs::write(
        dir.join(".scancipher.toml"),
        "[[suppress]]\nrule = \"MD5-CALL\"\nuntil = \"2099-12-31\"\nreason = \"legacy checksum\"\n",
    )
    .unwrap();
    let unscoped = scan(&dir);
    assert_eq!(unscoped.summary.suppressed, 2);
    assert!(
        !unscoped.items.iter().any(|i| i.rule_id == "MD5-CALL"),
        "the unscoped suppression silences both modules"
    );

    // An unknown field is refused: the config stays deny_unknown_fields.
    std::fs::write(
        dir.join(".scancipher.toml"),
        "[[suppress]]\nrule = \"MD5-CALL\"\nuntil = \"2099-12-31\"\npaths = \"src/legacy\"\n",
    )
    .unwrap();
    assert!(
        matches!(
            ScanConfig::load(&dir),
            Err(scancipher_core::config::ConfigError::Parse { .. })
        ),
        "an unknown field in a [[suppress]] entry must fail to parse"
    );
}

#[test]
fn excluded_paths_are_not_walked() {
    let dir = scratch_dir("exclude");
    std::fs::create_dir_all(dir.join("vendor")).unwrap();
    std::fs::write(
        dir.join("vendor/weak.py"),
        "import hashlib\nh = hashlib.md5(b\"x\")\n",
    )
    .unwrap();
    std::fs::write(dir.join("main.py"), "print(\"clean\")\n").unwrap();
    let before = scan(&dir);
    assert_eq!(before.summary.high, 1);

    std::fs::write(
        dir.join(".scancipher.toml"),
        "[exclude]\npaths = [\"vendor/\"]\n",
    )
    .unwrap();
    let after = scan(&dir);
    assert_eq!(after.summary.high, 0, "the excluded path is not walked");
}

/// Hidden directories are walked unless they are VCS metadata,
/// virtualenvs or caches: a secret in `.github/workflows` is prime
/// first-party material, while `.git` and `.venv` are machinery.
#[test]
fn hidden_directories_follow_the_deny_list() {
    let dir = scratch_dir("hidden");
    let secret = "aws_secret_access_key: \"Xk9mVk3qPz7bN2wRs8tYc1uJh4Gd6Ae\"\n";
    std::fs::create_dir_all(dir.join(".github").join("workflows")).unwrap();
    std::fs::write(dir.join(".github/workflows/x.yml"), secret).unwrap();
    std::fs::create_dir_all(dir.join(".git")).unwrap();
    std::fs::write(dir.join(".git/leaked.yml"), secret).unwrap();
    std::fs::create_dir_all(dir.join(".venv")).unwrap();
    std::fs::write(dir.join(".venv/leaked.yml"), secret).unwrap();
    let report = scan(&dir);
    let files: Vec<&str> = report
        .items
        .iter()
        .filter(|i| i.rule_id == "SECRET-KEY-LITERAL")
        .map(|i| match &i.location {
            Location::Code { file, .. } => file.as_str(),
            _ => "",
        })
        .collect();
    assert_eq!(
        files,
        vec![".github/workflows/x.yml"],
        "the walked hidden directory is reported, the deny-listed ones are not"
    );
}

// --- exit criterion: golden reports validate against pinned schemas ---

/// Serves the pinned schemas for the schema's external references:
/// validation never touches the network (local-first principle).
struct PinnedRetriever;

impl jsonschema::Retrieve for PinnedRetriever {
    fn retrieve(
        &self,
        uri: &jsonschema::Uri<String>,
    ) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        let name = uri.path().as_str().rsplit('/').next().unwrap_or_default();
        match name {
            "spdx.schema.json" => Ok(serde_json::from_str(include_str!(
                "../data/cyclonedx/spdx.schema.json"
            ))?),
            "jsf-0.82.schema.json" => Ok(serde_json::from_str(include_str!(
                "../data/cyclonedx/jsf-0.82.schema.json"
            ))?),
            other => Err(format!("unpinned external schema: {other}").into()),
        }
    }
}

fn validator_for(schema: &Value) -> jsonschema::Validator {
    jsonschema::options()
        .with_retriever(PinnedRetriever)
        .build(schema)
        .expect("the pinned schema compiles")
}

fn strip_volatile(mut value: Value) -> Value {
    fn strip(obj: &mut Value, keys: &[&str]) {
        if let Value::Object(map) = obj {
            for key in keys {
                map.remove(*key);
            }
        }
    }
    strip(&mut value, &["timestamp", "id", "serialNumber"]);
    if let Some(metadata) = value.get_mut("metadata") {
        strip(metadata, &["timestamp"]);
    }
    if let Some(target) = value.get_mut("target") {
        strip(target, &["root"]);
    }
    value
}

/// Scan the labeled corpus the way the CLI is run from the
/// repository root when regenerating: through the root itself, so
/// `target.root` is the relative corpus path and the report id
/// hashes the same bytes the CLI hashes. The process working
/// directory moves to the repository root for the duration of the
/// scan only - the release runbook regenerates through this single
/// test invocation, and every other path the phase 3 suite uses is
/// absolute, so the move is invisible to the tests running
/// alongside.
fn golden_scan() -> ScanReport {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let previous = std::env::current_dir().expect("the working directory reads");
    std::env::set_current_dir(&repo).expect("the repository root is a directory");
    let report = scan_repo(Path::new("corpus/labeled"), &ScanOptions::default())
        .expect("the corpus scans through the repository root");
    std::env::set_current_dir(&previous).expect("the working directory is restored");
    report
}

#[test]
fn golden_reports_validate_and_stay_frozen() {
    // Regeneration writes exactly what the CLI produces from the
    // repository root: the report of `scancipher-rs --format
    // json|cbom|sarif --output ... corpus/labeled` run there, byte
    // for byte - the relative `corpus/labeled` root and the struct
    // field order the CLI's own renderer emits. The parity is
    // pinned from the CLI side by the export-parity test of the
    // `scancipher-rs` crate, which runs the binary from the
    // repository root and compares its output to the committed
    // goldens.
    let regenerate = std::env::var_os("SCANCIPHER_REGENERATE").is_some();
    let report = if regenerate {
        golden_scan()
    } else {
        scan(&corpus_path())
    };
    let cbom = to_cbom(&report);
    let sarif = to_sarif(&report);
    let json = serde_json::to_value(&report).unwrap();

    // Schema validation against the pinned schemas.
    let cbom_schema: Value =
        serde_json::from_str(include_str!("../data/cyclonedx/bom-1.6.schema.json")).unwrap();
    validator_for(&cbom_schema)
        .validate(&cbom)
        .expect("the CBOM validates against CycloneDX 1.6");
    let sarif_schema: Value =
        serde_json::from_str(include_str!("../data/sarif/sarif-2.1.0.json")).unwrap();
    validator_for(&sarif_schema)
        .validate(&sarif)
        .expect("the SARIF log validates against SARIF 2.1.0");

    // Golden comparison, volatile fields aside. Regeneration writes
    // only the goldens that drifted (volatile fields aside), so the
    // committed timestamps of unchanged reports stay put, and the
    // written bytes are the CLI's own serialization of the report -
    // not a re-serialized JSON value, whose map ordering differs
    // from the CLI output:
    // SCANCIPHER_REGENERATE=1 cargo test -p scancipher-core --test phase3
    let expected = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/expected");
    let rendered: [(&str, String); 3] = [
        (
            "labeled.report.json",
            serde_json::to_string_pretty(&report).unwrap(),
        ),
        (
            "labeled.cbom.json",
            serde_json::to_string_pretty(&cbom).unwrap(),
        ),
        (
            "labeled.sarif.json",
            serde_json::to_string_pretty(&sarif).unwrap(),
        ),
    ];
    let actual_values: [(&str, Value); 3] = [
        ("labeled.report.json", json),
        ("labeled.cbom.json", serde_json::to_value(&cbom).unwrap()),
        ("labeled.sarif.json", serde_json::to_value(&sarif).unwrap()),
    ];
    for (index, (name, _)) in rendered.iter().enumerate() {
        let path = expected.join(name);
        let golden = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("golden report {name} exists: {e}"));
        let golden: Value = serde_json::from_str(&golden).unwrap();
        let (_, actual) = &actual_values[index];
        if regenerate && strip_volatile(actual.clone()) != strip_volatile(golden.clone()) {
            std::fs::write(&path, &rendered[index].1)
                .unwrap_or_else(|e| panic!("golden report {name} regenerates: {e}"));
            continue;
        }
        assert_eq!(
            strip_volatile(actual.clone()),
            strip_volatile(golden),
            "golden report {name} changed"
        );
    }
}

// --- the labeled corpus keeps its quantum block consistent ---

#[test]
fn labeled_corpus_quantum_block_is_consistent_with_items() {
    let report = scan(&corpus_path());
    let vulnerable: Vec<&CryptoItem> = report
        .items
        .iter()
        .filter(|i| i.pqc == PqcState::Vulnerable)
        .collect();
    assert!(!vulnerable.is_empty());
    for item in &vulnerable {
        assert!(
            item.data_lifetime.is_some(),
            "every vulnerable item carries a lifetime"
        );
        assert!(
            item.migration_priority.is_some(),
            "every vulnerable item carries a migration priority"
        );
    }
    assert_eq!(
        report.quantum.classical_usages,
        vulnerable.len() as u32,
        "the quantum block counts the vulnerable items"
    );
    // The corpus carries a hardcoded secret and a certificate: both
    // are located in the corpus.
    assert!(
        report
            .items
            .iter()
            .any(|i| matches!(&i.location, Location::Code { file, .. } if file.ends_with(".pem")))
    );
}

// --- review B1: the strict profile only ever elevates ---

#[test]
fn strict_profile_elevates_hints_and_never_lowers_findings() {
    let dir = scratch_dir("strict");
    std::fs::write(
        dir.join("modes.js"),
        "const c = crypto.createCipheriv('aes-128-ecb', key, null);\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("cbc.py"),
        "from Crypto.Cipher import AES\ncipher = AES.new(key, AES.MODE_CBC, iv)\n",
    )
    .unwrap();

    let default = scan(&dir);
    let ecb = default
        .items
        .iter()
        .find(|i| i.rule_id == "ECB-MODE")
        .expect("ECB detected");
    let cbc = default
        .items
        .iter()
        .find(|i| i.rule_id == "CBC-NO-MAC")
        .expect("CBC hint detected");
    assert_eq!(ecb.severity, Severity::High);
    assert_eq!(cbc.severity, Severity::Low);

    std::fs::write(dir.join(".scancipher.toml"), "profile = \"strict\"\n").unwrap();
    let strict = scan(&dir);
    let ecb = strict
        .items
        .iter()
        .find(|i| i.rule_id == "ECB-MODE")
        .expect("ECB still detected under strict");
    let cbc = strict
        .items
        .iter()
        .find(|i| i.rule_id == "CBC-NO-MAC")
        .expect("CBC still detected under strict");
    // The to-confirm hint is raised...
    assert_eq!(cbc.severity, Severity::Medium);
    // ...and the established finding is never lowered.
    assert_eq!(ecb.severity, Severity::High, "strict must not lower ECB");

    // Non-regression guard: under every profile, no item may carry a
    // severity lower than the same item under the default profile.
    let mut strict_by_rule: std::collections::HashMap<&str, Severity> = strict
        .items
        .iter()
        .map(|i| (i.rule_id.as_str(), i.severity))
        .collect();
    let mut default_by_rule: std::collections::HashMap<&str, Severity> = default
        .items
        .iter()
        .map(|i| (i.rule_id.as_str(), i.severity))
        .collect();
    assert_eq!(strict_by_rule.len(), default_by_rule.len());
    for (rule, strict_severity) in strict_by_rule.drain() {
        let default_severity = default_by_rule.remove(rule).expect("same items");
        assert!(
            strict_severity >= default_severity,
            "rule {rule} was lowered from {default_severity:?} to {strict_severity:?}"
        );
    }
}

// --- review B2: the CBOM stays valid on unversioned dependencies ---

#[test]
fn cbom_validates_on_unversioned_dependencies() {
    let dir = scratch_dir("unversioned");
    std::fs::write(dir.join("requirements.txt"), "cryptography\n").unwrap();
    std::fs::write(
        dir.join("pom.xml"),
        "<project><dependencies><dependency>\n<groupId>org.bouncycastle</groupId>\n<artifactId>bcprov-jdk18on</artifactId>\n</dependency></dependencies></project>\n",
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(
        report
            .items
            .iter()
            .filter(|i| i.origin == Origin::Dependency)
            .count(),
        2,
        "both unversioned dependencies are inventoried"
    );
    let cbom = to_cbom(&report);
    // No null version anywhere: the key is omitted when unknown.
    if let Some(components) = cbom["components"].as_array() {
        for component in components {
            assert!(
                !component.get("version").is_some_and(Value::is_null),
                "version must be omitted, never null"
            );
        }
    }
    let cbom_schema: Value =
        serde_json::from_str(include_str!("../data/cyclonedx/bom-1.6.schema.json")).unwrap();
    validator_for(&cbom_schema)
        .validate(&cbom)
        .expect("the CBOM validates even without versions");
}

// --- review I2 + I3: compound names, config files ---

#[test]
fn compound_secret_names_and_config_files_are_detected() {
    let dir = scratch_dir("config");
    std::fs::write(
        dir.join(".env"),
        "API_TOKEN=\"Xk9mVk3qPz7bN2wRs8tYc1uJh4Gd6Ae\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("prod.env"),
        "client_secret = \"Xk9mVk3qPz7bN2wRs8tYc1uJh4Gd6Ae\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("app.yaml"),
        "aws_secret_access_key: \"Xk9mVk3qPz7bN2wRs8tYc1uJh4Gd6Ae\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("settings.py"),
        "HEX_KEY = b\"9f86d081884c7d659a2feaa0c55ad015\"\n",
    )
    .unwrap();
    let report = scan(&dir);
    let detected: Vec<&str> = report
        .items
        .iter()
        .filter(|i| i.rule_id == "SECRET-KEY-LITERAL")
        .map(|i| match &i.location {
            Location::Code { file, .. } => file.as_str(),
            _ => "",
        })
        .collect();
    assert_eq!(detected.len(), 4, "all four secrets detected: {detected:?}");

    // The config bucket runs secret rules only: code rules stay out.
    std::fs::write(dir.join("not_code.json"), "call: \"md5(data)\"\n").unwrap();
    let report = scan(&dir);
    assert!(
        !report.items.iter().any(|i| i.rule_id == "MD5-CALL"),
        "code rules must not fire in a config file"
    );
}

// --- review I1: hex keys pass the entropy gate ---

#[test]
fn hex_key_literals_are_detected() {
    let dir = scratch_dir("hex");
    std::fs::write(
        dir.join("keys.py"),
        "aes_key = \"9f86d081884c7d659a2feaa0c55ad015\"\n",
    )
    .unwrap();
    let report = scan(&dir);
    assert!(
        report
            .items
            .iter()
            .any(|i| i.rule_id == "SECRET-KEY-LITERAL"),
        "a hex alphabet tops out at 4 bits per character: the gate must adapt"
    );
}

// --- review I4: prefix boundaries match whole path components ---

#[test]
fn exclusions_and_lifetimes_match_whole_path_components() {
    let dir = scratch_dir("boundary");
    std::fs::create_dir_all(dir.join("src/a")).unwrap();
    std::fs::create_dir_all(dir.join("src/abc")).unwrap();
    std::fs::create_dir_all(dir.join("src/keysess")).unwrap();
    std::fs::write(
        dir.join("src/a/weak.py"),
        "import hashlib\nh = hashlib.md5(b\"x\")\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("src/abc/weak.py"),
        "import hashlib\nh = hashlib.md5(b\"x\")\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("src/keysess/rsa.py"),
        "from Crypto.PublicKey import RSA\nkey = RSA.generate(3072)\n",
    )
    .unwrap();
    std::fs::write(
        dir.join(".scancipher.toml"),
        "[exclude]\npaths = [\"src/a\"]\n\n[lifetime]\n\"src/keysess\" = \"long\"\n",
    )
    .unwrap();
    let report = scan(&dir);
    // src/a excluded, src/abc.py NOT excluded: component boundary.
    assert!(
        !report
            .items
            .iter()
            .any(|i| matches!(&i.location, Location::Code { file, .. } if file == "src/a/weak.py")),
        "src/a is excluded"
    );
    assert!(
        report.items.iter().any(
            |i| matches!(&i.location, Location::Code { file, .. } if file == "src/abc/weak.py")
        ),
        "src/abc must NOT be caught by the src/a prefix"
    );
    // src/keysess is a whole-component match: NOT annotated by
    // an annotation for src/keys (absent here anyway), and a
    // hypothetical src/keys annotation must not leak into it.
    std::fs::write(
        dir.join(".scancipher.toml"),
        "[lifetime]\n\"src/keys\" = \"long\"\n",
    )
    .unwrap();
    let report = scan(&dir);
    let item = report
        .items
        .iter()
        .find(|i| i.rule_id == "RSA-GEN")
        .expect("detected");
    assert_eq!(
        item.data_lifetime,
        Some(DataLifetime::Unknown),
        "src/keysess must not inherit the src/keys annotation"
    );
}

// --- review I5: oversized dependency files are skipped, counted ---

#[test]
fn oversized_dependency_file_is_skipped_and_counted() {
    let dir = scratch_dir("huge-lock");
    // A 12 MB requirements.txt, over the 10 MB cap: not loaded.
    let line = "cryptography==42.0.8\n";
    let target = crate_size_threshold();
    let mut content = String::new();
    while content.len() < target {
        content.push_str(line);
    }
    std::fs::write(dir.join("requirements.txt"), content).unwrap();
    let report = scan(&dir);
    assert!(
        !report.items.iter().any(|i| i.origin == Origin::Dependency),
        "the oversized file is not inventoried"
    );
    assert!(
        report.files_skipped >= 1,
        "the skipped dependency file is counted, not silent"
    );
}

fn crate_size_threshold() -> usize {
    scancipher_core::scan::MAX_FILE_BYTES as usize + 1024 * 1024
}

// --- debt I7: a salt makes a rotated secret visible to --baseline ---

#[test]
fn salted_ids_distinguish_a_rotated_secret() {
    let dir = scratch_dir("salt");
    std::fs::write(
        dir.join("creds.py"),
        "api_key = \"Xk9mVk3qPz7bN2wRs8tYc1uJh4Gd6Ae\"\n",
    )
    .unwrap();
    // Without a salt: same place, same length, same id - a rotation
    // is invisible. This is the documented default.
    let first = scan(&dir);
    let id_before = secret_id(&first);
    std::fs::write(
        dir.join("creds.py"),
        "api_key = \"Qp1zXs7cVb3nMk9jHg5fD2sLr8tYw4E\"\n",
    )
    .unwrap();
    let second = scan(&dir);
    assert_eq!(
        id_before,
        secret_id(&second),
        "without a salt, ids are not injective (documented limit)"
    );

    // With a project salt: the rotated secret gets a new id.
    std::fs::write(
        dir.join(".scancipher.toml"),
        "[secrets]\nsalt = \"project-salt-for-tests\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("creds.py"),
        "api_key = \"Xk9mVk3qPz7bN2wRs8tYc1uJh4Gd6Ae\"\n",
    )
    .unwrap();
    let salted_first = scan(&dir);
    let salted_id_before = secret_id(&salted_first);
    std::fs::write(
        dir.join("creds.py"),
        "api_key = \"Qp1zXs7cVb3nMk9jHg5fD2sLr8tYw4E\"\n",
    )
    .unwrap();
    let salted_second = scan(&dir);
    let salted_id_after = secret_id(&salted_second);
    assert_ne!(
        salted_id_before, salted_id_after,
        "a salted id changes when the secret rotates"
    );
    // The fingerprint is an HMAC, never the bytes: both reports stay
    // free of the secret.
    for report in [&salted_first, &salted_second] {
        let json = serde_json::to_string(report).unwrap();
        assert!(!json.contains("Xk9mVk3qPz7bN2wRs8tYc1uJh4Gd6Ae"));
        assert!(!json.contains("Qp1zXs7cVb3nMk9jHg5fD2sLr8tYw4E"));
    }
}

fn secret_id(report: &ScanReport) -> String {
    report
        .items
        .iter()
        .find(|i| i.rule_id == "SECRET-KEY-LITERAL")
        .expect("the secret is detected")
        .id
        .clone()
}

// --- debt I8, I9, I10, M4, M5: the dependency parsers ---

#[test]
fn dependency_parsers_read_lockfiles_correctly() {
    let dir = scratch_dir("lockfiles");

    // package-lock.json v1: the legacy recursive dependencies map.
    std::fs::write(
        dir.join("package-lock.json"),
        "{\n  \"lockfileVersion\": 1,\n  \"dependencies\": {\n    \"crypto-js\": {\"version\": \"4.1.1\"},\n    \"left-pad\": {\"version\": \"2.0.0\", \"dependencies\": {\"tweetnacl\": {\"version\": \"1.0.3\"}}}\n  }\n}\n",
    )
    .unwrap();
    // A scoped package is not its bare name: @acme/crypto-js must
    // NOT be inventoried as crypto-js.
    std::fs::write(
        dir.join("package-lock.json"),
        "{\n  \"packages\": {\n    \"node_modules/@acme/crypto-js\": {\"version\": \"4.2.0\"},\n    \"node_modules/jose\": {\"version\": \"5.2.0\"}\n  }\n}\n",
    )
    .unwrap();
    // go.sum: the /go.mod duplicate lines are skipped, one entry per
    // actual version, at its real line.
    std::fs::write(
        dir.join("go.sum"),
        "example.com/noise v1.0.0 h1:aaaa\nexample.com/noise v1.0.0/go.mod h1:bbbb\ngolang.org/x/crypto v0.31.0 h1:cccc\ngolang.org/x/crypto v0.31.0/go.mod h1:dddd\n",
    )
    .unwrap();
    // pom.xml: ${property} versions are resolved, and entries under
    // dependencyManagement are declared, not present: excluded.
    std::fs::write(
        dir.join("pom.xml"),
        "<project>\n<properties>\n<bouncy.version>1.78</bouncy.version>\n</properties>\n<dependencyManagement><dependencies><dependency>\n<groupId>org.bouncycastle</groupId>\n<artifactId>bcpkix-jdk18on</artifactId>\n<version>${bouncy.version}</version>\n</dependency></dependencies></dependencyManagement>\n<dependencies><dependency>\n<groupId>org.bouncycastle</groupId>\n<artifactId>bcprov-jdk18on</artifactId>\n<version>${bouncy.version}</version>\n</dependency></dependencies>\n</project>\n",
    )
    .unwrap();

    let report = scan(&dir);
    let deps: Vec<&CryptoItem> = report
        .items
        .iter()
        .filter(|i| i.origin == Origin::Dependency)
        .collect();

    // npm: the scoped package is out, jose is in.
    assert!(
        deps.iter().any(|i| i.algorithm == "jose"),
        "jose is inventoried"
    );
    assert!(
        !deps.iter().any(|i| i.rule_id == "DEP-NPM"
            && matches!(&i.evidence, Some(Evidence::Pattern { excerpt }) if excerpt.contains("@acme"))),
        "the scoped package is not its bare name"
    );
    // npm v1 was replaced by the v3 fixture in this dir: at least the
    // v1 shape is covered by its own dedicated check below.
    // go.sum: one entry for x/crypto v0.31.0, at its real line.
    let go = deps
        .iter()
        .find(|i| i.rule_id == "DEP-GO")
        .expect("the go.sum module is inventoried");
    match &go.location {
        Location::Code { file, line, .. } => {
            assert_eq!(file, "go.sum");
            assert_eq!(*line, 3, "the go.sum line is the real entry line");
        }
        _ => panic!("go location"),
    }
    assert_eq!(
        deps.iter().filter(|i| i.rule_id == "DEP-GO").count(),
        1,
        "the /go.mod duplicate line is skipped"
    );
    // pom: bcprov present with the resolved property, bcpkix excluded
    // (dependencyManagement).
    let pom: Vec<&CryptoItem> = deps
        .iter()
        .filter(|i| i.rule_id == "DEP-MAVEN")
        .copied()
        .collect();
    assert_eq!(
        pom.len(),
        1,
        "only the actual dependency, not the managed one"
    );
    match &pom[0].evidence {
        Some(Evidence::Pattern { excerpt }) => {
            assert!(
                excerpt.contains("1.78"),
                "the bouncy.version property is resolved: {excerpt}"
            )
        }
        _ => panic!("evidence"),
    }
}

#[test]
fn package_lock_v1_is_inventoried() {
    let dir = scratch_dir("lockv1");
    std::fs::write(
        dir.join("package-lock.json"),
        "{\n  \"lockfileVersion\": 1,\n  \"dependencies\": {\n    \"crypto-js\": {\"version\": \"4.1.1\"},\n    \"left-pad\": {\"version\": \"2.0.0\", \"dependencies\": {\"tweetnacl\": {\"version\": \"1.0.3\"}}}\n  }\n}\n",
    )
    .unwrap();
    let report = scan(&dir);
    let names: Vec<&str> = report
        .items
        .iter()
        .filter(|i| i.origin == Origin::Dependency)
        .map(|i| i.algorithm.as_str())
        .collect();
    assert!(names.contains(&"crypto-js"), "crypto-js: {names:?}");
    assert!(
        names.contains(&"tweetnacl"),
        "the nested dependency is walked: {names:?}"
    );
    assert!(!names.contains(&"left-pad"));
}

#[test]
fn excluded_lockfile_is_not_read() {
    let dir = scratch_dir("excluded-lock");
    std::fs::write(
        dir.join("Cargo.lock"),
        "[[package]]\nname = \"rustls\"\nversion = \"0.23.22\"\n",
    )
    .unwrap();
    let before = scan(&dir);
    assert!(
        before.items.iter().any(|i| i.rule_id == "DEP-CARGO"),
        "the lockfile is read by default"
    );
    std::fs::write(
        dir.join(".scancipher.toml"),
        "[exclude]\npaths = [\"Cargo.lock\"]\n",
    )
    .unwrap();
    let after = scan(&dir);
    assert!(
        !after.items.iter().any(|i| i.rule_id == "DEP-CARGO"),
        "an excluded lockfile is not inventoried"
    );
}

// --- review 3.1, closure blockers ---

#[test]
fn pom_exclusions_never_fabricate_or_erase_dependencies() {
    let dir = scratch_dir("pom-exclusions");
    // A real Bouncy Castle dependency carrying an exclusion, plus an
    // ordinary library whose EXCLUSION names Bouncy Castle: the
    // exclusion coordinates must neither overwrite the real
    // dependency nor fabricate an asset.
    std::fs::write(
        dir.join("pom.xml"),
        "<project><dependencies>\n<dependency>\n<groupId>org.bouncycastle</groupId>\n<artifactId>bcprov-jdk18on</artifactId>\n<version>1.78</version>\n<exclusions><exclusion>\n<groupId>org.bouncycastle</groupId>\n<artifactId>bcprov-jdk15on</artifactId>\n</exclusion></exclusions>\n</dependency>\n<dependency>\n<groupId>com.example</groupId>\n<artifactId>ordinary-lib</artifactId>\n<version>2.0</version>\n<exclusions><exclusion>\n<groupId>org.bouncycastle</groupId>\n<artifactId>bcprov-jdk18on</artifactId>\n</exclusion></exclusions>\n</dependency>\n</dependencies></project>\n",
    )
    .unwrap();
    let report = scan(&dir);
    let maven: Vec<&CryptoItem> = report
        .items
        .iter()
        .filter(|i| i.rule_id == "DEP-MAVEN")
        .collect();
    // Exactly one Bouncy Castle entry: the real one, at its line,
    // with its version - never the excluded bcprov-jdk15on, and the
    // exclusion of the ordinary library invents nothing.
    let bcprov: Vec<&&CryptoItem> = maven
        .iter()
        .filter(|i| matches!(&i.evidence, Some(Evidence::Pattern { excerpt }) if excerpt.contains("bcprov")))
        .collect();
    assert_eq!(bcprov.len(), 1, "one real bcprov, no phantom: {maven:?}");
    assert!(
        matches!(&bcprov[0].evidence, Some(Evidence::Pattern { excerpt }) if excerpt.contains("1.78")),
        "the version is the real dependency's"
    );
    // The exclusion inside the ordinary library invents nothing:
    // only the real Bouncy Castle entry exists, and the excluded
    // bcprov-jdk15on never appears.
    assert_eq!(
        maven.len(),
        1,
        "no phantom asset from any exclusion: {maven:?}"
    );
    assert!(
        !maven.iter().any(|i| matches!(&i.evidence, Some(Evidence::Pattern { excerpt }) if excerpt.contains("bcprov-jdk15on"))),
        "the excluded artifact never surfaces"
    );
}

#[test]
fn salted_ids_detect_a_rotated_pem_key() {
    let dir = scratch_dir("pem-salt");
    std::fs::write(
        dir.join(".scancipher.toml"),
        "[secrets]\nsalt = \"rotation-salt\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("k1.pem"),
        "-----BEGIN TEST PRIVATE KEY-----\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n-----END TEST PRIVATE KEY-----\n",
    )
    .unwrap();
    let first = scan(&dir);
    let id_before = first
        .items
        .iter()
        .find(|i| i.rule_id == "SECRET-PEM-PRIVATE")
        .expect("the PEM key is detected")
        .id
        .clone();
    // Same slot, rotated body: with a salt, the id must change.
    std::fs::write(
        dir.join("k1.pem"),
        "-----BEGIN TEST PRIVATE KEY-----\nZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ\n-----END TEST PRIVATE KEY-----\n",
    )
    .unwrap();
    let second = scan(&dir);
    let id_after = second
        .items
        .iter()
        .find(|i| i.rule_id == "SECRET-PEM-PRIVATE")
        .expect("the rotated PEM key is detected")
        .id
        .clone();
    assert_ne!(
        id_before, id_after,
        "a salted PEM id changes when the key rotates"
    );
    // And the bodies never surface.
    for report in [&first, &second] {
        let json = serde_json::to_string(report).unwrap();
        assert!(!json.contains("AAAAAAAAAAAAAAAA"));
        assert!(!json.contains("ZZZZZZZZZZZZ"));
    }
}

#[test]
fn package_lock_v1_reports_the_root_resolved_version() {
    let dir = scratch_dir("lockv1-depth");
    // crypto-js appears nested (2.0.0, deep) BEFORE its direct
    // occurrence (3.1.9, shallow): the inventory must report the
    // version npm resolves at the root.
    std::fs::write(
        dir.join("package-lock.json"),
        "{\n  \"lockfileVersion\": 1,\n  \"dependencies\": {\n    \"a-shallow\": {\"version\": \"1.0.0\", \"dependencies\": {\"crypto-js\": {\"version\": \"2.0.0\"}}},\n    \"crypto-js\": {\"version\": \"3.1.9\"}\n  }\n}\n",
    )
    .unwrap();
    let report = scan(&dir);
    let found: Vec<&CryptoItem> = report
        .items
        .iter()
        .filter(|i| i.origin == Origin::Dependency && i.algorithm == "crypto-js")
        .collect();
    assert_eq!(found.len(), 1, "one entry for crypto-js: {found:?}");
    assert!(
        matches!(&found[0].evidence, Some(Evidence::Pattern { excerpt }) if excerpt.contains("3.1.9")),
        "the shallowest occurrence wins, not the preorder first: {:?}",
        found[0].evidence
    );
}

#[test]
fn maven_version_properties_resolve_or_stay_absent() {
    let dir = scratch_dir("pom-props");
    std::fs::write(
        dir.join("pom.xml"),
        "<project>\n<properties>\n<bouncy.version>1.78</bouncy.version>\n<base.version>1.78.1</base.version>\n</properties>\n<dependencies>\n<dependency>\n<groupId>org.bouncycastle</groupId>\n<artifactId>bcprov-jdk18on</artifactId>\n<version>${base.version}</version>\n</dependency>\n<dependency>\n<groupId>com.example</groupId>\n<artifactId>unresolved-lib</artifactId>\n<version>1.0${missing.suffix}</version>\n</dependency>\n</dependencies>\n</project>\n",
    )
    .unwrap();
    let report = scan(&dir);
    let maven: Vec<&CryptoItem> = report
        .items
        .iter()
        .filter(|i| i.rule_id == "DEP-MAVEN")
        .collect();
    assert_eq!(
        maven.len(),
        1,
        "the unresolved version is absent, not literal: {maven:?}"
    );
    assert!(
        matches!(&maven[0].evidence, Some(Evidence::Pattern { excerpt }) if excerpt.contains("1.78.1")),
        "chained properties resolve: {:?}",
        maven[0].evidence
    );
}
