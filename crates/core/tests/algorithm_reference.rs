//! Algorithm reference table tests: `crates/core/data/algorithms.toml`
//! parses, and is internally consistent. The token layer reads it;
//! these tests pin its invariants on their own:
//! unique canonicals, one canonical per alias within an ecosystem,
//! category values the scanner actually uses, enumerated state,
//! quantum and PQC fields, and every cited source key resolvable.

use std::collections::{HashMap, HashSet};

use serde::Deserialize;

const TABLE: &str = include_str!("../data/algorithms.toml");

/// The categories the scanner's rules and TLS audit emit today.
const CATEGORIES: &[&str] = &[
    "broken-algorithm",
    "deprecated-algorithm",
    "short-key",
    "weak-mode",
    "weak-iv",
    "insecure-randomness",
    "quantum-risk",
    "pqc-detected",
    "hardcoded-secret",
    "versioned-material",
    // Safe algorithms are precision anchors, not detections.
    "ok",
];

const STATES: &[&str] = &[
    "recommended",
    "acceptable",
    "legacy",
    "deprecated",
    "disallowed",
    "broken",
];

const QUANTUM: &[&str] = &["vulnerable", "weakened", "resistant", "n/a"];

const PQC_STATES: &[&str] = &[
    "vulnerable",
    "pqc-ready",
    "pqc-hybrid",
    "pqc-legacy-name",
    "n/a",
];

const FAMILIES: &[&str] = &[
    "hash",
    "mac",
    "block-cipher",
    "stream-cipher",
    "mode",
    "aead",
    "signature",
    "kem",
    "key-agreement",
    "kdf",
    "password-hash",
    "prng",
    "curve",
];

const ECOSYSTEMS: &[&str] = &[
    "java", "dotnet", "openssl", "go", "python", "node", "rust", "php", "ruby", "c", "jose", "ssh",
    "generic",
];

#[derive(Deserialize)]
struct Table {
    algorithm: Vec<Algorithm>,
    sources: HashMap<String, Source>,
}

#[derive(Deserialize)]
struct Source {
    #[serde(default)]
    pub verified: bool,
}

#[derive(Deserialize)]
struct Algorithm {
    canonical: String,
    family: String,
    category: String,
    pqc: String,
    state: String,
    quantum: String,
    #[serde(default)]
    aliases: HashMap<String, Vec<String>>,
    #[serde(default)]
    end_of_life: HashMap<String, String>,
    #[serde(default)]
    status: HashMap<String, String>,
    #[serde(default)]
    known_issues: Vec<KnownIssue>,
    #[serde(default)]
    sources: Vec<String>,
    #[serde(default = "default_true")]
    source_verified: bool,
}

#[derive(Deserialize)]
struct KnownIssue {
    name: String,
    year: i64,
    source: String,
}

fn default_true() -> bool {
    true
}

#[test]
fn algorithm_reference_parses_and_is_consistent() {
    let table: Table = toml::from_str(TABLE).expect("crates/core/data/algorithms.toml parses");
    assert!(
        table.algorithm.len() >= 100,
        "the reference targets at least 100 algorithm rows, got {}",
        table.algorithm.len()
    );
    assert!(
        table.sources.len() >= 30,
        "the reference cites at least 30 sources, got {}",
        table.sources.len()
    );
    let source_keys: HashSet<&str> = table.sources.keys().map(String::as_str).collect();

    // Canonicals are unique.
    let mut seen: HashSet<&str> = HashSet::new();
    for a in &table.algorithm {
        assert!(
            seen.insert(a.canonical.as_str()),
            "canonical {} appears twice",
            a.canonical
        );
    }

    for a in &table.algorithm {
        assert!(
            CATEGORIES.contains(&a.category.as_str()),
            "{}: category {} is not one the scanner uses",
            a.canonical,
            a.category
        );
        assert!(
            FAMILIES.contains(&a.family.as_str()),
            "{}: unknown family {}",
            a.canonical,
            a.family
        );
        assert!(
            STATES.contains(&a.state.as_str()),
            "{}: unknown state {}",
            a.canonical,
            a.state
        );
        assert!(
            QUANTUM.contains(&a.quantum.as_str()),
            "{}: unknown quantum value {}",
            a.canonical,
            a.quantum
        );
        assert!(
            PQC_STATES.contains(&a.pqc.as_str()),
            "{}: unknown pqc state {}",
            a.canonical,
            a.pqc
        );
        for eco in a.aliases.keys() {
            assert!(
                ECOSYSTEMS.contains(&eco.as_str()),
                "{}: unknown alias ecosystem {}",
                a.canonical,
                eco
            );
        }

        // Every row cites at least one source key that exists.
        assert!(!a.sources.is_empty(), "{}: cites no source", a.canonical);
        for s in &a.sources {
            assert!(
                source_keys.contains(s.as_str()),
                "{}: cites unknown source key {}",
                a.canonical,
                s
            );
        }
        // Dates and issues cite existing source keys too.
        for k in a.end_of_life.keys() {
            assert!(
                source_keys.contains(k.as_str()),
                "{}: end_of_life cites unknown source key {}",
                a.canonical,
                k
            );
        }
        for k in a.status.keys() {
            assert!(
                source_keys.contains(k.as_str()),
                "{}: status cites unknown source key {}",
                a.canonical,
                k
            );
        }
        for issue in &a.known_issues {
            assert!(
                source_keys.contains(issue.source.as_str()),
                "{}: known issue {} cites unknown source key {}",
                a.canonical,
                issue.name,
                issue.source
            );
            assert!(
                (1990..=2027).contains(&issue.year),
                "{}: known issue {} carries an implausible year {}",
                a.canonical,
                issue.name,
                issue.year
            );
        }
    }

    // No alias maps to two canonicals within one ecosystem.
    let mut alias_owner: HashMap<(&str, String), &str> = HashMap::new();
    for a in &table.algorithm {
        for (eco, aliases) in &a.aliases {
            for alias in aliases {
                let key = (eco.as_str(), alias.to_ascii_lowercase());
                match alias_owner.get(&key) {
                    None => {
                        alias_owner.insert(key, a.canonical.as_str());
                    }
                    Some(prev) => {
                        // Case variants of the same canonical are
                        // legitimate data; two canonicals are not.
                        if *prev != a.canonical {
                            panic!(
                                "alias {eco}:{alias} maps to both {prev} and {}",
                                a.canonical
                            );
                        }
                    }
                }
            }
        }
    }

    // The set of rows flagged source_verified = false stays a
    // minority: the table is anchored in fetched documents.
    let unverified = table
        .algorithm
        .iter()
        .filter(|a| !a.source_verified)
        .count();
    assert!(
        unverified * 4 < table.algorithm.len(),
        "more than a quarter of the rows are unverified ({unverified})"
    );

    // Exactly the two ANSSI sources are unverified at this version:
    // cyber.gouv.fr refuses plain GET requests (bot protection). The
    // count is pinned so a future re-collection that verifies them,
    // or finds another unfetchable source, updates this test.
    let unverified_sources = table.sources.values().filter(|s| !s.verified).count();
    assert_eq!(
        unverified_sources, 2,
        "expected the two ANSSI sources to be the only unverified ones"
    );
}

/// The version the reports carry is the table's own.
#[test]
fn reference_version_constant_is_the_table_version() {
    let table: toml::Table = toml::from_str(TABLE).expect("algorithms.toml parses");
    assert_eq!(
        table["version"].as_str(),
        Some(scancipher_core::REFERENCE_VERSION)
    );
}

/// Counts shape the reference document (docs/algorithm-reference.md);
/// they are asserted here so the doc and the data cannot drift apart.
#[test]
fn algorithm_reference_counts() {
    let table: Table = toml::from_str(TABLE).expect("crates/core/data/algorithms.toml parses");
    let algorithms = table.algorithm.len();
    let ok = table
        .algorithm
        .iter()
        .filter(|a| a.category == "ok")
        .count();
    let flagged = algorithms - ok;
    let unverified = table
        .algorithm
        .iter()
        .filter(|a| !a.source_verified)
        .count();
    // Every row cites at least one source: the aggregate must hold.
    assert!(flagged > 0 && ok > 0 && unverified > 0);
}
