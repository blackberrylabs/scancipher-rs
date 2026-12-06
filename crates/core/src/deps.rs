//! Dependency inventory: the cryptographic material of a project is
//! mostly in its libraries (specification 6.6). The engine reads the
//! usual package managers' files at the scan root, maps known
//! cryptographic libraries to the algorithms they provide and marks
//! the findings `dependency`. This is an inventory, not CVE matching.

use serde::Deserialize;
use std::path::Path;

use crate::models::{CryptoItem, Evidence, Location, Origin, PqcState, Severity};

/// The embedded known-library table.
const DEPENDENCIES_RAW: &str = include_str!("../rules/dependencies.toml");

/// One known cryptographic library.
#[derive(Debug, Clone, Deserialize)]
pub struct KnownLib {
    pub manager: String,
    r#match: String,
    pub name: String,
    pub provides: String,
    #[serde(default)]
    pqc: Option<PqcState>,
}

#[derive(Debug, Deserialize)]
struct KnownLibFile {
    #[allow(dead_code)]
    version: String,
    lib: Vec<KnownLib>,
}

/// Load the embedded known-library table.
pub fn load_known_libs() -> Result<Vec<KnownLib>, String> {
    let parsed: KnownLibFile = toml::from_str(DEPENDENCIES_RAW)
        .map_err(|e| format!("embedded dependency table fails to parse: {e}"))?;
    Ok(parsed.lib)
}

/// One dependency file to read.
const DEP_FILES: &[&str] = &[
    "Cargo.lock",
    "package-lock.json",
    "go.sum",
    "requirements.txt",
    "pom.xml",
];

/// Scan the dependency files at the scan root. Files read as one
/// package list per manager; only known cryptographic libraries are
/// reported. Transitive coverage varies by package manager and the
/// report says so instead of suggesting otherwise. Returns the items
/// and the count of dependency files skipped (absent, unreadable or
/// over the size cap): a skipped inventory file is a hole the report
/// must show, not hide.
pub fn scan_dependencies(root: &Path) -> (Vec<CryptoItem>, u32) {
    let Ok(known) = load_known_libs() else {
        return (Vec::new(), 0);
    };
    let mut items = Vec::new();
    let mut skipped = 0u32;
    for file in DEP_FILES {
        let path = root.join(file);
        if !path.is_file() {
            continue;
        }
        // Same size cap as the walk (specification 6.3): a dependency
        // file is untrusted input, a 2 GB go.sum must not be loaded.
        let Ok(metadata) = std::fs::metadata(&path) else {
            skipped += 1;
            continue;
        };
        if metadata.len() > crate::scan::MAX_FILE_BYTES {
            skipped += 1;
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&path) else {
            skipped += 1;
            continue;
        };
        let entries: Vec<(String, String)> = match *file {
            "Cargo.lock" => parse_cargo_lock(&raw),
            "package-lock.json" => parse_package_lock(&raw),
            "go.sum" => parse_go_sum(&raw),
            "requirements.txt" => parse_requirements(&raw),
            "pom.xml" => parse_pom(&raw),
            _ => Vec::new(),
        };
        for (name, version) in entries {
            let Some(lib) = known
                .iter()
                .find(|l| l.manager == manager_of(file) && l.matches(&name))
            else {
                continue;
            };
            let line = raw
                .lines()
                .position(|l| l.contains(&name))
                .map(|i| i as u32 + 1)
                .unwrap_or(1);
            items.push(dependency_item(file, line, lib, &version));
        }
    }
    (items, skipped)
}

fn manager_of(file: &str) -> &'static str {
    match file {
        "Cargo.lock" => "cargo",
        "package-lock.json" => "npm",
        "go.sum" => "go",
        "requirements.txt" => "pip",
        "pom.xml" => "maven",
        _ => "",
    }
}

impl KnownLib {
    /// A dependency matches a known library by exact package name,
    /// module path, or groupId:artifactId.
    fn matches(&self, name: &str) -> bool {
        self.r#match == name
            || name
                .rsplit('/')
                .next()
                .is_some_and(|last| last == self.r#match)
    }
}

fn dependency_item(file: &str, line: u32, lib: &KnownLib, version: &str) -> CryptoItem {
    // The id carries the version only when one exists: no trailing
    // separator on unversioned entries.
    let id = if version.is_empty() {
        format!("DEP-{}:{}", lib.manager.to_uppercase(), lib.r#match)
    } else {
        format!(
            "DEP-{}:{}:{}",
            lib.manager.to_uppercase(),
            lib.r#match,
            stable_suffix(version)
        )
    };
    CryptoItem {
        id,
        rule_id: format!("DEP-{}", lib.manager.to_uppercase()),
        title: format!("Cryptographic dependency: {}", lib.name),
        severity: Severity::Info,
        category: "dependency".to_string(),
        algorithm: lib.name.clone(),
        pqc: lib.pqc.unwrap_or(PqcState::Na),
        origin: Origin::Dependency,
        location: Location::Code {
            file: file.to_string(),
            line,
            column: 1,
        },
        recommendation: format!(
            "{} provides: {}. Pin the version and track it in the CBOM.",
            lib.name, lib.provides
        ),
        cwe: None,
        referential: None,
        evidence: Some(Evidence::Pattern {
            excerpt: format!("{} {}", lib.r#match, version),
        }),
        migration: None,
        data_lifetime: None,
        migration_priority: None,
        breakable_today: false,
        alternatives: Vec::new(),
    }
}

/// Short, secret-free suffix of a version string for the item id.
fn stable_suffix(version: &str) -> String {
    version
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.')
        .take(32)
        .collect()
}

/// `Cargo.lock`: [[package]] entries.
fn parse_cargo_lock(raw: &str) -> Vec<(String, String)> {
    #[derive(Deserialize)]
    struct Lock {
        package: Vec<Package>,
    }
    #[derive(Deserialize)]
    struct Package {
        name: String,
        version: String,
    }
    toml::from_str::<Lock>(raw)
        .map(|l| l.package.into_iter().map(|p| (p.name, p.version)).collect())
        .unwrap_or_default()
}

/// `package-lock.json`: the packages table, lockfileVersion 2 and 3.
fn parse_package_lock(raw: &str) -> Vec<(String, String)> {
    #[derive(serde::Deserialize)]
    struct Lock {
        #[serde(default)]
        packages: std::collections::BTreeMap<String, serde_json::Value>,
    }
    let Ok(lock) = serde_json::from_str::<Lock>(raw) else {
        return Vec::new();
    };
    lock.packages
        .into_iter()
        .filter_map(|(path, value)| {
            // Keys are "node_modules/<name>", nested dependencies
            // repeat the marker; the empty key is the root package.
            if !path.contains("node_modules/") {
                return None;
            }
            let name = path.rsplit("node_modules/").next()?.to_string();
            if name.is_empty() {
                return None;
            }
            let version = value
                .get("version")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            Some((name, version))
        })
        .collect()
}

/// `go.sum`: one module per line, "path version hash hash".
fn parse_go_sum(raw: &str) -> Vec<(String, String)> {
    raw.lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let path = parts.next()?;
            let version = parts.next()?;
            Some((path.to_string(), version.to_string()))
        })
        .collect()
}

/// `requirements.txt`: one package per line, name followed by a
/// version operator.
fn parse_requirements(raw: &str) -> Vec<(String, String)> {
    raw.lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('-') {
                return None;
            }
            let (name, version) = line
                .split_once(['=', '<', '>', '~', '!'])
                .unwrap_or((line, ""));
            Some((
                name.trim().to_lowercase(),
                version.trim().trim_matches('=').trim().to_string(),
            ))
        })
        .collect()
}

/// `pom.xml`: <dependency> entries, groupId:artifactId coordinates.
/// Namespace prefixes are stripped from tag names.
fn parse_pom(raw: &str) -> Vec<(String, String)> {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_str(raw);
    let mut result = Vec::new();
    let mut in_dependency = false;
    let mut group = String::new();
    let mut artifact = String::new();
    let mut version = String::new();
    let mut tag = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(event)) => {
                let name = local_name(event.name().as_ref());
                match name.as_str() {
                    "dependency" => {
                        in_dependency = true;
                        group.clear();
                        artifact.clear();
                        version.clear();
                        tag.clear();
                    }
                    "groupId" | "artifactId" | "version" if in_dependency => {
                        tag = name;
                    }
                    _ => tag.clear(),
                }
            }
            Ok(Event::Text(text)) if in_dependency && !tag.is_empty() => {
                let value = String::from_utf8_lossy(&text).trim().to_string();
                match tag.as_str() {
                    "groupId" => group = value,
                    "artifactId" => artifact = value,
                    "version" => version = value,
                    _ => {}
                }
            }
            Ok(Event::End(event)) => {
                let name = local_name(event.name().as_ref());
                if name == "dependency" && in_dependency {
                    if !group.is_empty() && !artifact.is_empty() {
                        result.push((format!("{group}:{artifact}"), version.clone()));
                    }
                    in_dependency = false;
                }
                tag.clear();
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }
    result
}

/// Local tag name without its namespace prefix.
fn local_name(name: &[u8]) -> String {
    let name = String::from_utf8_lossy(name).to_string();
    name.rsplit(':').next_back().unwrap_or(&name).to_string()
}
