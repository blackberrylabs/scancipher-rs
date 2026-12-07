//! Dependency inventory: the cryptographic material of a project is
//! mostly in its libraries (specification 6.6). The engine reads the
//! usual package managers' files at the scan root, maps known
//! cryptographic libraries to the algorithms they provide and marks
//! the findings `dependency`. This is an inventory, not CVE matching.

use serde::Deserialize;
use std::path::Path;

use crate::config::ScanConfig;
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

/// One dependency entry read from a lockfile: exact name, version
/// when pinned, and the real line it was read from.
#[derive(Debug, Clone)]
struct Dependency {
    name: String,
    version: String,
    line: u32,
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
/// and the count of dependency files skipped (unreadable, over the
/// size cap, or unparsable): a skipped inventory file is a hole the
/// report must show, not hide.
pub fn scan_dependencies(root: &Path, config: &ScanConfig) -> (Vec<CryptoItem>, u32) {
    let Ok(known) = load_known_libs() else {
        return (Vec::new(), 0);
    };
    let mut items = Vec::new();
    let mut skipped = 0u32;
    for file in DEP_FILES {
        // Exclusions govern the dependency inventory too: an excluded
        // lockfile is not read.
        if config.is_excluded(file) {
            continue;
        }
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
        let entries: Option<Vec<Dependency>> = match *file {
            "Cargo.lock" => parse_cargo_lock(&raw),
            "package-lock.json" => parse_package_lock(&raw),
            "go.sum" => Some(parse_go_sum(&raw)),
            "requirements.txt" => Some(parse_requirements(&raw)),
            "pom.xml" => parse_pom(&raw),
            _ => Some(Vec::new()),
        };
        // A dependency file that fails to parse is as much of a hole
        // as one the engine cannot read: a silent empty inventory
        // would read as "no cryptographic dependencies" instead of
        // "not inventoried". The skip is counted, like a failed read.
        let Some(entries) = entries else {
            skipped += 1;
            continue;
        };
        for entry in entries {
            let manager = manager_of(file);
            let Some(lib) = known
                .iter()
                .find(|l| l.manager == manager && l.matches(&entry.name, manager))
            else {
                continue;
            };
            items.push(dependency_item(file, entry.line, lib, &entry.version));
        }
    }
    items.sort_by(|a, b| a.id.cmp(&b.id));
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
    /// A dependency matches a known library. npm compares the full
    /// name: a scoped package (`@acme/crypto-js`) is not `crypto-js`.
    /// Other managers fall back to the last path segment, which for
    /// them never carries a scope.
    fn matches(&self, name: &str, manager: &str) -> bool {
        if self.r#match == name {
            return true;
        }
        if manager == "npm" {
            return false;
        }
        name.rsplit('/')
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
            reference: None,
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

/// First-line index of one dependency file. The parsers know the
/// needles they will look up (a package name, a quoted lockfile
/// key, an `artifactId`); the index records the first line each of
/// them appears on in a single pass, so a lookup is a map read.
/// The previous implementation rescanned the whole file once per
/// package (`line_of`), which made large lockfiles quadratic: a
/// 20,000-package Cargo.lock spent over a minute in the inventory,
/// and the size cap admits worse.
struct LineIndex {
    first: std::collections::HashMap<String, u32>,
}

impl LineIndex {
    /// `name = "..."` entries (Cargo.lock): one entry per package
    /// name, at the first line it is declared on.
    fn cargo_names(raw: &str) -> Self {
        let mut first = std::collections::HashMap::new();
        for (index, line) in raw.lines().enumerate() {
            let Some(rest) = line.trim_start().strip_prefix("name") else {
                continue;
            };
            if !rest.starts_with([' ', '=']) {
                continue;
            }
            let Some(name) = first_quoted(line) else {
                continue;
            };
            first.entry(name.to_string()).or_insert(index as u32 + 1);
        }
        Self { first }
    }

    /// Quoted JSON keys (package-lock.json, every lockfile
    /// version): one entry per key, at the first line it opens.
    fn json_keys(raw: &str) -> Self {
        let mut first = std::collections::HashMap::new();
        for (index, line) in raw.lines().enumerate() {
            if let Some(key) = first_quoted(line) {
                first.entry(key.to_string()).or_insert(index as u32 + 1);
            }
        }
        Self { first }
    }

    /// `<artifactId>...</artifactId>` elements (pom.xml): one entry
    /// per coordinate, at the first line it appears on.
    fn artifact_ids(raw: &str) -> Self {
        let mut first = std::collections::HashMap::new();
        for (index, line) in raw.lines().enumerate() {
            let Some((_, rest)) = line.split_once("<artifactId>") else {
                continue;
            };
            let Some((id, _)) = rest.split_once("</artifactId>") else {
                continue;
            };
            first.entry(id.to_string()).or_insert(index as u32 + 1);
        }
        Self { first }
    }

    /// Line of the needle, 1-based; 1 when absent, the line the
    /// parsers historically reported for an entry they could not
    /// locate.
    fn line_of(&self, needle: &str) -> u32 {
        self.first.get(needle).copied().unwrap_or(1)
    }
}

/// Text of the first quoted token on a line, without the quotes.
fn first_quoted(line: &str) -> Option<&str> {
    let start = line.find('"')? + 1;
    let end = start + line[start..].find('"')?;
    Some(&line[start..end])
}

/// `Cargo.lock`: [[package]] entries; the line is the `name = "..."`
/// entry of the package. None when the file is not valid TOML.
fn parse_cargo_lock(raw: &str) -> Option<Vec<Dependency>> {
    #[derive(Deserialize)]
    struct Lock {
        // A lockfile with no dependencies carries only the version
        // line: an empty package list is a valid parse, not a hole.
        #[serde(default)]
        package: Vec<Package>,
    }
    #[derive(Deserialize)]
    struct Package {
        name: String,
        version: String,
    }
    toml::from_str::<Lock>(raw).ok().map(|l| {
        let index = LineIndex::cargo_names(raw);
        l.package
            .into_iter()
            .map(|p| Dependency {
                line: index.line_of(&p.name),
                name: p.name,
                version: p.version,
            })
            .collect()
    })
}

/// `package-lock.json`: the packages table (lockfileVersion 2 and 3)
/// and the legacy recursive dependencies map (version 1). None when
/// the file is not valid JSON.
fn parse_package_lock(raw: &str) -> Option<Vec<Dependency>> {
    #[derive(serde::Deserialize)]
    struct Lock {
        #[serde(default)]
        packages: std::collections::BTreeMap<String, serde_json::Value>,
        #[serde(default)]
        dependencies: std::collections::BTreeMap<String, serde_json::Value>,
    }
    let lock = serde_json::from_str::<Lock>(raw).ok()?;
    // One pass for every line number: the index replaces a rescan
    // of the file per package.
    let index = LineIndex::json_keys(raw);
    let mut out = Vec::new();
    if !lock.packages.is_empty() {
        for (path, value) in &lock.packages {
            // Keys are "node_modules/<name>", nested dependencies
            // repeat the marker; the empty key is the root package.
            if !path.contains("node_modules/") {
                continue;
            }
            let name = path.rsplit("node_modules/").next().unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            out.push(Dependency {
                name: name.to_string(),
                version: value
                    .get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
                line: index.line_of(path),
            });
        }
    } else if !lock.dependencies.is_empty() {
        // lockfileVersion 1: the dependency map is recursive, the
        // same package can appear at several nesting depths. The
        // inventory reports the version npm resolves at the root:
        // the shallowest occurrence wins, so the walk is
        // depth-first but the collection keeps the smallest depth.
        let mut by_name: std::collections::HashMap<String, (u32, Dependency)> =
            std::collections::HashMap::new();
        collect_v1(&lock.dependencies, &index, 0, &mut by_name);
        let mut entries: Vec<Dependency> = by_name.into_values().map(|(_, d)| d).collect();
        entries.sort_by(|a, b| a.line.cmp(&b.line));
        out.extend(entries);
    }
    Some(out)
}

/// Walk the legacy v1 dependency map recursively, keeping the
/// shallowest occurrence of each package: the version npm resolves at
/// the root, not a nested override.
fn collect_v1(
    map: &std::collections::BTreeMap<String, serde_json::Value>,
    index: &LineIndex,
    depth: u32,
    by_name: &mut std::collections::HashMap<String, (u32, Dependency)>,
) {
    for (name, value) in map {
        let entry = Dependency {
            name: name.clone(),
            version: value
                .get("version")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            line: index.line_of(name),
        };
        match by_name.get(name) {
            Some((known_depth, _)) if *known_depth <= depth => {}
            _ => {
                by_name.insert(name.clone(), (depth, entry));
            }
        }
        if let Some(nested) = value.get("dependencies")
            && let Ok(nested) = serde_json::from_value::<
                std::collections::BTreeMap<String, serde_json::Value>,
            >(nested.clone())
        {
            collect_v1(&nested, index, depth + 1, by_name);
        }
    }
}

/// `go.sum`: one module per line, "path version hash hash". The /go.mod
/// duplicate lines are skipped and (path, version) pairs deduplicated:
/// one entry per actual module version.
fn parse_go_sum(raw: &str) -> Vec<Dependency> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for (index, line) in raw.lines().enumerate() {
        let mut parts = line.split_whitespace();
        let (Some(path), Some(version)) = (parts.next(), parts.next()) else {
            continue;
        };
        if version.ends_with("/go.mod") {
            continue;
        }
        if seen.insert(format!("{path} {version}")) {
            out.push(Dependency {
                name: path.to_string(),
                version: version.to_string(),
                line: index as u32 + 1,
            });
        }
    }
    out
}

/// `requirements.txt`: one package per line, name followed by a
/// version operator. Names are normalized per PEP 503 (lowercase,
/// runs of `-`, `_` and `.` collapsed to one `-`), the same
/// normalization pip and the dependency table apply, so `PyNaCl`
/// and `pycryptodome` spellings resolve to the same entry.
fn parse_requirements(raw: &str) -> Vec<Dependency> {
    raw.lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let line = line.trim();
            if line.is_empty()
                || line.starts_with('#')
                || line.starts_with('-')
                || line.starts_with("git+")
            {
                return None;
            }
            let (name, version) = line
                .split_once(['=', '<', '>', '~', '!'])
                .unwrap_or((line, ""));
            Some(Dependency {
                name: pep503(name.trim()),
                version: version.trim().trim_matches('=').trim().to_string(),
                line: index as u32 + 1,
            })
        })
        .collect()
}

/// PEP 503 normalization of a PyPI name: lowercase, every run of
/// `-`, `_` and `.` replaced by a single `-`. `Py_Crypto_Dome` is a
/// different project from `pycryptodome`, the same way pip treats
/// them; only true spelling variants of one name collide.
fn pep503(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut pending_dash = false;
    for character in name.chars() {
        if matches!(character, '-' | '_' | '.') {
            pending_dash = true;
        } else {
            if pending_dash {
                out.push('-');
                pending_dash = false;
            }
            out.extend(character.to_lowercase());
        }
    }
    if pending_dash {
        out.push('-');
    }
    out
}

/// `pom.xml`: <dependency> entries with groupId:artifactId
/// coordinates. Entries under <dependencyManagement> are declared,
/// not necessarily present: they are excluded and the exclusion is
/// documented. ${property} versions are resolved against the
/// <properties> of the file when possible; unresolved ones are
/// treated as absent. Namespace prefixes are stripped from tag names.
/// None when the file is not valid XML.
fn parse_pom(raw: &str) -> Option<Vec<Dependency>> {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_str(raw);
    let index = LineIndex::artifact_ids(raw);
    let mut result = Vec::new();
    let mut in_dependency = false;
    let mut in_management = false;
    let mut in_exclusions = false;
    let mut in_properties = false;
    let mut group = String::new();
    let mut artifact = String::new();
    let mut version = String::new();
    let mut tag = String::new();
    let mut artifact_line = 1u32;
    let mut invalid = false;
    let mut properties: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut property_name = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(event)) => {
                let name = local_name(event.name().as_ref());
                if name == "dependencyManagement" {
                    in_management = true;
                } else if name == "exclusions" {
                    // The coordinates of an <exclusion> are not the
                    // coordinates of the dependency: they must never
                    // overwrite them, and an excluded library must
                    // never be inventoried as present.
                    in_exclusions = true;
                } else if name == "properties" {
                    in_properties = true;
                } else if name == "dependency" {
                    in_dependency = true;
                    invalid = false;
                    group.clear();
                    artifact.clear();
                    version.clear();
                    tag.clear();
                } else if in_properties {
                    property_name = name;
                } else if in_dependency
                    && !in_exclusions
                    && matches!(name.as_str(), "groupId" | "artifactId" | "version")
                {
                    tag = name;
                }
            }
            Ok(Event::Text(text)) => {
                let value = String::from_utf8_lossy(&text).trim().to_string();
                if in_properties && !property_name.is_empty() {
                    properties.insert(property_name.clone(), value);
                    property_name.clear();
                } else if in_dependency && !tag.is_empty() {
                    match tag.as_str() {
                        "groupId" => group = value,
                        "artifactId" => {
                            artifact = value;
                            artifact_line = index.line_of(&artifact);
                        }
                        "version" => version = value,
                        _ => {}
                    }
                }
            }
            Ok(Event::GeneralRef(_)) if in_dependency => {
                // An entity in a coordinate: the entry cannot be read
                // reliably, skip it rather than guess.
                invalid = true;
            }
            Ok(Event::End(event)) => {
                let name = local_name(event.name().as_ref());
                if name == "dependency" && in_dependency {
                    in_dependency = false;
                    let resolved = resolve_property(&version, &properties);
                    if !invalid
                        && !in_management
                        && !group.is_empty()
                        && !artifact.is_empty()
                        && let Some(version) = resolved
                    {
                        result.push(Dependency {
                            name: format!("{group}:{artifact}"),
                            version,
                            line: artifact_line,
                        });
                    }
                } else if name == "dependencyManagement" {
                    in_management = false;
                } else if name == "exclusions" {
                    in_exclusions = false;
                } else if name == "properties" {
                    in_properties = false;
                }
                tag.clear();
                property_name.clear();
            }
            // A reader error means the document is not XML: the
            // partial entries read so far are not an inventory.
            Ok(Event::Eof) => break,
            Err(_) => return None,
            _ => {}
        }
    }
    Some(result)
}

/// Resolve a `${name}` version against the properties; None when the
/// reference stays unresolved.
fn resolve_property(
    version: &str,
    properties: &std::collections::HashMap<String, String>,
) -> Option<String> {
    if let Some(name) = version.strip_prefix("${").and_then(|v| v.strip_suffix('}')) {
        return properties.get(name).cloned();
    }
    Some(version.to_string())
}

/// Local tag name without its namespace prefix.
fn local_name(name: &[u8]) -> String {
    let name = String::from_utf8_lossy(name).to_string();
    name.rsplit(':').next_back().unwrap_or(&name).to_string()
}
