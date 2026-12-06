//! Repository scanning: walk with `ignore`, decode, match, and build
//! the report. Deterministic by construction: items are sorted in a
//! stable order and the report id derives from content only.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::models::{
    CryptoItem, DataLifetime, Evidence, Location, Origin, PqcState, ScanReport, Scanner, Summary,
    Target,
};
use crate::quantum;
use crate::rules::{AlternativeSpec, Engine, RULES_VERSION};

/// Namespace frozen in the code for report ids (UUID version 5).
/// Do not change: report ids would shift across versions.
const REPORT_NAMESPACE: Uuid = Uuid::from_bytes([
    0x5c, 0x61, 0x2e, 0x41, 0x9b, 0x6d, 0x5f, 0x8e, 0xa3, 0xc2, 0x1d, 0x4b, 0x7e, 0x9f, 0x0a, 0x2c,
]);

/// Scanned file size cap, per the specification (section 6.3).
pub const MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;

/// Options of a repository scan.
#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    /// Number of walker threads; 0 lets the walker decide.
    pub jobs: usize,
}

/// Error while scanning a repository.
#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("path does not exist: {0}")]
    PathDoesNotExist(PathBuf),
    #[error("path is not a directory: {0}")]
    NotADirectory(PathBuf),
    #[error(transparent)]
    Rules(#[from] crate::rules::RuleError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Scan a code repository and produce the report.
pub fn scan_repo(root: &Path, options: &ScanOptions) -> Result<ScanReport, ScanError> {
    if !root.exists() {
        return Err(ScanError::PathDoesNotExist(root.to_path_buf()));
    }
    if !root.is_dir() {
        return Err(ScanError::NotADirectory(root.to_path_buf()));
    }
    let engine = std::sync::Arc::new(Engine::from_embedded()?);
    let items = Mutex::new(Vec::new());
    let files_scanned = Mutex::new(0u32);

    let mut walker = ignore::WalkBuilder::new(root);
    walker.hidden(true).threads(options.jobs.max(1));
    walker.build_parallel().run(|| {
        let engine = std::sync::Arc::clone(&engine);
        let items = &items;
        let files_scanned = &files_scanned;
        Box::new(move |entry| {
            let Ok(entry) = entry else {
                return ignore::WalkState::Continue;
            };
            if !entry.file_type().is_some_and(|t| t.is_file()) {
                return ignore::WalkState::Continue;
            }
            if let Some(item_batch) = scan_file(root, entry.path(), &engine) {
                items.lock().unwrap().extend(item_batch);
                *files_scanned.lock().unwrap() += 1;
            }
            ignore::WalkState::Continue
        })
    });

    let mut items = items.into_inner().unwrap();
    // Stable order: relative path, line, rule id.
    items.sort_by(|a, b| (&a.location, a.rule_id.as_str()).cmp(&(&b.location, b.rule_id.as_str())));

    let summary = summarize(&items);
    let quantum = quantum::from_items(&items);
    let report = ScanReport {
        schema_version: crate::SCHEMA_VERSION,
        id: report_id(root, &items),
        timestamp: OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .expect("RFC 3339 formatting of a UTC timestamp cannot fail"),
        target: Target::Code {
            root: root.display().to_string(),
        },
        scanner: Scanner {
            version: env!("CARGO_PKG_VERSION").to_string(),
            rules_version: RULES_VERSION.to_string(),
        },
        files_scanned: files_scanned.into_inner().unwrap(),
        items,
        summary,
        quantum,
    };
    Ok(report)
}

/// Scan one file; returns None when the file is skipped (unknown
/// extension, binary, oversized).
fn scan_file(root: &Path, path: &Path, engine: &Engine) -> Option<Vec<CryptoItem>> {
    let language = language_of(path)?;
    let bytes = std::fs::read(path).ok()?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return None;
    }
    let text = decode(bytes)?;
    let relative = path.strip_prefix(root).ok()?.display().to_string();

    let mut items = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line_number = index as u32 + 1;
        if is_comment(line) {
            continue;
        }
        for (compiled, column, excerpt) in engine.scan_line(language, line) {
            let rule = &compiled.rule;
            let item = CryptoItem {
                id: stable_id(&rule.id, &relative, line, &excerpt),
                rule_id: rule.id.clone(),
                title: rule.title.clone(),
                severity: rule.severity,
                category: rule.category.clone(),
                algorithm: rule.algorithm.clone(),
                pqc: rule.pqc,
                origin: Origin::FirstParty,
                location: Location::Code {
                    file: relative.clone(),
                    line: line_number,
                    column: column as u32,
                },
                recommendation: rule.recommendation.clone(),
                cwe: rule.cwe.clone(),
                referential: rule.referential.clone(),
                evidence: Some(Evidence::Pattern { excerpt }),
                migration: rule.migration.clone(),
                data_lifetime: if rule.pqc == PqcState::Vulnerable {
                    Some(DataLifetime::Unknown)
                } else {
                    None
                },
                migration_priority: None,
                alternatives: rule.alternatives.iter().map(alternative_of).collect(),
            };
            items.push(item);
        }
    }
    Some(items)
}

/// Map a file extension to a language bucket; None skips the file.
fn language_of(path: &Path) -> Option<&'static str> {
    Some(match path.extension()?.to_str()? {
        "py" => "py",
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" => "js",
        "java" => "java",
        "go" => "go",
        "rs" => "rs",
        "cs" => "cs",
        "c" | "h" | "cpp" | "hpp" | "cc" => "c",
        "php" => "php",
        "rb" => "rb",
        "kt" => "kt",
        _ => return None,
    })
}

/// Decode file bytes: UTF-8 by default, UTF-16 recognized by its byte
/// order mark and transcoded; None means binary (specification 6.3).
fn decode(bytes: Vec<u8>) -> Option<String> {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let (text, _, _) = encoding_rs::UTF_16LE.decode(&bytes[2..]);
        return Some(text.into_owned());
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let (text, _, _) = encoding_rs::UTF_16BE.decode(&bytes[2..]);
        return Some(text.into_owned());
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Some(String::from_utf8_lossy(&bytes[3..]).into_owned());
    }
    if bytes.contains(&0) {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// True when the line is comment-only for the languages we scan.
/// A cheap, testable false-positive filter, not a parser.
fn is_comment(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with("--")
        || trimmed.starts_with("<!--")
}

/// Stable item id: rule, relative path, short hash of the normalized
/// context. The hash never includes secret bytes (no secret rules in
/// this rule set yet; the constraint carries over when they arrive).
fn stable_id(rule_id: &str, file: &str, line: &str, excerpt: &str) -> String {
    let normalized = excerpt.trim();
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(b"|");
    hasher.update(file.as_bytes());
    hasher.update(b"|");
    hasher.update(normalized.as_bytes());
    hasher.update(b"|");
    hasher.update(line.trim().as_bytes());
    let digest = hasher.finalize();
    format!("{rule_id}:{file}:{:.12x}", digest)
}

/// Report id: UUID version 5 over root, rules version and item ids,
/// excluding the timestamp and any secret bytes.
fn report_id(root: &Path, items: &[CryptoItem]) -> String {
    let mut name = format!("{}|{}|", root.display(), RULES_VERSION);
    for item in items {
        name.push_str(&item.id);
        name.push(';');
    }
    let uuid = Uuid::new_v5(&REPORT_NAMESPACE, name.as_bytes());
    format!("urn:uuid:{uuid}")
}

/// Count severities into the summary; suppressions arrive in phase 3.
fn summarize(items: &[CryptoItem]) -> Summary {
    let mut summary = Summary::default();
    for item in items {
        match item.severity {
            crate::models::Severity::Critical => summary.critical += 1,
            crate::models::Severity::High => summary.high += 1,
            crate::models::Severity::Medium => summary.medium += 1,
            crate::models::Severity::Low => summary.low += 1,
            crate::models::Severity::Info => summary.info += 1,
        }
    }
    summary
}

fn alternative_of(spec: &AlternativeSpec) -> crate::models::Alternative {
    crate::models::Alternative {
        algorithm: spec.algorithm.clone(),
        condition: spec.condition.clone(),
        cost: spec.cost.clone(),
    }
}
