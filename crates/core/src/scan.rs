//! Repository scanning: walk with `ignore`, decode, match, and build
//! the report. Deterministic by construction: items are sorted in a
//! stable order and the report id derives from content only.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::models::{
    CryptoItem, DataLifetime, Evidence, Location, MigrationPriority, Origin, PqcState, ScanReport,
    Scanner, Summary, Target,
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
    let files_skipped = Mutex::new(0u32);

    let mut walker = ignore::WalkBuilder::new(root);
    if options.jobs > 0 {
        walker.threads(options.jobs);
    }
    walker.build_parallel().run(|| {
        let engine = std::sync::Arc::clone(&engine);
        let items = &items;
        let files_scanned = &files_scanned;
        let files_skipped = &files_skipped;
        Box::new(move |entry| {
            let Ok(entry) = entry else {
                return ignore::WalkState::Continue;
            };
            if !entry.file_type().is_some_and(|t| t.is_file()) {
                return ignore::WalkState::Continue;
            }
            match scan_file(root, entry.path(), &engine) {
                FileOutcome::Scanned(batch) => {
                    items.lock().unwrap().extend(batch);
                    *files_scanned.lock().unwrap() += 1;
                }
                FileOutcome::Skipped => {
                    *files_skipped.lock().unwrap() += 1;
                }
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
        files_skipped: files_skipped.into_inner().unwrap(),
        items,
        summary,
        quantum,
    };
    Ok(report)
}

/// The per-file scan outcome: matched items, or a skip (unknown
/// extension, unreadable, oversized, binary). Skips are counted in the
/// report so that "clean" stays distinguishable from "not scanned".
enum FileOutcome {
    Scanned(Vec<CryptoItem>),
    Skipped,
}

/// Scan one file.
fn scan_file(root: &Path, path: &Path, engine: &Engine) -> FileOutcome {
    let Some(language) = language_of(path) else {
        return FileOutcome::Skipped;
    };
    // Size check before reading: a 2 GB file must not be loaded first.
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(_) => return FileOutcome::Skipped,
    };
    if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES {
        return FileOutcome::Skipped;
    }
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(_) => return FileOutcome::Skipped,
    };
    let text = match decode(bytes) {
        Some(text) => text,
        None => return FileOutcome::Skipped,
    };
    let relative = match path.strip_prefix(root) {
        Ok(relative) => relative.display().to_string(),
        Err(_) => return FileOutcome::Skipped,
    };

    let mut items = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line_number = index as u32 + 1;
        if is_comment(language, line) {
            continue;
        }
        for (compiled, column, excerpt) in engine.scan_line(language, line) {
            let rule = &compiled.rule;
            let item = CryptoItem {
                id: stable_id(&rule.id, &relative, line_number, line, &excerpt),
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
                // Unknown lifetime maps to medium priority until
                // .scancipher.toml annotations arrive (phase 3).
                migration_priority: if rule.pqc == PqcState::Vulnerable {
                    Some(MigrationPriority::Medium)
                } else {
                    None
                },
                breakable_today: rule.breakable_today,
                alternatives: rule.alternatives.iter().map(alternative_of).collect(),
            };
            items.push(item);
        }
    }
    FileOutcome::Scanned(items)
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

/// Decode file bytes: UTF-8 by default; UTF-32 and UTF-16 recognized by
/// their byte order mark and transcoded; None means binary
/// (specification 6.3).
fn decode(bytes: Vec<u8>) -> Option<String> {
    if bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        return Some(decode_utf32(&bytes[4..], true));
    }
    if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
        return Some(decode_utf32(&bytes[4..], false));
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let text: String = encoding_rs::UTF_16LE.decode(&bytes[2..]).0.into_owned();
        return Some(text);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let text: String = encoding_rs::UTF_16BE.decode(&bytes[2..]).0.into_owned();
        return Some(text);
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Some(String::from_utf8_lossy(&bytes[3..]).into_owned());
    }
    if bytes.contains(&0) {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// UTF-32 is not in the WHATWG encoding standard, so encoding_rs does
/// not cover it: decode scalar values directly, little or big endian.
fn decode_utf32(bytes: &[u8], little_endian: bool) -> String {
    bytes
        .chunks_exact(4)
        .map(|chunk| {
            let code = if little_endian {
                u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
            } else {
                u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
            };
            char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER)
        })
        .collect()
}

/// True when the line is comment-only for the given language.
///
/// Deliberately conservative: `#` only in hash-comment languages, so
/// that C preprocessor directives and Rust attributes are scanned;
/// block-comment continuation lines starting with `*` are scanned too,
/// because `*out++ = MD5(...)` is real code. False positives inside
/// comments are trimmed later by the syntax-tree iteration.
fn is_comment(language: &str, line: &str) -> bool {
    let trimmed = line.trim_start();
    // `//` and `/*` are comments only in slash-comment languages:
    // in Python and Ruby, `//` is floor division.
    let slash = matches!(
        language,
        "js" | "java" | "go" | "rs" | "cs" | "c" | "php" | "kt"
    );
    if slash && (trimmed.starts_with("//") || trimmed.starts_with("/*")) {
        return true;
    }
    // Legacy HTML comment openers are single-line comments in JS.
    if language == "js" && trimmed.starts_with("<!--") {
        return true;
    }
    matches!(language, "py" | "rb" | "php") && trimmed.starts_with('#')
}

/// Stable item id: rule, relative path, line number, short hash of the
/// normalized context. The line number keeps identical lines distinct,
/// and the hash never includes secret bytes (no secret rules in this
/// set yet; the constraint carries over when they arrive).
fn stable_id(rule_id: &str, file: &str, line_number: u32, line: &str, excerpt: &str) -> String {
    let normalized = excerpt.trim();
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(b"|");
    hasher.update(file.as_bytes());
    hasher.update(b"|");
    hasher.update(line_number.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(normalized.as_bytes());
    hasher.update(b"|");
    hasher.update(line.trim().as_bytes());
    let digest = hasher.finalize();
    format!("{rule_id}:{file}:{:.12x}", digest)
}

/// Report id: UUID version 5 over root, rules version and item ids,
/// excluding the timestamp and any secret bytes. Fields are
/// length-prefixed so that separators inside a path cannot make two
/// distinct scans collide.
fn report_id(root: &Path, items: &[CryptoItem]) -> String {
    let mut hasher = Sha256::new();
    hash_field(&mut hasher, &root.display().to_string());
    hash_field(&mut hasher, RULES_VERSION);
    for item in items {
        hash_field(&mut hasher, &item.id);
    }
    let digest = hasher.finalize();
    let uuid = Uuid::new_v5(&REPORT_NAMESPACE, &digest);
    format!("urn:uuid:{uuid}")
}

/// Length-prefix one field into the hasher.
fn hash_field(hasher: &mut Sha256, field: &str) {
    hasher.update((field.len() as u64).to_le_bytes());
    hasher.update(field.as_bytes());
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

#[cfg(test)]
mod tests {
    use super::{decode, is_comment};

    #[test]
    fn comment_markers_follow_the_language() {
        // `#` is a comment only in hash-comment languages.
        assert!(is_comment("py", "    # hashlib.md5(data)"));
        assert!(!is_comment("c", "#define WEAK md5(x)"));
        assert!(!is_comment("py", "    // not a comment in python"));
        // `*` and `--` are NOT comment markers: real code must be scanned.
        assert!(!is_comment("c", "*out++ = MD5(buf, n, out);"));
        assert!(!is_comment("rs", "*x = md5(b\"y\");"));
        assert!(!is_comment("sql", "-- not scanned: sql is not a bucket"));
        // Line comments and block starts in all bucket languages.
        assert!(is_comment("rs", "    // let weak = md5(x);"));
        assert!(is_comment("java", "/* block comment start"));
        assert!(is_comment("js", "<!-- raw markup line"));
    }

    #[test]
    fn decoding_handles_boms_and_binary() {
        // UTF-16LE BOM with two characters.
        let utf16 = vec![0xFF, 0xFE, b'a', 0x00, b'b', 0x00];
        assert_eq!(decode(utf16).unwrap(), "ab");
        // UTF-32LE BOM with one character.
        let utf32 = vec![0xFF, 0xFE, 0x00, 0x00, b'a', 0x00, 0x00, 0x00];
        assert_eq!(decode(utf32).unwrap(), "a");
        // UTF-8 BOM.
        let utf8bom = vec![0xEF, 0xBB, 0xBF, b'a'];
        assert_eq!(decode(utf8bom).unwrap(), "a");
        // Binary: a null byte means skip.
        assert!(decode(vec![0x00, 0x01]).is_none());
    }
}
