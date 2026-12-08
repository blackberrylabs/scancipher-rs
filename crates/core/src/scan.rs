//! Repository scanning: walk with `ignore`, decode, match, and build
//! the report. Deterministic by construction: items are sorted in a
//! stable order and the report id derives from content only. The one
//! exception is a dated suppression, which makes the report depend on
//! the current date and is documented as such (specification 6.7).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::config::{self, ScanConfig};
use crate::deps;
use crate::models::{
    CryptoItem, DataLifetime, Evidence, Location, MigrationPriority, Origin, PqcState, ScanReport,
    Scanner, Severity, Summary, Target,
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

/// Hidden directories the walk prunes: VCS metadata, virtualenvs and
/// tool caches, the ones that are never first-party code. Every
/// other hidden directory is walked, because `.github/workflows`,
/// `.aws`, `.docker`, `.circleci`, `.gitlab-ci`, `.kube` and friends
/// are prime secret locations (specification 6.3).
const SKIPPED_HIDDEN_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".bzr",
    ".venv",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".cache",
    ".gradle",
    ".idea",
    ".vscode",
    ".next",
    ".nuxt",
    ".terraform",
    ".direnv",
    ".yarn",
    ".pnpm-store",
    ".cargo",
];

/// Options of a repository scan.
#[derive(Clone, Default)]
pub struct ScanOptions {
    /// Number of walker threads; 0 lets the walker decide.
    pub jobs: usize,
    /// Progress callback of the walk, called with the number of
    /// files processed so far, once per file (the surfaces that
    /// need a coarser cadence throttle on their side). Called from
    /// walker threads: `Send + Sync` is required. Pure observer: it
    /// cannot influence the report, which stays deterministic.
    pub progress: Option<Arc<dyn Fn(u32) + Send + Sync>>,
}

impl std::fmt::Debug for ScanOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScanOptions")
            .field("jobs", &self.jobs)
            .field("progress", &self.progress.as_ref().map(|_| "set"))
            .finish()
    }
}

/// Error while scanning a repository.
#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("path does not exist: {0}")]
    PathDoesNotExist(PathBuf),
    #[error("path is not a directory: {0}")]
    NotADirectory(PathBuf),
    #[error("path is not a regular file: {0}")]
    NotAFile(PathBuf),
    #[error("path is not under the given root: {0}")]
    NotUnderRoot(PathBuf),
    #[error("invalid configuration: {0}")]
    Config(#[from] config::ConfigError),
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
    let config = Arc::new(ScanConfig::load(root)?);
    let engine = Arc::new(Engine::new(crate::rules::load_rules()?, config.profile)?);
    let items = Mutex::new(Vec::new());
    let files_scanned = Mutex::new(0u32);
    let files_skipped = Mutex::new(0u32);
    let processed = std::sync::atomic::AtomicU32::new(0);
    let progress = options.progress.clone();

    let mut walker = ignore::WalkBuilder::new(root);
    if options.jobs > 0 {
        walker.threads(options.jobs);
    }
    // Hidden files (.env, .npmrc, .netrc) are prime secret locations:
    // they must be walked. Hidden directories that are VCS metadata,
    // virtualenvs or caches (SKIPPED_HIDDEN_DIRS) stay out; every other
    // hidden directory (.github/workflows, .aws, .docker...) is
    // walked, because it is first-party code too. The ignore crate's
    // default hides both, so the walker includes hidden entries and a
    // filter keeps the deny-listed directories out by name.
    walker.hidden(false);
    let exclude_config = Arc::clone(&config);
    let walker_root = root.to_path_buf();
    walker.filter_entry(move |entry: &ignore::DirEntry| {
        if entry.depth() == 0 {
            return true;
        }
        // Deny-listed hidden directories stay out, everything else
        // (hidden files included) stays in.
        if entry.file_type().is_some_and(|t| t.is_dir())
            && entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with('.') && SKIPPED_HIDDEN_DIRS.contains(&name))
        {
            return false;
        }
        // Excluded paths are pruned from the descent itself.
        entry
            .path()
            .strip_prefix(&walker_root)
            .map(|relative| !exclude_config.is_excluded(&display_relative(relative)))
            .unwrap_or(true)
    });
    walker.build_parallel().run(|| {
        let engine = Arc::clone(&engine);
        let config = Arc::clone(&config);
        let items = &items;
        let files_scanned = &files_scanned;
        let files_skipped = &files_skipped;
        let progress = progress.clone();
        let processed = &processed;
        Box::new(move |entry| {
            let Ok(entry) = entry else {
                return ignore::WalkState::Continue;
            };
            if !entry.file_type().is_some_and(|t| t.is_file()) {
                return ignore::WalkState::Continue;
            }
            // Excluded paths are not walked at all.
            if let Ok(relative) = entry.path().strip_prefix(root)
                && config.is_excluded(&display_relative(relative))
            {
                return ignore::WalkState::Continue;
            }
            match catch_unwind_scan_file(root, entry.path(), &engine, &config) {
                FileOutcome::Scanned(batch) => {
                    items.lock().unwrap().extend(batch);
                    *files_scanned.lock().unwrap() += 1;
                }
                FileOutcome::Skipped => {
                    *files_skipped.lock().unwrap() += 1;
                }
            }
            if let Some(progress) = &progress {
                let done = processed.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                progress(done);
            }
            ignore::WalkState::Continue
        })
    });

    // Dependency inventory: the libraries of the project, marked
    // `dependency` and distinct from first-party code.
    let mut items = items.into_inner().unwrap();
    let (dependency_items, dependency_files_skipped) = deps::scan_dependencies(root, &config);
    items.extend(dependency_items);
    // Stable order: relative path, line, rule id.
    items.sort_by(|a, b| (&a.location, a.rule_id.as_str()).cmp(&(&b.location, b.rule_id.as_str())));

    // Data lifetime annotations: the nearest path prefix wins
    // (specification 6.4), and the migration priority follows.
    for item in &mut items {
        if item.pqc != PqcState::Vulnerable {
            continue;
        }
        if let Location::Code { file, .. } = &item.location {
            let lifetime = config.lifetime_of(file);
            item.data_lifetime = Some(lifetime);
            item.migration_priority = Some(match lifetime {
                DataLifetime::Long => MigrationPriority::High,
                DataLifetime::Unknown => MigrationPriority::Medium,
                DataLifetime::Short => MigrationPriority::Low,
            });
        }
    }

    // Dated suppressions: active suppressions remove the items and
    // count in the summary, without detail; an expired suppression
    // lets the finding reappear.
    let today = config::today();
    let mut suppressed = 0u32;
    if !config.suppressions.is_empty() {
        let (kept, count): (Vec<CryptoItem>, u32) =
            items
                .into_iter()
                .fold((Vec::new(), 0), |(mut kept, count), item| {
                    if config.suppresses(&item.rule_id, item_file(&item), today) {
                        (kept, count + 1)
                    } else {
                        kept.push(item);
                        (kept, count)
                    }
                });
        items = kept;
        suppressed = count;
    }

    let summary = summarize(&items, suppressed);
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
            reference_version: crate::REFERENCE_VERSION.to_string(),
        },
        files_scanned: files_scanned.into_inner().unwrap(),
        files_skipped: files_skipped.into_inner().unwrap() + dependency_files_skipped,
        items,
        summary,
        quantum,
    };
    Ok(report)
}

/// Scan a single file and produce the report (specification 9: the
/// MCP `crypto_scan` tool accepts a file target). The scan root is
/// the file's parent directory, so a standalone call keeps sensible
/// relative paths. The MCP server uses [`scan_single_file_at`]
/// instead, with the project root, so the project's
/// `.scancipher.toml` governs the scan exactly as the CLI's.
pub fn scan_single_file(path: &Path) -> Result<ScanReport, ScanError> {
    let root = path.parent().unwrap_or(Path::new(".")).to_path_buf();
    scan_single_file_at(path, &root)
}

/// Scan a single file under an explicit governing root
/// (specifications 6.4, 6.7 and 9). The root is the project root
/// whose `.scancipher.toml` applies: profiles, dated suppressions,
/// secret salt, lifetime annotations and exclusions all read from
/// it, and the report's relative paths are relative to it - the
/// same semantics a repository scan of that root would produce.
/// An explicitly named file inside an excluded path is skipped and
/// counted, like the walk would have pruned it. No dependency
/// inventory: the target is the file, not the project.
pub fn scan_single_file_at(path: &Path, root: &Path) -> Result<ScanReport, ScanError> {
    if !path.exists() {
        return Err(ScanError::PathDoesNotExist(path.to_path_buf()));
    }
    if !path.is_file() {
        return Err(ScanError::NotAFile(path.to_path_buf()));
    }
    let relative = display_relative(
        path.strip_prefix(root)
            .map_err(|_| ScanError::NotUnderRoot(path.to_path_buf()))?,
    );
    let config = ScanConfig::load(root)?;
    let engine = Engine::new(crate::rules::load_rules()?, config.profile)?;
    // An excluded path is not part of the audited surface: the walk
    // prunes it, and an explicit target inside it is skipped and
    // counted, not scanned.
    let (mut items, files_scanned, files_skipped) = if config.is_excluded(&relative) {
        (Vec::new(), 0, 1)
    } else {
        match catch_unwind_scan_file(root, path, &engine, &config) {
            FileOutcome::Scanned(batch) => (batch, 1, 0),
            FileOutcome::Skipped => (Vec::new(), 0, 1),
        }
    };
    // Same stable order, lifetime derivation and suppression
    // semantics as a repository scan (specification 6.4 and 6.7).
    items.sort_by(|a, b| (&a.location, a.rule_id.as_str()).cmp(&(&b.location, b.rule_id.as_str())));
    for item in &mut items {
        if item.pqc != PqcState::Vulnerable {
            continue;
        }
        if let Location::Code { file, .. } = &item.location {
            let lifetime = config.lifetime_of(file);
            item.data_lifetime = Some(lifetime);
            item.migration_priority = Some(match lifetime {
                DataLifetime::Long => MigrationPriority::High,
                DataLifetime::Unknown => MigrationPriority::Medium,
                DataLifetime::Short => MigrationPriority::Low,
            });
        }
    }
    let today = config::today();
    let mut suppressed = 0u32;
    if !config.suppressions.is_empty() {
        let (kept, count): (Vec<CryptoItem>, u32) =
            items
                .into_iter()
                .fold((Vec::new(), 0), |(mut kept, count), item| {
                    if config.suppresses(&item.rule_id, item_file(&item), today) {
                        (kept, count + 1)
                    } else {
                        kept.push(item);
                        (kept, count)
                    }
                });
        items = kept;
        suppressed = count;
    }
    let summary = summarize(&items, suppressed);
    let quantum = quantum::from_items(&items);
    Ok(ScanReport {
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
            reference_version: crate::REFERENCE_VERSION.to_string(),
        },
        files_scanned,
        files_skipped,
        items,
        summary,
        quantum,
    })
}

/// The file of an item, for path-scoped suppressions: a code finding
/// carries one, a network finding does not and is therefore only
/// reachable by a suppression without a `path` scope.
fn item_file(item: &CryptoItem) -> Option<&str> {
    match &item.location {
        Location::Code { file, .. } => Some(file.as_str()),
        Location::Network { .. } => None,
    }
}

/// One file's scan, with the analysis wrapped in a panic boundary:
/// a defect that panics on one pathological input yields a
/// per-file error on that file - the message names the file on
/// stderr and the file counts as skipped - and never aborts the
/// scan of the repository. A panic while a file's analysis runs is
/// an engine bug; losing the whole scan to it is not acceptable.
fn catch_unwind_scan_file(
    root: &Path,
    path: &Path,
    engine: &Engine,
    config: &ScanConfig,
) -> FileOutcome {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        scan_file(root, path, engine, config)
    })) {
        Ok(outcome) => outcome,
        Err(payload) => {
            let detail = payload
                .downcast_ref::<&str>()
                .map(|text| text.to_string())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "panic".to_string());
            eprintln!(
                "scancipher: analysis of {} failed: {detail}",
                path.display()
            );
            FileOutcome::Skipped
        }
    }
}

/// The per-file scan outcome: matched items, or a skip (unknown
/// extension, unreadable, oversized, binary). Skips are counted in the
/// report so that "clean" stays distinguishable from "not scanned".
enum FileOutcome {
    Scanned(Vec<CryptoItem>),
    Skipped,
}

/// What still speaks of randomness on a use line once the value or the
/// object it names is masked: the ids of the matching rules, and a
/// bare `rand(` call.
#[cfg(feature = "tree")]
fn speaks_besides<'a>(
    engine: &'a Engine,
    language: &str,
    line: &str,
    site: &crate::token::UseSite,
) -> Vec<&'a str> {
    let masked = line.replace(&site.mask, if site.declared.is_some() { "x" } else { "" });
    let mut left: Vec<&str> = engine
        .scan_line(language, &masked)
        .iter()
        .filter(|m| m.rule.rule.category == "insecure-randomness")
        .map(|m| m.rule.rule.id.as_str())
        .collect();
    if masked.to_ascii_lowercase().contains("rand(") {
        left.push("rand(");
    }
    left
}

/// Scan one file.
fn scan_file(root: &Path, path: &Path, engine: &Engine, config: &ScanConfig) -> FileOutcome {
    let profile = engine.profile();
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
        Ok(relative) => display_relative(relative),
        Err(_) => return FileOutcome::Skipped,
    };

    let mut items = Vec::new();
    // Occurrence counter of the stable ids: findings sharing a rule,
    // a file and a normalized context are numbered in line order so
    // duplicates stay distinct.
    // The key holds a digest of the context: a line may be megabytes
    // long and carry many findings.
    let mut occurrences: HashMap<(String, [u8; 32]), u32> = HashMap::new();
    // Whole-file gates: the rule prefilter, and with the tree
    // feature the token table's own literal gate - the union keeps
    // any file either detection basis can reach
    // (docs/arbitration-token-semantics.md, section 2). The token
    // layer only runs on buckets with a grammar, so a config or
    // material file stays under the rule prefilter alone.
    #[cfg(feature = "tree")]
    let grammar = crate::tree::grammar_for(language, path.extension().and_then(|e| e.to_str()));
    #[cfg(feature = "tree")]
    let (regex_gate, parse_gate, token_present) = engine.gates(language, &text);
    #[cfg(feature = "tree")]
    let token_gate = grammar.is_some() && token_present;
    #[cfg(not(feature = "tree"))]
    let regex_gate = engine.may_match(language, &text);
    #[cfg(feature = "tree")]
    if !regex_gate && !token_gate {
        return FileOutcome::Scanned(items);
    }
    #[cfg(not(feature = "tree"))]
    if !regex_gate {
        return FileOutcome::Scanned(items);
    }
    let lines: Vec<&str> = text.lines().collect();
    #[cfg(feature = "tree")]
    let starts = crate::token::walk::line_starts(&text);
    // The line matches of the file with their line index: the tree
    // pass arbitrates them as a set - the receiver collapse reads
    // findings against each other - before any item is built. The
    // per-line pass runs only under the rule prefilter: a file the
    // file-level gate rejects cannot hold a line match (the gate is
    // a superset of the per-line matches), so a token-gated file
    // skips straight to the tree pass.
    let mut matched: Vec<(usize, crate::rules::LineMatch)> = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        if !regex_gate {
            break;
        }
        if is_comment(language, line) {
            continue;
        }
        let found = engine.scan_line(language, line);
        // The formats the token rules (`line_only`) matched here: a
        // generic entropy-gated rule reading one of those secrets
        // reports the same fact with less to say.
        let tokens: Vec<(usize, usize)> = found
            .iter()
            .filter(|m| m.rule.rule.secret && m.rule.rule.line_only)
            .map(|m| m.span)
            .collect();
        for line_match in found {
            let rule = &line_match.rule.rule;
            let (start, end) = line_match.value;
            if rule.secret
                && !rule.line_only
                && rule.min_entropy.is_some()
                && tokens.iter().any(|t| t.0 <= start && end <= t.1)
            {
                continue;
            }
            // A tree-confirmed rule (a positional size, a range
            // draw) is a finding only once the tree pass confirms
            // its fact. With the `tree` feature off there is no
            // pass, so the candidate is dropped here and the engine
            // keeps its regex-only behavior.
            #[cfg(not(feature = "tree"))]
            if line_match.rule.rule.tree.as_ref().is_some_and(|spec| {
                crate::rules::CONFIRMING_TREE_ANALYSES.contains(&spec.analysis.as_str())
            }) {
                continue;
            }
            let rule = &line_match.rule.rule;
            // Configuration files and cryptographic material files
            // are scanned by the secret and versioned-material rules
            // only: the code rules do not apply to a YAML document
            // or a PEM block.
            if language == "config" && !rule.secret {
                continue;
            }
            if language == "material" && !rule.secret && rule.category != "versioned-material" {
                continue;
            }
            matched.push((index, line_match));
        }
    }
    // Tree pass (docs/arbitration-syntax-tree.md, sections 5 and
    // 6): only files a gate kept reach the parser - the tree
    // confirms, enriches or suppresses what the regex already
    // found, and the token layer reads the same parse, so a file
    // is parsed once whatever asked for it. The discrimination
    // analysis (a) suppresses a finding of an opted-in rule whose
    // match sits in a comment or a prose string, and collapses a
    // receiver use whose declaration already carries the same
    // rule's detection. The phase 3 analyses (c), (d) and the
    // positional facts compose on top: the confirming analyses keep
    // their candidates only on the tree's fact, and the alias and
    // initializer analyses add findings on lines the regex never
    // matched - so the query also runs when the bucket holds a rule
    // that opted into one of them, findings or not, and when the
    // token layer gated the file (its walk reads the string
    // classification). A bucket without a grammar (config,
    // material) and a file that fails to parse yield "no
    // opinion": every match stands except the confirming
    // candidates, which never existed for the line engine; with
    // the feature off nothing here exists and the regex result is
    // returned untouched. The 10 MB size cap is already enforced
    // above, before reading.
    // The byte ranges of the material the sink layer reads as
    // secret, collapsed findings included: no excerpt of this file
    // may repeat those bytes. Empty without the `sink` feature.
    #[cfg(feature = "tree")]
    #[cfg_attr(not(feature = "sink"), allow(unused_mut))]
    let mut sink_secrets: Vec<std::ops::Range<usize>> = Vec::new();
    #[cfg(feature = "tree")]
    let (matched, token_findings) = {
        // The query runs when a match's rule participates in a tree
        // analysis, and when any match is subject to the prose
        // suppression - the default for every rule whose evidence is
        // an algorithm or API name, so the discrimination facts the
        // suppression reads must be collected whatever matched.
        let opted_in = matched.iter().any(|(_, line_match)| {
            let rule = &line_match.rule.rule;
            rule.tree.is_some() || rule.prose_suppression() != (false, false)
        });
        let with_query = opted_in || token_gate || engine.has_tree_analyses(language);
        let parsed = grammar
            .filter(|_| parse_gate || token_gate)
            .and_then(|grammar| crate::tree::analyze_file_full(grammar, &text, with_query));
        let analysis = parsed.as_ref().and_then(|(_, analysis)| analysis.as_ref());
        let arbitrated = crate::tree::arbitrate(analysis, matched, &text);
        let mut arbitrated = crate::tree::compose(
            analysis,
            arbitrated,
            &lines,
            &text,
            |line, analysis| engine.scan_line_for_analysis(language, line, analysis),
            |line| engine.scan_line_resolved(language, line),
            |line, analysis| engine.scan_line_synthetic(language, line, analysis),
        );
        // The token layer (docs/arbitration-token-semantics.md):
        // the union's second detection basis, over the same parse
        // and the same discrimination. A token finding that lands
        // on a line an engine item of the same category already
        // reports is one fact found twice; the engine item stands
        // and the token finding drops, exactly as the phase 4
        // collapse drops the tree-produced duplicate of a regex
        // item - the regex result is never the side that
        // disappears, so a `--no-default-features` build and a
        // default build agree on every line the regex flagged.
        let mut findings = Vec::new();
        if let (Some(grammar), Some((tree, Some(analysis)))) = (grammar, parsed.as_ref()) {
            // The walk and its writes serve the sink layer too: one
            // pass over the tree per file.
            #[cfg_attr(not(feature = "sink"), allow(unused_variables))]
            let (token, facts, fills) =
                crate::token::find(grammar, tree, &text, analysis, engine.profile());
            findings = token;
            // The use sites of the findings anchored on a
            // declaration: the sink collapse below counts them as
            // reported, whatever becomes of the finding itself.
            #[cfg(feature = "sink")]
            let used: Vec<(usize, String)> = findings
                .iter()
                .filter_map(|finding| Some((finding.birth_line?, finding.category.clone())))
                .collect();
            // A weak-IV line match on a buffer that a random fill, a
            // read or a runtime copy overwrites before its use is not
            // a constant IV: the one engine suppression that reads
            // data flow, so it needs the parse.
            arbitrated.retain(|(index, line_match)| {
                line_match.rule.rule.category != "weak-iv"
                    || !fills.overwrites_on_line(*index, &line_match.excerpt)
            });
            // A value is reported where it is introduced, once
            // (docs/arbitration-anchoring.md): a call that only seeds
            // from a named value, or draws from a generator object
            // built on another line, gives its item up when nothing
            // else on the line speaks of randomness.
            // Only a file with such an item has anything to give up.
            let reported: std::collections::HashSet<usize> = arbitrated
                .iter()
                .filter(|(_, m)| m.rule.rule.category == "insecure-randomness")
                .map(|(line, _)| *line)
                .chain(
                    findings
                        .iter()
                        .filter(|f| f.category == "insecure-randomness")
                        .map(|f| f.line),
                )
                .collect();
            let uses = if reported.is_empty() {
                Vec::new()
            } else {
                crate::token::use_sites(&facts, &text, &fills)
            };
            // What is left to say on each use line.
            let mut sites: std::collections::HashMap<usize, Vec<&str>> =
                std::collections::HashMap::new();
            for site in uses {
                // A use gives nothing up to a declaration that holds no
                // finding.
                if site.declared.is_some_and(|line| !reported.contains(&line))
                    || sites.contains_key(&site.line)
                {
                    continue;
                }
                if let Some(line) = lines.get(site.line) {
                    sites.insert(site.line, speaks_besides(engine, language, line, &site));
                }
            }
            // Whether a use line gives up an item: an engine item when
            // its rule no longer matches the masked line, a token or
            // sink item when no randomness at all is left there.
            let given_up = |line: usize, category: &str, rule: Option<&str>| {
                category == "insecure-randomness"
                    && sites.get(&line).is_some_and(|left| {
                        rule.map_or(left.is_empty(), |rule| !left.contains(&rule))
                    })
            };
            arbitrated.retain(|(index, line_match)| {
                let rule = &line_match.rule.rule;
                !given_up(*index, &rule.category, Some(&rule.id))
            });
            findings.retain(|finding| !given_up(finding.line, &finding.category, None));
            let engine_slots: Vec<(usize, &str)> = arbitrated
                .iter()
                .map(|(index, line_match)| (*index, line_match.rule.rule.category.as_str()))
                .collect();
            findings.retain(|finding| {
                !engine_slots.contains(&(finding.line, finding.category.as_str()))
            });
            // The sink-provenance layer
            // (docs/arbitration-sink-provenance.md): parameter role
            // x value provenance over the same parse, the same walk
            // shape and the same discrimination. A sink finding that
            // lands on a line an engine item OR a token item of the
            // same category already reports is one fact found twice;
            // the established item stands and the sink finding
            // drops, exactly as the token findings collapse against
            // the engine's.
            #[cfg(feature = "sink")]
            {
                let mut sink_findings =
                    crate::sink::find(grammar, &facts, &fills, &text, analysis, engine.profile());
                // A sink finding that anchors at the declaration of a
                // value an engine or token finding already reports at
                // the consuming line (or the other way around) is one
                // fact found twice: the established item stands, on
                // its own anchor line.
                let mut taken: Vec<(usize, String)> = findings
                    .iter()
                    .map(|finding| (finding.line, finding.category.clone()))
                    .collect();
                taken.extend(used);
                taken.extend(
                    engine_slots
                        .iter()
                        .map(|(line, category)| (*line, category.to_string())),
                );
                sink_secrets.extend(
                    sink_findings
                        .iter()
                        .filter_map(|finding| finding.secret.as_ref())
                        .flat_map(|secret| secret.ranges.iter().cloned()),
                );
                // The consuming lines of a declaration, gathered over
                // every sink finding that anchors there: a name-family
                // finding and a call-role finding on one declaration
                // are the same value.
                let mut consumed: std::collections::HashMap<(usize, String), Vec<usize>> =
                    std::collections::HashMap::new();
                for finding in &sink_findings {
                    consumed
                        .entry((finding.line, finding.category.clone()))
                        .or_default()
                        .extend(finding.birth_line);
                }
                sink_findings.retain(|finding| {
                    let key = (finding.line, finding.category.clone());
                    !given_up(finding.line, &finding.category, None)
                        && !std::iter::once(&finding.line)
                            .chain(consumed.get(&key).into_iter().flatten())
                            .any(|line| taken.contains(&(*line, finding.category.clone())))
                });
                // Two passes of the layer can name the same fact
                // under different rule ids (a secret family and a key
                // name-role on one declaration): keep the first.
                let mut sink_seen: std::collections::HashSet<(usize, String)> =
                    std::collections::HashSet::new();
                sink_findings
                    .retain(|finding| sink_seen.insert((finding.line, finding.category.clone())));
                findings.extend(sink_findings);
            }
        }
        (arbitrated, findings)
    };
    // Where each line holds a secret: no id hashes the bytes of
    // another finding's secret.
    let mut values: HashMap<usize, Vec<(usize, std::ops::Range<usize>)>> = HashMap::new();
    for (position, (index, line_match)) in matched.iter().enumerate() {
        let Some((kind, _)) = &line_match.secret else {
            continue;
        };
        let (start, mut end) = line_match.value;
        if kind.starts_with("pem-") {
            // The match is the marker; the body may follow it on the
            // same line.
            let after = &lines[*index][end..];
            end += after
                .find("-----END")
                .or_else(|| after.find(['"', '\'']))
                .unwrap_or(after.len());
        }
        values
            .entry(*index)
            .or_default()
            .push((position, start..end));
    }
    for (position, (index, line_match)) in matched.into_iter().enumerate() {
        let line = lines[index];
        let line_number = index as u32 + 1;
        let rule = &line_match.rule.rule;
        // Profile severity override (specification 6.7):
        // overrides only ever elevate.
        let severity = profile.severity_override(rule).unwrap_or(rule.severity);
        // Stable id context (specification 8.1): the normalized
        // line - for a secret, with the matched span and the other
        // secrets of the line replaced by a fixed placeholder -
        // and an occurrence index in line order. The line number
        // stays in the location, out of the id.
        let context = if line_match.secret.is_some() {
            let others = values
                .get(&index)
                .into_iter()
                .flatten()
                .filter(|(other, _)| *other != position)
                .map(|(_, range)| range.clone());
            let ranges: Vec<_> = std::iter::once(line_match.span.0..line_match.span.1)
                .chain(others)
                .collect();
            normalize_line(&redacted_ranges(line, 0, &ranges))
        } else {
            normalize_line(line)
        };
        let occurrence = {
            let counter = occurrences
                .entry((rule.id.clone(), context_key(&context)))
                .or_insert(0);
            let index = *counter;
            *counter += 1;
            index
        };
        // Secret rules: the matched text never leaves this loop.
        // Evidence is redacted to (kind, length) - for PEM
        // material, the length of the block body, not of the
        // marker - and the stable id hash excludes the secret
        // bytes unless a salt turns them into a truncated HMAC.
        let (evidence, id) = match &line_match.secret {
            Some((kind, length)) => {
                let length = if kind.starts_with("pem-") {
                    material_length(&text, index, line_match.span.0)
                } else {
                    *length
                };
                let fingerprint = match &config.secret_salt {
                    None => None,
                    Some(salt) => {
                        if kind.starts_with("pem-") {
                            // A PEM block fingerprints its body: the
                            // salt detects a rotated key, the most
                            // critical asset of the tool.
                            Some(hmac_sha256_fingerprint(
                                salt,
                                material_body(&text, index, line_match.span.0).as_bytes(),
                            ))
                        } else {
                            line_match
                                .secret_bytes
                                .as_deref()
                                .map(|bytes| hmac_sha256_fingerprint(salt, bytes.as_bytes()))
                        }
                    }
                };
                (
                    Some(Evidence::Secret {
                        kind: kind.clone(),
                        length,
                    }),
                    // The id of a PEM block does not depend on its
                    // size: a PKCS#8 body varies by a few bytes
                    // between keys of the same strength, and the
                    // id stays stable for the same slot. Rotation
                    // detection is the salt's job: with a salt,
                    // the fingerprint above is the HMAC of the
                    // block body and changes with it.
                    stable_id(
                        &rule.id,
                        &relative,
                        &context,
                        occurrence,
                        Some((
                            kind.as_str(),
                            if kind.starts_with("pem-") { 0 } else { length },
                        )),
                        fingerprint.as_deref(),
                    ),
                )
            }
            None => (
                Some(Evidence::Pattern {
                    excerpt: line_match.excerpt.clone(),
                }),
                stable_id(&rule.id, &relative, &context, occurrence, None, None),
            ),
        };
        // A rule that covers several algorithms names the one it
        // matched, and the advice follows.
        let variant = rule.variant_for(line, line_match.span.1);
        let named = line_match.named_by.map_or(rule, |other| &other.rule);
        let (title, algorithm, recommendation, migration, alternatives) = match variant {
            Some(v) => (
                &v.title,
                &v.algorithm,
                &v.recommendation,
                &v.migration,
                &[][..],
            ),
            None => (
                &named.title,
                &named.algorithm,
                &named.recommendation,
                &named.migration,
                &named.alternatives[..],
            ),
        };
        let item = CryptoItem {
            id,
            rule_id: rule.id.clone(),
            title: title.clone(),
            severity,
            category: rule.category.clone(),
            algorithm: algorithm.clone(),
            pqc: rule.pqc,
            origin: Origin::FirstParty,
            location: Location::Code {
                file: relative.clone(),
                line: line_number,
                column: line_match.column as u32,
            },
            recommendation: recommendation.clone(),
            cwe: rule.cwe.clone(),
            referential: rule.referential.clone(),
            evidence,
            migration: migration.clone(),
            data_lifetime: if rule.pqc == PqcState::Vulnerable {
                Some(config.lifetime_of(&relative))
            } else {
                None
            },
            migration_priority: if rule.pqc == PqcState::Vulnerable {
                Some(match config.lifetime_of(&relative) {
                    DataLifetime::Long => MigrationPriority::High,
                    DataLifetime::Unknown => MigrationPriority::Medium,
                    DataLifetime::Short => MigrationPriority::Low,
                })
            } else {
                None
            },
            breakable_today: rule.breakable_today,
            alternatives: alternatives.iter().map(alternative_of).collect(),
            reference: None,
        };
        items.push(item);
    }
    // The token layer's findings become report items through the
    // same contract as the rule findings: the stable id derives
    // from the rule id, the relative path, the normalized line
    // context and the occurrence index (specification 8.1), the
    // evidence is the matched span's excerpt, and the profile
    // severity override applies. The line index is the finding's
    // own 0-based coordinate. A call span can hold a key literal: the
    // excerpts are scrubbed below (`crate::excerpt`).
    #[cfg(feature = "tree")]
    for finding in token_findings {
        let Some(line) = lines.get(finding.line) else {
            continue;
        };
        let line_number = finding.line as u32 + 1;
        let severity = profile.severity_override_for(&finding.category, finding.severity);
        let context = normalize_line(line);
        let occurrence = {
            let counter = occurrences
                .entry((finding.rule_id.clone(), context_key(&context)))
                .or_insert(0);
            let index = *counter;
            *counter += 1;
            index
        };
        // A secret finding never carries an excerpt: the evidence is
        // the redacted (kind, length) pair, and the stable id hashes
        // the line with the secret bytes replaced by the placeholder -
        // the same contract as the engine's own secret rules.
        let (evidence, id) = if let Some(secret) = &finding.secret {
            let line_start = starts.get(finding.line).copied().unwrap_or(0);
            let context = normalize_line(&redacted_ranges(line, line_start, &sink_secrets));
            (
                Some(Evidence::Secret {
                    kind: secret.kind.clone(),
                    length: secret.length,
                }),
                stable_id(
                    &finding.rule_id,
                    &relative,
                    &context,
                    occurrence,
                    Some((secret.kind.as_str(), secret.length)),
                    None,
                ),
            )
        } else {
            let excerpt: String = text
                .get(finding.span.start..finding.span.end)
                .unwrap_or("")
                .chars()
                .take(80)
                .collect();
            (
                Some(Evidence::Pattern { excerpt }),
                stable_id(
                    &finding.rule_id,
                    &relative,
                    &context,
                    occurrence,
                    None,
                    None,
                ),
            )
        };
        let item = CryptoItem {
            id,
            rule_id: finding.rule_id.clone(),
            title: finding.title.clone(),
            severity,
            category: finding.category.clone(),
            algorithm: finding.algorithm.clone(),
            pqc: finding.pqc,
            origin: Origin::FirstParty,
            location: Location::Code {
                file: relative.clone(),
                line: line_number,
                column: finding.column,
            },
            recommendation: finding.recommendation.clone(),
            cwe: finding.cwe.clone(),
            referential: finding.referential.clone(),
            evidence,
            migration: finding.migration.clone(),
            data_lifetime: if finding.pqc == PqcState::Vulnerable {
                Some(config.lifetime_of(&relative))
            } else {
                None
            },
            migration_priority: if finding.pqc == PqcState::Vulnerable {
                Some(match config.lifetime_of(&relative) {
                    DataLifetime::Long => MigrationPriority::High,
                    DataLifetime::Unknown => MigrationPriority::Medium,
                    DataLifetime::Short => MigrationPriority::Low,
                })
            } else {
                None
            },
            breakable_today: finding.breakable_today,
            alternatives: Vec::new(),
            reference: finding.reference.clone(),
        };
        items.push(item);
    }
    // Every excerpt loses the literals that spell no algorithm,
    // whatever the features; it runs first, while each excerpt is
    // still the file's own text and can be located in it.
    crate::excerpt::scrub_literals(&mut items, &text, language);
    // The sink layer's secrets also go where they are no literal.
    #[cfg(feature = "tree")]
    scrub_excerpts(&mut items, &text, &sink_secrets);
    FileOutcome::Scanned(items)
}

/// Display a walk-relative path with forward slashes on every
/// platform: the report fields, the SARIF artifact URIs, the item
/// ids and the configuration matches (`.scancipher.toml` paths are
/// written with `/`) stay identical across operating systems. On
/// Windows a native relative path carries backslashes, which would
/// leak into the JSON reports as `app\weak.py`, into SARIF as the
/// percent-encoded `%5C`, and would never match an exclusion
/// prefix like `src/deep`.
fn display_relative(relative: &Path) -> String {
    relative.to_string_lossy().replace('\\', "/")
}

/// Map a file extension to a language bucket; None skips the file.
/// Cryptographic material files (PEM and friends) map to the
/// `material` bucket, scanned by the secret and versioned-material
/// rules; configuration files (`.env`, YAML, JSON, properties...)
/// map to the `config` bucket, scanned for secrets only.
fn language_of(path: &Path) -> Option<&'static str> {
    let bucket = match path.extension().and_then(|e| e.to_str()) {
        Some("py") => "py",
        Some("js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx") => "js",
        Some("java") => "java",
        Some("go") => "go",
        Some("rs") => "rs",
        Some("cs") => "cs",
        Some("c" | "h" | "cpp" | "hpp" | "cc") => "c",
        Some("php") => "php",
        Some("rb") => "rb",
        Some("kt") => "kt",
        Some("pem" | "key" | "crt" | "cer" | "pub") => "material",
        Some("yml" | "yaml" | "json" | "properties" | "ini" | "toml" | "sh" | "env" | "conf") => {
            "config"
        }
        // An unknown extension is still a configuration file when the
        // name says so: .env.production, Dockerfile.prod.
        Some(_) => return config_file_name(path),
        None => return config_file_name(path),
    };
    Some(bucket)
}

/// Extensionless files that are configuration: `.env*`, `Dockerfile*`,
/// `id_rsa*`. Everything else without an extension is skipped.
fn config_file_name(path: &Path) -> Option<&'static str> {
    let name = path.file_name()?.to_str()?;
    if name.starts_with(".env")
        || name.starts_with("Dockerfile")
        || name.starts_with("id_rsa")
        || name.starts_with(".npmrc")
        || name.starts_with(".netrc")
    {
        Some("config")
    } else {
        None
    }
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

/// Placeholder replacing the matched span of a secret line before the
/// context is hashed: the secret bytes never enter the digest.
const SECRET_PLACEHOLDER: &str = "<secret>";

/// Stable item id: rule, relative path, short hash of the normalized
/// context (specification 8.1). The context is the trimmed line with
/// inner whitespace runs collapsed to one space - for a secret, with
/// the matched span replaced by a fixed placeholder - and the digest
/// also takes an occurrence index counting, in line order, the
/// findings that share the same rule, file and normalized context, so
/// identical lines stay distinct. Line numbers stay in `location`
/// and out of the id: inserting lines above a finding no longer
/// shifts the id of every finding below it, and `--baseline` reports
/// only real changes. Secret items hash only (kind, length) besides
/// the placeholder context: the secret bytes never enter the digest.
/// When the project configures a salt, the full truncated HMAC of
/// the bytes - twenty-four hex characters, 96 bits, above the MAC
/// truncation floor of NIST SP 800-107 - is appended to the id
/// verbatim, so the observable surface carries the promised 96 bits,
/// not a 12-hex shadow of them: a rotated secret gets a new id,
/// `--baseline` flags the rotation, and the HMAC is too short to
/// invert (specification 8.1).
fn stable_id(
    rule_id: &str,
    file: &str,
    context: &str,
    occurrence: u32,
    secret: Option<(&str, u32)>,
    fingerprint: Option<&str>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(b"|");
    hasher.update(file.as_bytes());
    hasher.update(b"|");
    hasher.update(context.as_bytes());
    hasher.update(b"|");
    hasher.update(occurrence.to_string().as_bytes());
    hasher.update(b"|");
    if let Some((kind, length)) = secret {
        hasher.update(kind.as_bytes());
        hasher.update(b"|");
        hasher.update(length.to_string().as_bytes());
        hasher.update(b"|");
        if let Some(fingerprint) = fingerprint {
            hasher.update(fingerprint.as_bytes());
        }
    }
    let digest = hasher.finalize();
    match fingerprint {
        // The salted id embeds the full 24-hex HMAC after the
        // context digest: the id itself is the verification oracle
        // the specification describes.
        Some(fingerprint) => format!("{rule_id}:{file}:{digest:.12x}{fingerprint}"),
        None => format!("{rule_id}:{file}:{digest:.12x}"),
    }
}

/// The occurrence counters' key of a normalized context.
fn context_key(context: &str) -> [u8; 32] {
    Sha256::digest(context.as_bytes()).into()
}

/// Normalized context of a line (specification 8.1): trimmed, inner
/// whitespace runs collapsed to one space, so indentation and
/// alignment edits do not change an id.
fn normalize_line(line: &str) -> String {
    line.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The line with every secret range that touches it replaced by the
/// fixed placeholder: what a secret finding hashes as context. The
/// bytes never enter the digest, and two different secrets at the
/// same place share one id unless a salt tells them apart.
/// `line_start` is the line's byte offset in the file; the ranges are
/// file offsets and may start or end on other lines.
fn redacted_ranges(line: &str, line_start: usize, ranges: &[std::ops::Range<usize>]) -> String {
    let mut local: Vec<(usize, usize)> = ranges
        .iter()
        .filter(|range| range.start < line_start + line.len() && range.end > line_start)
        .map(|range| {
            let mut start = range.start.saturating_sub(line_start).min(line.len());
            let mut end = (range.end - line_start).min(line.len());
            while !line.is_char_boundary(start) {
                start -= 1;
            }
            while !line.is_char_boundary(end) {
                end += 1;
            }
            (start, end)
        })
        .collect();
    local.sort_unstable();
    let mut out = String::new();
    let mut done = 0usize;
    for (start, end) in local {
        if start >= done {
            out.push_str(&line[done..start]);
            out.push_str(SECRET_PLACEHOLDER);
        }
        done = done.max(end);
    }
    out.push_str(&line[done..]);
    out
}

/// No excerpt of a file repeats the material the sink layer read as
/// secret there: a neighboring finding (an IV, a mode, an algorithm
/// name) can quote the same call. A truncated excerpt can hold only
/// the start or the end of the material, so those go too.
#[cfg(feature = "tree")]
fn scrub_excerpts(items: &mut [CryptoItem], text: &str, ranges: &[std::ops::Range<usize>]) {
    /// Shorter overlaps are not recognizable material.
    const MIN: usize = 4;
    let mut secrets: Vec<&str> = ranges
        .iter()
        .filter_map(|range| text.get(range.clone()))
        .filter(|secret| secret.len() >= MIN)
        .collect();
    secrets.sort_unstable_by_key(|secret| std::cmp::Reverse(secret.len()));
    secrets.dedup();
    if secrets.is_empty() {
        return;
    }
    for item in items {
        let Some(Evidence::Pattern { excerpt }) = &mut item.evidence else {
            continue;
        };
        for secret in &secrets {
            if secret.contains(excerpt.as_str()) && excerpt.len() >= MIN {
                *excerpt = SECRET_PLACEHOLDER.to_string();
                continue;
            }
            *excerpt = excerpt.replace(secret, SECRET_PLACEHOLDER);
            let boundaries = secret.char_indices().map(|(at, _)| at);
            if let Some(cut) = boundaries
                .clone()
                .filter(|at| *at >= MIN && excerpt.ends_with(&secret[..*at]))
                .max()
            {
                excerpt.truncate(excerpt.len() - cut);
                excerpt.push_str(SECRET_PLACEHOLDER);
            }
            if let Some(cut) = boundaries
                .filter(|at| secret.len() - at >= MIN && excerpt.starts_with(&secret[*at..]))
                .min()
            {
                excerpt.replace_range(..secret.len() - cut, SECRET_PLACEHOLDER);
            }
        }
    }
}

/// Truncated HMAC-SHA256 of the secret bytes under the project salt:
/// twenty-four hex characters (96 bits), above the MAC truncation floor
/// (NIST SP 800-107). Enough to distinguish a rotation. The salt is a
/// project field, therefore public: a salted id is a verification
/// oracle for the secret at that slot, bounded only by the secrecy of
/// the secret itself - an id confirms a guess, it does not reveal.
fn hmac_sha256_fingerprint(salt: &str, message: &[u8]) -> String {
    const BLOCK: usize = 64;
    let key = salt.as_bytes();
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    if key.len() <= BLOCK {
        for (i, byte) in key.iter().enumerate() {
            ipad[i] ^= *byte;
            opad[i] ^= *byte;
        }
    } else {
        let hashed = Sha256::digest(key);
        for i in 0..32 {
            ipad[i] ^= hashed[i];
            opad[i] ^= hashed[i];
        }
    }
    let inner = Sha256::digest([ipad.as_slice(), message].concat());
    let outer = Sha256::digest([opad.as_slice(), inner.as_slice()].concat());
    format!("{outer:.24x}")
}

/// Size of the PEM block body in characters. The evidence of versioned
/// material describes the material, not the marker line that matched.
fn material_length(text: &str, begin_line: usize, from: usize) -> u32 {
    material_body(text, begin_line, from).chars().count() as u32
}

/// The body of a PEM block: the trimmed lines between BEGIN and END,
/// concatenated, plus what the BEGIN line itself carries when the block
/// is written as one escaped string. A truncated block without an END
/// marker consumes the rest of the file: acceptable, the whole tail is
/// versioned material. A salted fingerprint digests it: held in memory
/// only, never serialized, never printed.
fn material_body(text: &str, begin_line: usize, from: usize) -> String {
    let mut lines = text.lines().skip(begin_line);
    // `from` is the offset of this block's marker: a line may hold two.
    let first = lines.next().and_then(|line| line.get(from..)).unwrap_or("");
    let after = first
        .split_once("-----BEGIN")
        .and_then(|(_, rest)| rest.split_once("-----"))
        .map_or("", |(_, rest)| rest);
    let (inline, ended) = match after.split_once("-----END") {
        Some((inline, _)) => (inline, true),
        // Up to the closing quote of the string.
        None => (after.split(['"', '\'']).next().unwrap_or(""), false),
    };
    let mut body = String::new();
    if inline.contains('\\') {
        let mut escaped = false;
        for c in inline.chars() {
            match c {
                '\\' => escaped = true,
                'n' | 'r' | 't' if escaped => escaped = false,
                c if c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=') => {
                    escaped = false;
                    body.push(c);
                }
                _ => escaped = false,
            }
        }
    }
    if !ended {
        for line in lines {
            if line.trim_start().starts_with("-----END") {
                break;
            }
            body.push_str(line.trim());
        }
    }
    body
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

/// Count severities into the summary; suppressed findings are counted
/// once, without detail.
fn summarize(items: &[CryptoItem], suppressed: u32) -> Summary {
    let mut summary = Summary {
        suppressed,
        ..Summary::default()
    };
    for item in items {
        match item.severity {
            Severity::Critical => summary.critical += 1,
            Severity::High => summary.high += 1,
            Severity::Medium => summary.medium += 1,
            Severity::Low => summary.low += 1,
            Severity::Info => summary.info += 1,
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
    use std::path::Path;

    use super::{
        decode, display_relative, is_comment, scan_single_file, scan_single_file_at, stable_id,
    };

    /// Walk-relative paths are normalized to forward slashes on
    /// every platform (the phase 7 Windows CI leg caught native
    /// backslashes reaching the reports, the SARIF URIs, the ids
    /// and breaking the .scancipher.toml exclusions): on Windows
    /// the walker hands out `a\b\c.py`, on Linux the backslash is
    /// an ordinary byte, and either way the surfaces must see
    /// `a/b/c.py`. The contract is pinned here, not only through
    /// the golden comparison of the Windows CI leg.
    #[test]
    fn relative_paths_use_forward_slashes_on_every_platform() {
        assert_eq!(display_relative(Path::new(r"a\b\c.py")), "a/b/c.py");
        assert_eq!(display_relative(Path::new("a/b/c.py")), "a/b/c.py");
        assert_eq!(display_relative(Path::new("weak.py")), "weak.py");
        assert_eq!(display_relative(Path::new("a\\b")), "a/b");
    }

    /// A unique scratch directory per test run.
    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "scancipher-scan-test-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A single file scans with the parent as root, one file scanned,
    /// and the same detection a repository scan would produce.
    #[test]
    fn single_file_scan_matches_the_engine() {
        let dir = scratch("single");
        let file = dir.join("weak.py");
        std::fs::write(&file, "import hashlib\nh = hashlib.md5(b\"x\")\n").unwrap();
        let report = scan_single_file(&file).expect("the file scans");
        assert_eq!(report.files_scanned, 1);
        assert_eq!(report.items.len(), 1, "the md5 call is detected");
        assert_eq!(
            report.target,
            crate::models::Target::Code {
                root: dir.display().to_string()
            }
        );
        assert!(
            report.items[0].id.contains("weak.py:"),
            "the item id carries the relative file"
        );
        // Two runs: same id, determinism holds for the single file.
        let again = scan_single_file(&file).expect("the file scans");
        assert_eq!(report.id, again.id, "the report id is deterministic");
    }

    /// A skipped file (unknown extension) counts as skipped, not clean.
    #[test]
    fn single_file_scan_counts_skips() {
        let dir = scratch("skip");
        let file = dir.join("blob.unknownext");
        std::fs::write(&file, "hashlib.md5(b\"x\")\n").unwrap();
        let report = scan_single_file(&file).expect("the file scans");
        assert_eq!(report.files_scanned, 0);
        assert_eq!(report.files_skipped, 1, "unknown extension is a skip");
        assert!(report.items.is_empty());
    }

    /// A directory is refused: the single-file scan is for files.
    #[test]
    fn single_file_scan_refuses_directories_and_missing_paths() {
        let dir = scratch("refuse");
        match scan_single_file(&dir) {
            Err(super::ScanError::NotAFile(_)) => {}
            other => panic!("a directory must be refused, got {other:?}"),
        }
        let missing = dir.join("missing.py");
        match scan_single_file(&missing) {
            Err(super::ScanError::PathDoesNotExist(_)) => {}
            other => panic!("a missing path must be refused, got {other:?}"),
        }
        let file = dir.join("weak.py");
        std::fs::write(&file, "import hashlib\nh = hashlib.md5(b\"x\")\n").unwrap();
        let elsewhere = scratch("elsewhere");
        match scan_single_file_at(&file, &elsewhere) {
            Err(super::ScanError::NotUnderRoot(_)) => {}
            other => panic!("a file outside the root must be refused, got {other:?}"),
        }
    }

    /// The MCP file scan is governed by the project root's
    /// `.scancipher.toml`, not by the file's own directory (phase 5
    /// review, finding I1): a project-level suppression applies to a
    /// file in a subdirectory.
    #[test]
    fn single_file_scan_follows_the_governing_root() {
        let dir = scratch("governed");
        std::fs::write(
            dir.join(".scancipher.toml"),
            "[[suppress]]\nrule = \"MD5-CALL\"\nuntil = \"2030-01-01\"\nreason = \"legacy module\"\n",
        )
        .unwrap();
        let deep = dir.join("src").join("deep");
        std::fs::create_dir_all(&deep).unwrap();
        let file = deep.join("weak.py");
        std::fs::write(&file, "import hashlib\nh = hashlib.md5(b\"x\")\n").unwrap();
        let report = scan_single_file_at(&file, &dir).expect("the file scans");
        assert_eq!(
            report.summary.suppressed, 1,
            "the project-level suppression applies to a subdirectory file"
        );
        assert!(report.items.is_empty());
        assert_eq!(report.files_scanned, 1);
        // Standalone (parent root): the same file reports its
        // finding, the parent directory governs and has no config.
        let standalone = scan_single_file(&file).expect("the file scans");
        assert_eq!(standalone.items.len(), 1);
        assert_eq!(standalone.summary.suppressed, 0);
    }

    /// An explicitly named file inside an excluded path is skipped
    /// and counted, the way the walk would have pruned it; a file
    /// outside the exclusion scans with its project-relative path.
    #[test]
    fn single_file_scan_skips_excluded_paths() {
        let dir = scratch("excluded");
        std::fs::write(
            dir.join(".scancipher.toml"),
            "[exclude]\npaths = [\"src/deep\"]\n",
        )
        .unwrap();
        let deep = dir.join("src").join("deep");
        std::fs::create_dir_all(&deep).unwrap();
        let excluded = deep.join("weak.py");
        std::fs::write(&excluded, "import hashlib\nh = hashlib.md5(b\"x\")\n").unwrap();
        let report = scan_single_file_at(&excluded, &dir).expect("the file scans");
        assert_eq!(report.files_skipped, 1, "an excluded file is skipped");
        assert_eq!(report.files_scanned, 0);
        assert!(report.items.is_empty());

        let kept = dir.join("src").join("kept.py");
        std::fs::write(&kept, "import hashlib\nh = hashlib.md5(b\"x\")\n").unwrap();
        let report = scan_single_file_at(&kept, &dir).expect("the file scans");
        assert_eq!(report.files_scanned, 1);
        assert!(
            report.items[0].id.contains("src/kept.py:"),
            "the item id carries the project-relative path"
        );
    }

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

    #[test]
    fn secret_ids_exclude_secret_bytes() {
        // Two different secrets on the same rule, file and context
        // must produce the same id: the digest never sees the bytes,
        // only the placeholder-redacted context and (kind, length).
        let a = stable_id(
            "SECRET-KEY-LITERAL",
            "app/a.py",
            "api_key = <secret>",
            0,
            Some(("symmetric-key", 43)),
            None,
        );
        let b = stable_id(
            "SECRET-KEY-LITERAL",
            "app/a.py",
            "api_key = <secret>",
            0,
            Some(("symmetric-key", 43)),
            None,
        );
        assert_eq!(a, b);
        // A different length produces a different id.
        let c = stable_id(
            "SECRET-KEY-LITERAL",
            "app/a.py",
            "api_key = <secret>",
            0,
            Some(("symmetric-key", 44)),
            None,
        );
        assert_ne!(a, c);
        // A different context around the secret produces a different
        // id: the placeholder is fixed, the line around it is hashed.
        let d = stable_id(
            "SECRET-KEY-LITERAL",
            "app/a.py",
            "db_password = <secret>",
            0,
            Some(("symmetric-key", 43)),
            None,
        );
        assert_ne!(a, d);
        // The occurrence index keeps identical lines distinct.
        let e = stable_id(
            "SECRET-KEY-LITERAL",
            "app/a.py",
            "api_key = <secret>",
            1,
            Some(("symmetric-key", 43)),
            None,
        );
        assert_ne!(a, e);
        // A salted fingerprint changes the id without exposing bytes,
        // and the id carries the full 24-hex HMAC verbatim: the
        // observable surface is 96 bits, as specification 8.1
        // promises, not a 12-hex shadow of it (review I3).
        let f = stable_id(
            "SECRET-KEY-LITERAL",
            "app/a.py",
            "api_key = <secret>",
            0,
            Some(("symmetric-key", 43)),
            Some("a1b2c3d4e5f6"),
        );
        assert_ne!(a, f);
        assert!(
            f.ends_with("a1b2c3d4e5f6"),
            "the salted id embeds the HMAC verbatim"
        );
        assert!(
            f.len() > a.len(),
            "the salted id is longer than the unsalted one"
        );
        // Non-secret ids stay content-hashed.
        let g = stable_id(
            "MD5-CALL",
            "app/a.py",
            "h = hashlib.md5(b\"x\")",
            0,
            None,
            None,
        );
        assert!(g.contains(':'));
    }

    /// The id is derived from the context, not the line number
    /// (specification 8.1): inserting lines above a finding keeps
    /// its id, so `--baseline` reports no phantom change.
    #[test]
    fn inserting_lines_above_a_finding_keeps_its_id() {
        let dir = scratch("insert");
        let file = dir.join("weak.py");
        std::fs::write(&file, "import hashlib\nh = hashlib.md5(b\"x\")\n").unwrap();
        let before = scan_single_file(&file).expect("the file scans");
        assert_eq!(before.items.len(), 1);

        // Two lines inserted above the finding.
        std::fs::write(
            &file,
            "import hashlib\n\n# inserted above the finding\nh = hashlib.md5(b\"x\")\n",
        )
        .unwrap();
        let after = scan_single_file(&file).expect("the file scans");
        assert_eq!(after.items.len(), 1);
        assert_eq!(
            before.items[0].id, after.items[0].id,
            "the id ignores the line number"
        );
        assert_eq!(before.id, after.id, "the report id follows the item ids");
        // The location still carries the real line number.
        assert!(
            matches!(
                &after.items[0].location,
                crate::models::Location::Code { line: 4, .. }
            ),
            "the location keeps the line number: {:?}",
            after.items[0].location
        );
    }

    /// Two identical lines are two findings: the occurrence index
    /// keeps their ids distinct while the context stays identical.
    #[test]
    fn identical_lines_get_distinct_ids() {
        let dir = scratch("duplicates");
        let file = dir.join("twice.py");
        std::fs::write(&file, "h = hashlib.md5(b\"x\")\nh = hashlib.md5(b\"x\")\n").unwrap();
        let report = scan_single_file(&file).expect("the file scans");
        assert_eq!(report.items.len(), 2, "both lines are findings");
        let first = &report.items[0];
        let second = &report.items[1];
        assert_eq!(first.rule_id, second.rule_id);
        assert_ne!(first.id, second.id, "duplicates stay distinct");
        // Both lines carry their own line number.
        assert!(matches!(
            &first.location,
            crate::models::Location::Code { line: 1, .. }
        ));
        assert!(matches!(
            &second.location,
            crate::models::Location::Code { line: 2, .. }
        ));
    }

    /// A secret id is unchanged when only the secret bytes change
    /// (unsalted): the matched span is replaced by a placeholder
    /// before hashing, so the digest never sees the bytes.
    #[test]
    fn secret_id_is_unchanged_when_only_the_secret_bytes_change() {
        let dir = scratch("rotation");
        let file = dir.join("hardcoded.py");
        std::fs::write(&file, "api_key = \"0f1e2d3c4b5a69788796a5b4c3d2e1f0\"\n").unwrap();
        let before = scan_single_file(&file).expect("the file scans");
        let finding = before
            .items
            .iter()
            .find(|i| i.rule_id == "SECRET-KEY-LITERAL")
            .expect("the secret literal is detected");

        // Same slot, same length, different bytes: same id.
        std::fs::write(&file, "api_key = \"ffeeddccbbaa99887766554433221100\"\n").unwrap();
        let after = scan_single_file(&file).expect("the file scans");
        let rotated = after
            .items
            .iter()
            .find(|i| i.rule_id == "SECRET-KEY-LITERAL")
            .expect("the rotated secret is detected");
        assert_eq!(
            finding.id, rotated.id,
            "the unsalted id never sees the secret bytes"
        );
    }
}
