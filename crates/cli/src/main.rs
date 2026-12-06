//! The scancipher-rs binary: subcommands, target auto-detection,
//! output formats and the exit-code contract (specification 8.3).

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use scancipher_core::models::{ScanReport, Severity};
use scancipher_core::rules;
use scancipher_core::scan::{ScanOptions, scan_repo};

/// Exit code 1: the detection threshold was reached.
const EXIT_THRESHOLD: u8 = 1;
/// Exit code 3: runtime error, distinct from usage (2, owned by clap).
const EXIT_RUNTIME_ERROR: u8 = 3;

#[derive(Parser)]
#[command(
    name = "scancipher-rs",
    version,
    about = "Cryptographic inventory and post-quantum compliance scanner"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    /// Path or host to scan, auto-detected when no subcommand is given
    #[arg(value_name = "TARGET")]
    target: Option<String>,

    /// Output format (cbom and sarif arrive in phase 3)
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,

    /// Write the report to a file instead of stdout
    #[arg(long, value_name = "FILE")]
    output: Option<PathBuf>,

    /// One-line summary
    #[arg(long)]
    quiet: bool,

    /// Show one rule: pattern, severity, remedy, alternatives
    #[arg(long, value_name = "RULE_ID")]
    explain: Option<String>,

    /// Reference report: only new detections trigger the threshold
    #[arg(long, value_name = "REPORT")]
    baseline: Option<PathBuf>,

    /// Severity that fails the run
    #[arg(long, value_enum, default_value_t = FailSeverity::High)]
    fail_severity: FailSeverity,

    /// Number of walker threads
    #[arg(long, default_value_t = 0)]
    jobs: usize,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a code base and produce the report
    ScanRepo {
        /// Root of the repository or directory to scan
        path: PathBuf,
    },
    /// Audit the TLS configuration of a host (phase 4)
    ScanEndpoint {
        /// Host to audit
        host: String,
        /// Port to audit
        #[arg(long, default_value_t = 443)]
        port: u16,
    },
    /// MCP server over stdio for coding assistants (phase 5)
    Mcp,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Text,
    Json,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
enum FailSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl FailSeverity {
    fn as_severity(self) -> Severity {
        match self {
            FailSeverity::Low => Severity::Low,
            FailSeverity::Medium => Severity::Medium,
            FailSeverity::High => Severity::High,
            FailSeverity::Critical => Severity::Critical,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let code = run(cli);
    match code {
        0 => ExitCode::SUCCESS,
        EXIT_THRESHOLD => ExitCode::from(EXIT_THRESHOLD),
        _ => ExitCode::from(EXIT_RUNTIME_ERROR),
    }
}

fn run(cli: Cli) -> u8 {
    if let Some(rule_id) = cli.explain {
        return explain(&rule_id);
    }
    let root = match resolve_target(&cli) {
        Ok(Some(path)) => path,
        Ok(None) => return refuse("the TLS audit arrives in phase 4"),
        Err(message) => return refuse(&message),
    };

    let options = ScanOptions { jobs: cli.jobs };
    let report = match scan_repo(&root, &options) {
        Ok(report) => report,
        Err(error) => return refuse(&error.to_string()),
    };

    let new_ids = match cli.baseline.as_deref() {
        None => None,
        Some(baseline_path) => match load_baseline(baseline_path) {
            Ok(ids) => Some(ids),
            Err(message) => return refuse(&message),
        },
    };

    if let Some(text) = render(&cli, &report) {
        match &cli.output {
            Some(path) => {
                if let Err(error) = std::fs::write(path, &text) {
                    return refuse(&format!("failed to write {}: {error}", path.display()));
                }
            }
            None => print!("{text}"),
        }
    }

    threshold_reached(&report, cli.fail_severity.as_severity(), new_ids.as_ref())
}

/// Resolve the scan target from the subcommand or the positional
/// argument: an existing path is a code base, anything else is treated
/// as a host (and refused until phase 4).
fn resolve_target(cli: &Cli) -> Result<Option<PathBuf>, String> {
    let path = match &cli.command {
        Some(Command::ScanRepo { path }) => return validate_path(path),
        Some(Command::ScanEndpoint { .. }) => return Ok(None),
        Some(Command::Mcp) => return run_mcp_server(),
        None => match &cli.target {
            Some(target) => Path::new(target).to_path_buf(),
            None => {
                return Err("no target given: pass a path or a host, or use a subcommand".into());
            }
        },
    };
    if path.exists() {
        Ok(Some(path))
    } else if looks_like_host(&path) {
        Ok(None)
    } else {
        Err(format!("path does not exist: {}", path.display()))
    }
}

fn validate_path(path: &Path) -> Result<Option<PathBuf>, String> {
    if path.exists() {
        Ok(Some(path.to_path_buf()))
    } else {
        Err(format!("path does not exist: {}", path.display()))
    }
}

/// A host looks like a dotted name, not a file path.
fn looks_like_host(path: &Path) -> bool {
    path.to_str()
        .is_some_and(|s| !s.contains('/') && !s.contains('\\') && s.split('.').count() >= 2)
}

fn run_mcp_server() -> Result<Option<PathBuf>, String> {
    match scancipher_mcp::serve() {
        Ok(()) => std::process::exit(0),
        Err(error) => Err(error.to_string()),
    }
}

fn refuse(message: &str) -> u8 {
    eprintln!("scancipher-rs: {message}");
    EXIT_RUNTIME_ERROR
}

/// Print the rule card for --explain.
fn explain(rule_id: &str) -> u8 {
    let rules = match rules::load_rules() {
        Ok(rules) => rules,
        Err(error) => return refuse(&error.to_string()),
    };
    let Some(rule) = rules.iter().find(|r| r.id == rule_id) else {
        return refuse(&format!("unknown rule: {rule_id}"));
    };
    println!("{}: {}", rule.id, rule.title);
    println!(
        "  category: {}, severity: {:?}, algorithm: {}, pqc: {:?}",
        rule.category, rule.severity, rule.algorithm, rule.pqc
    );
    println!("  pattern: {}", rule.pattern);
    println!("  finding: {}", rule.recommendation);
    println!("  replace with: {}", rule.replacement);
    if let Some(migration) = &rule.migration {
        println!("  NIST target: {migration}");
    }
    if let Some(cwe) = &rule.cwe {
        println!(
            "  reference: {cwe} ({})",
            rule.referential.as_deref().unwrap_or("NIST")
        );
    }
    for alternative in &rule.alternatives {
        println!(
            "  alternative: {} when {} ({})",
            alternative.algorithm, alternative.condition, alternative.cost
        );
    }
    0
}

/// Load a baseline report and return its item ids.
fn load_baseline(path: &Path) -> Result<std::collections::HashSet<String>, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read baseline {}: {e}", path.display()))?;
    let report: ScanReport =
        serde_json::from_str(&raw).map_err(|e| format!("baseline is not a valid report: {e}"))?;
    if report.schema_version != scancipher_core::SCHEMA_VERSION {
        return Err(format!(
            "baseline schema version {} does not match the current version {}",
            report.schema_version,
            scancipher_core::SCHEMA_VERSION
        ));
    }
    Ok(report.items.iter().map(|i| i.id.clone()).collect())
}

/// True when a detection reaches the threshold. With a baseline, only
/// detections absent from the reference report count (spec 8.3).
fn threshold_reached(
    report: &ScanReport,
    threshold: Severity,
    baseline_ids: Option<&std::collections::HashSet<String>>,
) -> u8 {
    let reached = report.items.iter().any(|item| {
        if item.severity < threshold {
            return false;
        }
        match baseline_ids {
            None => true,
            Some(ids) => !ids.contains(&item.id),
        }
    });
    if reached { EXIT_THRESHOLD } else { 0 }
}

/// Render the report for stdout or --output; None for no output.
fn render(cli: &Cli, report: &ScanReport) -> Option<String> {
    if cli.quiet {
        return Some(display::quiet_line(report));
    }
    Some(match cli.format {
        Format::Text => display::render_text(report),
        Format::Json => serde_json::to_string_pretty(report).expect("report serializes"),
    })
}

mod display;
