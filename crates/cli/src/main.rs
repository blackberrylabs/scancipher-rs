//! The scancipher-rs binary: subcommands, target auto-detection,
//! output formats and the exit-code contract (specification 8.3).

mod mcp;
#[cfg(test)]
mod scratch;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use scancipher_core::models::{ScanReport, Severity};
use scancipher_core::rules;
use scancipher_core::scan::{ScanOptions, scan_repo};

/// Exit code 1: the detection threshold was reached.
const EXIT_THRESHOLD: u8 = 1;
/// Exit code 2: usage error (missing target, unknown rule).
const EXIT_USAGE_ERROR: u8 = 2;
/// Exit code 3: runtime error, distinct from usage.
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

    /// Output format: text, json, cbom (CycloneDX 1.6) or sarif (2.1.0)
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
    /// Audit the TLS configuration of a host
    ScanEndpoint {
        /// Host to audit
        host: String,
        /// Port to audit
        #[arg(long, default_value_t = 443)]
        port: u16,
    },
    /// MCP server over stdio for coding assistants
    Mcp,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Text,
    Json,
    Cbom,
    Sarif,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
enum FailSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl FailSeverity {
    fn as_severity(self) -> Severity {
        match self {
            FailSeverity::Info => Severity::Info,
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
        EXIT_THRESHOLD | EXIT_USAGE_ERROR | EXIT_RUNTIME_ERROR => ExitCode::from(code),
        _ => ExitCode::from(EXIT_RUNTIME_ERROR),
    }
}

fn run(cli: Cli) -> u8 {
    if let Some(rule_id) = cli.explain {
        return explain(&rule_id);
    }
    // A missing target is a usage error (exit 2), not a runtime error.
    if cli.command.is_none() && cli.target.is_none() {
        return usage_error("no target given: pass a path or a host, or use a subcommand");
    }
    // The endpoint audit: the subcommand, or a positional argument
    // that names a host. A positional target that exists on disk is
    // a code base, whatever it looks like; only a target that does
    // not exist and carries no path separator is a host.
    let endpoint = match (&cli.command, cli.target.as_deref()) {
        (Some(Command::ScanEndpoint { host, port }), _) => Some((host.clone(), *port)),
        (None, Some(target))
            if !Path::new(target).exists() && !target.contains('/') && !target.contains('\\') =>
        {
            Some((target.to_string(), 443))
        }
        _ => None,
    };
    let report = if let Some((host, port)) = endpoint {
        match scancipher_core::tls::audit::scan_endpoint(&host, port) {
            Ok(report) => report,
            Err(error) => {
                // A bare name may also be a mistyped relative path:
                // say both readings before failing. An address
                // literal resolved fine: it is not a mistyped path.
                if !host.contains('/')
                    && !host.contains('\\')
                    && host.parse::<std::net::IpAddr>().is_err()
                {
                    return refuse(&format!(
                        "{error} (if {host} was meant as a path, it does not exist)"
                    ));
                }
                return refuse(&error.to_string());
            }
        }
    } else {
        let root = match resolve_target(&cli) {
            Ok(path) => path,
            Err(message) => return refuse(&message),
        };
        let options = ScanOptions {
            jobs: cli.jobs,
            progress: None,
        };
        match scan_repo(&root, &options) {
            Ok(report) => report,
            Err(error) => return refuse(&error.to_string()),
        }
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

/// Resolve the code scan target from the subcommand or the
/// positional argument. Endpoint targets are handled before this.
fn resolve_target(cli: &Cli) -> Result<PathBuf, String> {
    match &cli.command {
        Some(Command::ScanRepo { path }) => validate_path(path),
        Some(Command::ScanEndpoint { .. }) => {
            Err("internal error: the endpoint audit is handled before resolution".into())
        }
        Some(Command::Mcp) => run_mcp_server(),
        None => match &cli.target {
            Some(target) => validate_path(Path::new(target)),
            None => Err("no target given: pass a path or a host, or use a subcommand".into()),
        },
    }
}

fn validate_path(path: &Path) -> Result<PathBuf, String> {
    if path.exists() {
        Ok(path.to_path_buf())
    } else {
        Err(format!("path does not exist: {}", path.display()))
    }
}

fn run_mcp_server() -> Result<PathBuf, String> {
    match mcp::serve() {
        Ok(()) => std::process::exit(0),
        Err(error) => Err(error.to_string()),
    }
}

fn refuse(message: &str) -> u8 {
    eprintln!("scancipher-rs: {message}");
    EXIT_RUNTIME_ERROR
}

fn usage_error(message: &str) -> u8 {
    eprintln!("scancipher-rs: {message}");
    EXIT_USAGE_ERROR
}

/// Print the rule card for --explain. Values print in the same form as
/// the JSON report (lowercase severity, kebab-case pqc), and no
/// reference is invented when the rule carries none.
fn explain(rule_id: &str) -> u8 {
    let rules = match rules::load_rules() {
        Ok(rules) => rules,
        Err(error) => return refuse(&error.to_string()),
    };
    let Some(rule) = rules.iter().find(|r| r.id == rule_id) else {
        // A TOK- id has no rule-table row: its card comes from the
        // token layer's table over the algorithm reference.
        return explain_token(rule_id);
    };
    // The effective severity follows the profile of the project the
    // command runs in, when a .scancipher.toml sits in the current
    // directory.
    let config = scancipher_core::config::ScanConfig::load(Path::new(".")).unwrap_or_default();
    println!("{}: {}", rule.id, rule.title);
    if config.profile.includes(&rule.profiles) {
        match config.profile.severity_override(rule) {
            Some(raised) => println!(
                "  category: {}, severity: {} (raised from {} by the {} profile), algorithm: {}, pqc: {}",
                rule.category,
                severity_str(raised),
                severity_str(rule.severity),
                config.profile.as_str(),
                rule.algorithm,
                pqc_str(rule.pqc),
            ),
            None => println!(
                "  category: {}, severity: {}, algorithm: {}, pqc: {}",
                rule.category,
                severity_str(rule.severity),
                rule.algorithm,
                pqc_str(rule.pqc),
            ),
        }
    } else {
        println!(
            "  category: {}, severity: {} (inactive under the {} profile), algorithm: {}, pqc: {}",
            rule.category,
            severity_str(rule.severity),
            config.profile.as_str(),
            rule.algorithm,
            pqc_str(rule.pqc),
        );
    }
    println!("  pattern: {}", rule.pattern);
    println!("  finding: {}", rule.recommendation);
    println!("  replace with: {}", rule.replacement);
    for variant in &rule.variants {
        println!(
            "  matching {}: {}, replace with: {}",
            variant.algorithm, variant.recommendation, variant.replacement
        );
    }
    if let Some(migration) = &rule.migration {
        println!("  NIST target: {migration}");
    }
    if let Some(cwe) = &rule.cwe {
        match rule.referential.as_deref() {
            Some(referential) => println!("  reference: {cwe} ({referential})"),
            None => println!("  reference: {cwe}"),
        }
    }
    for alternative in &rule.alternatives {
        println!(
            "  alternative: {} when {} ({})",
            alternative.algorithm, alternative.condition, alternative.cost
        );
    }
    0
}

/// Print the rule card of a token-layer entry (a `TOK-` id): the
/// fields the rule table's card prints, sourced from the algorithm
/// reference through the token table. The profile's severity raise
/// applies like it does to a rule-table card.
fn explain_token(rule_id: &str) -> u8 {
    let Some(card) = scancipher_core::token::TokenTable::shared().card_of(rule_id) else {
        return usage_error(&format!("unknown rule: {rule_id}"));
    };
    let config = scancipher_core::config::ScanConfig::load(Path::new(".")).unwrap_or_default();
    let effective = config
        .profile
        .severity_override_for(card.category, card.severity);
    println!("{}: {}", card.id, card.title);
    if effective > card.severity {
        println!(
            "  category: {}, severity: {} (raised from {} by the {} profile), algorithm: {}, pqc: {}",
            card.category,
            severity_str(effective),
            severity_str(card.severity),
            config.profile.as_str(),
            card.algorithm,
            pqc_str(card.pqc),
        );
    } else {
        println!(
            "  category: {}, severity: {}, algorithm: {}, pqc: {}",
            card.category,
            severity_str(card.severity),
            card.algorithm,
            pqc_str(card.pqc),
        );
    }
    println!("  finding: {}", card.recommendation);
    println!("  replace with: {}", card.replacement);
    if let Some(cwe) = card.cwe {
        match card.referential {
            Some(referential) => println!("  reference: {cwe} ({referential})"),
            None => println!("  reference: {cwe}"),
        }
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

/// Lowercase severity, matching the JSON form.
fn severity_str(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

/// Kebab-case pqc state, matching the JSON form.
fn pqc_str(pqc: scancipher_core::models::PqcState) -> &'static str {
    match pqc {
        scancipher_core::models::PqcState::PqcReady => "pqc-ready",
        scancipher_core::models::PqcState::PqcHybrid => "pqc-hybrid",
        scancipher_core::models::PqcState::PqcLegacyName => "pqc-legacy-name",
        scancipher_core::models::PqcState::Vulnerable => "vulnerable",
        scancipher_core::models::PqcState::Na => "n/a",
    }
}

/// Render the report for stdout or --output; None for no output.
fn render(cli: &Cli, report: &ScanReport) -> Option<String> {
    if cli.quiet {
        return Some(display::quiet_line(report));
    }
    Some(match cli.format {
        Format::Text => display::render_text(report),
        Format::Json => serde_json::to_string_pretty(report).expect("report serializes"),
        Format::Cbom => serde_json::to_string_pretty(&scancipher_core::export::to_cbom(report))
            .expect("CBOM serializes"),
        Format::Sarif => serde_json::to_string_pretty(&scancipher_core::export::to_sarif(report))
            .expect("SARIF serializes"),
    })
}

mod display;
