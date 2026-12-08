//! Terminal rendering of a report: per-severity counters, detections
//! sorted by severity then location, the quantum block, and
//! recommendations. Only the primary recommendation is shown; the
//! alternatives come from --explain and the full JSON.

use scancipher_core::models::{CryptoItem, Location, ScanReport, Severity};

/// The one-line --quiet summary.
pub fn quiet_line(report: &ScanReport) -> String {
    // Trailing newline: the shell prompt must not stick to the line.
    format!(
        "{} findings ({} critical, {} high, {} medium, {} low, {} info, {} suppressed) - quantum exposure: {}\n",
        report.summary.critical
            + report.summary.high
            + report.summary.medium
            + report.summary.low
            + report.summary.info,
        report.summary.critical,
        report.summary.high,
        report.summary.medium,
        report.summary.low,
        report.summary.info,
        report.summary.suppressed,
        exposure(report),
    )
}

/// The default text report. Counters come from the summary block, not
/// from recounting items: they stay correct once suppressions land.
pub fn render_text(report: &ScanReport) -> String {
    let summary = &report.summary;
    let total = summary.critical + summary.high + summary.medium + summary.low + summary.info;
    let mut out = String::new();
    out.push_str(&format!("scancipher-rs report for {}\n", target_of(report)));
    out.push_str(&format!(
        "Scanned {} files ({} skipped). {total} findings ({critical} critical, {high} high, {medium} medium, {low} low, {info} info, {suppressed} suppressed).\n\n",
        report.files_scanned,
        report.files_skipped,
        critical = summary.critical,
        high = summary.high,
        medium = summary.medium,
        low = summary.low,
        info = summary.info,
        suppressed = summary.suppressed,
    ));

    let mut sorted: Vec<&CryptoItem> = report.items.iter().collect();
    sorted.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| location_of(a).cmp(&location_of(b)))
    });
    for item in sorted {
        out.push_str(&format!(
            "[{}] {} - {}\n",
            severity_of(item),
            item.rule_id,
            item.title
        ));
        out.push_str(&format!(
            "  {}  algorithm: {}\n",
            location_of(item),
            item.algorithm
        ));
        if let Some(migration) = &item.migration {
            out.push_str(&format!("  NIST target: {migration}\n"));
        }
        out.push_str(&format!("  {}\n", item.recommendation));
    }

    out.push_str(&quantum_block(report));
    out
}

/// The quantum block: exposure, the at-risk flag, usage counts and
/// migration priorities (specification 8.3).
fn quantum_block(report: &ScanReport) -> String {
    let quantum = &report.quantum;
    format!(
        "\nQuantum exposure: {}{}\n  classical asymmetric usages: {} ({} long-lived, {} to clarify)\n  post-quantum-ready usages: {}\n  migration priorities: {} high, {} medium, {} low\n",
        exposure(report),
        if quantum.at_risk {
            " [at risk: breakable today]"
        } else {
            ""
        },
        quantum.classical_usages,
        quantum.long_lived_usages,
        quantum.migration_priorities.medium,
        quantum.pqc_ready_usages,
        quantum.migration_priorities.high,
        quantum.migration_priorities.medium,
        quantum.migration_priorities.low,
    )
}

fn severity_of(item: &CryptoItem) -> &'static str {
    match item.severity {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

fn location_of(item: &CryptoItem) -> String {
    match &item.location {
        Location::Code { file, line, column } => format!("{file}:{line}:{column}"),
        Location::Network { host, port } => format!("{host}:{port}"),
    }
}

fn target_of(report: &ScanReport) -> String {
    match &report.target {
        scancipher_core::models::Target::Code { root } => root.clone(),
        scancipher_core::models::Target::Network { host, port } => format!("{host}:{port}"),
    }
}

fn exposure(report: &ScanReport) -> &'static str {
    match report.quantum.exposure {
        scancipher_core::models::QuantumExposure::None => "none",
        scancipher_core::models::QuantumExposure::LegacyOnly => "legacy-only",
        scancipher_core::models::QuantumExposure::LongLived => "long-lived",
        scancipher_core::models::QuantumExposure::AtRisk => "at-risk",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scancipher_core::models::{
        CryptoItem, Evidence, Location, Origin, PqcState, Quantum, QuantumExposure, Scanner,
        Summary, Target,
    };

    /// The text report never prints evidence: a secret finding (the
    /// sink layer's hardcoded secrets included, whose evidence is
    /// the redacted pair) and a pattern finding whose excerpt quotes
    /// the line both render without their material - the reader
    /// opens the file at the location the report names.
    #[test]
    fn the_text_report_never_prints_evidence() {
        let item = |rule: &str, evidence| CryptoItem {
            id: "id".to_string(),
            rule_id: rule.to_string(),
            title: "Hardcoded cryptographic material: key".to_string(),
            severity: Severity::Critical,
            category: "hardcoded-secret".to_string(),
            algorithm: "Symmetric key".to_string(),
            pqc: PqcState::Na,
            origin: Origin::FirstParty,
            location: Location::Code {
                file: "app.js".to_string(),
                line: 3,
                column: 30,
            },
            recommendation: "Move it to a secret manager.".to_string(),
            cwe: Some("CWE-798".to_string()),
            referential: Some("NIST".to_string()),
            evidence,
            migration: None,
            data_lifetime: None,
            migration_priority: None,
            breakable_today: false,
            alternatives: Vec::new(),
            reference: None,
        };
        let report = ScanReport {
            schema_version: 1,
            id: "id".to_string(),
            timestamp: "2026-12-07T00:00:00Z".to_string(),
            target: Target::Code {
                root: ".".to_string(),
            },
            scanner: Scanner {
                version: "0".to_string(),
                rules_version: "0".to_string(),
                reference_version: "0".to_string(),
            },
            files_scanned: 1,
            files_skipped: 0,
            items: vec![
                item(
                    "SINK-KEY-HARDCODED-SECRET",
                    Some(Evidence::Secret {
                        kind: "hardcoded-key".to_string(),
                        length: 16,
                    }),
                ),
                item(
                    "SOME-RULE",
                    Some(Evidence::Pattern {
                        excerpt: "createHmac(\"sha256\", \"Zq9!vT2#pL8@mN4$\")".to_string(),
                    }),
                ),
            ],
            summary: Summary {
                critical: 2,
                ..Summary::default()
            },
            quantum: Quantum {
                exposure: QuantumExposure::None,
                at_risk: false,
                classical_usages: 0,
                long_lived_usages: 0,
                pqc_ready_usages: 0,
                migration_priorities: Default::default(),
            },
        };
        let text = render_text(&report);
        assert!(text.contains("SINK-KEY-HARDCODED-SECRET"));
        assert!(
            !text.contains("Zq9!vT2#pL8@mN4$"),
            "the text report never quotes the material"
        );
        assert!(
            !text.contains("hardcoded-key"),
            "the text report never prints the evidence kind"
        );
    }
}
