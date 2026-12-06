//! Terminal rendering of a report: per-severity counters, detections
//! sorted by severity then location, the quantum block, and
//! recommendations. Only the primary recommendation is shown; the
//! alternatives come from --explain and the full JSON.

use scancipher_core::models::{CryptoItem, Location, ScanReport, Severity};

/// The one-line --quiet summary.
pub fn quiet_line(report: &ScanReport) -> String {
    format!(
        "{} findings ({} critical, {} high, {} medium, {} low, {} info) - quantum exposure: {}",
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
        exposure(report),
    )
}

/// The default text report.
pub fn render_text(report: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("scancipher-rs report for {}\n", target_of(report)));
    out.push_str(&format!(
        "Scanned {} files. {} findings ({} critical, {} high, {} medium, {} low, {} info).\n\n",
        report.files_scanned,
        count(&report.items, Severity::Critical)
            + count(&report.items, Severity::High)
            + count(&report.items, Severity::Medium)
            + count(&report.items, Severity::Low)
            + count(&report.items, Severity::Info),
        count(&report.items, Severity::Critical),
        count(&report.items, Severity::High),
        count(&report.items, Severity::Medium),
        count(&report.items, Severity::Low),
        count(&report.items, Severity::Info),
    ));

    let mut sorted: Vec<&CryptoItem> = report.items.iter().collect();
    sorted.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| location_of(a).cmp(&location_of(b)))
    });
    for item in sorted {
        out.push_str(&format!(
            "[{:?}] {} - {}\n",
            item.severity, item.rule_id, item.title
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

    out.push_str(&format!(
        "\nQuantum exposure: {} ({} classical asymmetric usages, {} to clarify)\n",
        exposure(report),
        report.quantum.classical_usages,
        report.quantum.migration_priorities.medium,
    ));
    out
}

fn count(items: &[CryptoItem], severity: Severity) -> u32 {
    items.iter().filter(|i| i.severity == severity).count() as u32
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

fn exposure(report: &ScanReport) -> String {
    let exposure = format!("{:?}", report.quantum.exposure);
    exposure.to_lowercase()
}
