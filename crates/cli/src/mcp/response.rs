//! MCP response model (specification 9): capped, redacted, and
//! explicit about both.
//!
//! Redaction rules, applied before anything leaves the server:
//! - a secret keeps only its type and length, the form the engine
//!   already produces (specification 4, confidential);
//! - a plain algorithm pattern loses its excerpt entirely: whatever
//!   enters an AI assistant's context leaves the machine, so no
//!   source line travels over MCP. The location is enough to open
//!   the file.
//!
//! Caps: `summary` returns the first
//! [`SUMMARY_LIMIT`] findings, `full` the first
//! [`FULL_LIMIT`], both with an explicit `truncated` field and the
//! honest `total_findings` count.

use serde::{Deserialize, Serialize};

use scancipher_core::models::{
    Alternative, CryptoItem, DataLifetime, Evidence, Location, MigrationPriority, Origin, PqcState,
    Quantum, Scanner, Severity, Summary, Target,
};

/// Findings returned in `summary` format.
pub const SUMMARY_LIMIT: usize = 20;
/// Findings returned in `full` format.
pub const FULL_LIMIT: usize = 100;

/// Output format of `crypto_scan`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum ScanFormat {
    /// Counters, quantum block and the first 20 findings.
    #[default]
    Summary,
    /// Counters, quantum block and up to 100 findings.
    Full,
}

/// Redacted evidence of a finding. Only the secret form survives
/// redaction, and only its type and length; a plain pattern carries
/// no evidence over MCP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum McpEvidence {
    /// A hardcoded secret: type and length only. Never the value,
    /// never an excerpt, never a fingerprint.
    Secret {
        #[serde(rename = "type")]
        kind: String,
        length: u32,
    },
}

/// One redacted finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpFinding {
    pub id: String,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub category: String,
    pub algorithm: String,
    pub pqc: PqcState,
    pub origin: Origin,
    pub location: Location,
    pub recommendation: String,
    pub cwe: Option<String>,
    pub referential: Option<String>,
    pub migration: Option<String>,
    pub data_lifetime: Option<DataLifetime>,
    pub migration_priority: Option<MigrationPriority>,
    pub breakable_today: bool,
    /// Redacted: `None` for a plain pattern, type and length for a
    /// secret. A code excerpt never leaves the machine over MCP.
    pub evidence: Option<McpEvidence>,
    /// Conditional alternatives of the primary recommendation.
    pub alternatives: Vec<Alternative>,
}

impl McpFinding {
    /// Build the redacted form of an engine finding.
    pub fn from_item(item: &CryptoItem) -> Self {
        let evidence = match &item.evidence {
            Some(Evidence::Secret { kind, length }) => Some(McpEvidence::Secret {
                kind: kind.clone(),
                length: *length,
            }),
            // A pattern excerpt is source code: redacted, not sent.
            Some(Evidence::Pattern { .. }) | None => None,
        };
        McpFinding {
            id: item.id.clone(),
            rule_id: item.rule_id.clone(),
            title: item.title.clone(),
            severity: item.severity,
            category: item.category.clone(),
            algorithm: item.algorithm.clone(),
            pqc: item.pqc,
            origin: item.origin,
            location: item.location.clone(),
            recommendation: item.recommendation.clone(),
            cwe: item.cwe.clone(),
            referential: item.referential.clone(),
            migration: item.migration.clone(),
            data_lifetime: item.data_lifetime,
            migration_priority: item.migration_priority,
            breakable_today: item.breakable_today,
            evidence,
            alternatives: item.alternatives.clone(),
        }
    }
}

/// Response of `crypto_scan`: the report's counters and quantum
/// block, capped findings, and the notes that explain the shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpScanReport {
    pub id: String,
    pub timestamp: String,
    pub target: Target,
    pub scanner: Scanner,
    pub files_scanned: u32,
    pub files_skipped: u32,
    pub summary: Summary,
    pub quantum: Quantum,
    /// Every finding the scan produced, before the cap.
    pub total_findings: u32,
    /// Findings actually returned, after the cap.
    pub returned_findings: u32,
    /// True when `total_findings` exceeds `returned_findings`.
    pub truncated: bool,
    pub findings: Vec<McpFinding>,
    /// Why the response is shaped this way.
    pub notes: Vec<String>,
}

impl McpScanReport {
    /// Build the capped, redacted response from an engine report.
    pub fn from_report(report: &scancipher_core::models::ScanReport, format: ScanFormat) -> Self {
        let limit = match format {
            ScanFormat::Summary => SUMMARY_LIMIT,
            ScanFormat::Full => FULL_LIMIT,
        };
        let total = report.items.len() as u32;
        let findings: Vec<McpFinding> = report
            .items
            .iter()
            .take(limit)
            .map(McpFinding::from_item)
            .collect();
        let returned = findings.len() as u32;
        McpScanReport {
            id: report.id.clone(),
            timestamp: report.timestamp.clone(),
            target: report.target.clone(),
            scanner: report.scanner.clone(),
            files_scanned: report.files_scanned,
            files_skipped: report.files_skipped,
            summary: report.summary.clone(),
            quantum: report.quantum.clone(),
            total_findings: total,
            returned_findings: returned,
            truncated: total > returned,
            findings,
            notes: redaction_notes(),
        }
    }
}

/// Response of `crypto_export_cbom`: a path and a summary, never
/// the CBOM inline (specification 9: it saturates the assistant's
/// context).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpCbomExport {
    pub target: Target,
    /// Absolute path of the written CBOM file.
    pub cbom_path: String,
    /// Cryptographic asset and library components in the CBOM.
    pub components: u32,
    pub total_findings: u32,
    pub summary: Summary,
    pub quantum: Quantum,
    /// Human-readable summary, the same the CLI prints.
    pub message: String,
}

impl McpCbomExport {
    /// Build the export response from the report, the written path
    /// and the CBOM value (for the component count only).
    pub fn from_report(
        report: &scancipher_core::models::ScanReport,
        cbom_path: &std::path::Path,
        cbom: &serde_json::Value,
    ) -> Self {
        let components = cbom
            .get("components")
            .and_then(|c| c.as_array())
            .map(|c| c.len() as u32)
            .unwrap_or(0);
        McpCbomExport {
            target: report.target.clone(),
            cbom_path: cbom_path.display().to_string(),
            components,
            total_findings: report.items.len() as u32,
            summary: report.summary.clone(),
            quantum: report.quantum.clone(),
            message: format!(
                "CBOM written to {} ({} components, {} findings).",
                cbom_path.display(),
                components,
                report.items.len()
            ),
        }
    }
}

/// Notes attached to every scan response: the redaction and cap
/// policy is visible to the assistant, not hidden.
fn redaction_notes() -> Vec<String> {
    vec![
        "evidence is redacted over MCP: code excerpts are not returned; open the file at the finding location for context".to_string(),
        "secret values never leave the machine: a secret finding carries only its type and length".to_string(),
        format!("findings are capped: {SUMMARY_LIMIT} in summary format, {FULL_LIMIT} in full format; total_findings is the honest count"),
    ]
}

#[cfg(test)]
mod tests {
    use super::{FULL_LIMIT, McpEvidence, McpFinding, McpScanReport, SUMMARY_LIMIT, ScanFormat};
    use scancipher_core::models::{
        CryptoItem, Evidence, Location, PqcState, Quantum, QuantumExposure, ScanReport, Scanner,
        Severity, Summary, Target,
    };

    /// A minimal report with `count` findings, half of them
    /// secrets.
    fn report_with(count: usize) -> ScanReport {
        let mut items = Vec::new();
        for index in 0..count {
            let secret = index % 2 == 0;
            items.push(CryptoItem {
                id: format!("id-{index}"),
                rule_id: "TEST-RULE".to_string(),
                title: "test finding".to_string(),
                severity: Severity::High,
                category: "broken-algorithm".to_string(),
                algorithm: "MD5".to_string(),
                pqc: PqcState::Na,
                origin: scancipher_core::models::Origin::FirstParty,
                location: Location::Code {
                    file: format!("a{index}.py"),
                    line: 1,
                    column: 1,
                },
                recommendation: "use SHA-256".to_string(),
                cwe: None,
                referential: None,
                evidence: Some(if secret {
                    Evidence::Secret {
                        kind: "symmetric-key".to_string(),
                        length: 43,
                    }
                } else {
                    Evidence::Pattern {
                        excerpt: "h = hashlib.md5(b\"x\")".to_string(),
                    }
                }),
                migration: None,
                data_lifetime: None,
                migration_priority: None,
                breakable_today: false,
                alternatives: Vec::new(),
                reference: None,
            });
        }
        ScanReport {
            schema_version: 1,
            id: "urn:uuid:test".to_string(),
            timestamp: "2026-12-07T00:00:00Z".to_string(),
            target: Target::Code {
                root: "/project".to_string(),
            },
            scanner: Scanner {
                version: "0.1.0".to_string(),
                rules_version: "2026-12".to_string(),
                reference_version: "2026-12".to_string(),
            },
            files_scanned: 1,
            files_skipped: 0,
            items,
            summary: Summary::default(),
            quantum: Quantum {
                exposure: QuantumExposure::None,
                at_risk: false,
                classical_usages: 0,
                long_lived_usages: 0,
                pqc_ready_usages: 0,
                migration_priorities: Default::default(),
            },
        }
    }

    #[test]
    fn summary_caps_at_twenty_with_truncated_flag() {
        let report = report_with(50);
        let response = McpScanReport::from_report(&report, ScanFormat::Summary);
        assert_eq!(response.returned_findings as usize, SUMMARY_LIMIT);
        assert_eq!(response.total_findings, 50);
        assert!(response.truncated);
    }

    #[test]
    fn full_caps_at_one_hundred_with_truncated_flag() {
        let report = report_with(150);
        let response = McpScanReport::from_report(&report, ScanFormat::Full);
        assert_eq!(response.returned_findings as usize, FULL_LIMIT);
        assert!(response.truncated);
        // Below the cap: no truncation.
        let small = McpScanReport::from_report(&report_with(10), ScanFormat::Full);
        assert_eq!(small.returned_findings, 10);
        assert!(!small.truncated);
    }

    #[test]
    fn evidence_is_redacted_in_both_formats() {
        for format in [ScanFormat::Summary, ScanFormat::Full] {
            let response = McpScanReport::from_report(&report_with(2), format);
            let secret = response
                .findings
                .iter()
                .find(|f| matches!(f.evidence, Some(McpEvidence::Secret { .. })))
                .expect("the secret keeps its redacted evidence");
            assert_eq!(
                secret.evidence,
                Some(McpEvidence::Secret {
                    kind: "symmetric-key".to_string(),
                    length: 43
                })
            );
            let pattern = response
                .findings
                .iter()
                .find(|f| f.id == "id-1")
                .expect("the pattern finding is returned");
            assert!(
                pattern.evidence.is_none(),
                "a pattern excerpt never leaves over MCP"
            );
        }
    }

    /// The serialized response carries no excerpt and no secret
    /// bytes: the guarantee is on the wire, not just in the types.
    #[test]
    fn serialized_response_carries_no_excerpt() {
        let report = report_with(4);
        let response = McpScanReport::from_report(&report, ScanFormat::Full);
        let wire = serde_json::to_string(&response).expect("the response serializes");
        assert!(!wire.contains("md5"), "no excerpt on the wire");
        assert!(
            wire.contains("symmetric-key"),
            "the redacted secret evidence stays"
        );
    }

    #[test]
    fn mcp_finding_keeps_the_migration_fields() {
        let item = CryptoItem {
            id: "id".to_string(),
            rule_id: "R".to_string(),
            title: "t".to_string(),
            severity: Severity::Info,
            category: "quantum-risk".to_string(),
            algorithm: "RSA".to_string(),
            pqc: PqcState::Vulnerable,
            origin: scancipher_core::models::Origin::FirstParty,
            location: Location::Code {
                file: "a.py".to_string(),
                line: 2,
                column: 3,
            },
            recommendation: "r".to_string(),
            cwe: None,
            referential: None,
            evidence: None,
            migration: Some("ML-DSA-65".to_string()),
            data_lifetime: Some(scancipher_core::models::DataLifetime::Long),
            migration_priority: Some(scancipher_core::models::MigrationPriority::High),
            breakable_today: false,
            alternatives: Vec::new(),
            reference: None,
        };
        let finding = McpFinding::from_item(&item);
        assert_eq!(finding.migration.as_deref(), Some("ML-DSA-65"));
        assert_eq!(
            finding.migration_priority,
            Some(scancipher_core::models::MigrationPriority::High)
        );
    }
}
