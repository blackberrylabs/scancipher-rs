//! Data models of the scan report.
//!
//! Conventions from the specification, section 8.1:
//! - severity measures classical risk, quantum exposure measures
//!   post-quantum risk, and the two scales stay separate;
//! - `evidence` never carries the value of a secret, only its type
//!   and length;
//! - every rule carries one primary recommendation and up to two
//!   conditional alternatives with their cost.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Severity of a detection: the classical risk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Post-quantum state of a detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PqcState {
    /// Standardized NIST algorithm detected (ML-KEM, ML-DSA, SLH-DSA).
    PqcReady,
    /// Classical and post-quantum combination (e.g. X25519MLKEM768).
    PqcHybrid,
    /// Round-3 name still present in real code (kyber, dilithium, falcon, sphincs, liboqs).
    PqcLegacyName,
    /// Classical asymmetric: breakable by a quantum adversary.
    Vulnerable,
    /// Symmetric or hash: no quantum exposure of its own.
    #[serde(rename = "n/a")]
    Na,
}

/// Origin of a detection: code written in the project or a dependency library.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Origin {
    FirstParty,
    Dependency,
}

/// Lifetime of the data protected by an asymmetric usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DataLifetime {
    Short,
    Long,
    Unknown,
}

/// Migration priority, derived from the data lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MigrationPriority {
    High,
    Medium,
    Low,
}

/// Quantum exposure of the target, distinct from severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QuantumExposure {
    /// No classical asymmetric detected.
    None,
    /// Classical asymmetric limited to short-lived data.
    LegacyOnly,
    /// Classical asymmetric protecting long-lived data.
    LongLived,
    /// Asymmetric breakable today in the classical sense: migrate immediately.
    AtRisk,
}

/// Location of a detection.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Location {
    Code {
        /// Path relative to the scanned root.
        file: String,
        line: u32,
        column: u32,
    },
    Network {
        host: String,
        port: u16,
    },
}

/// Evidence of a detection, written per category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Evidence {
    /// For a secret: type, length, position. Never the value, never a fingerprint.
    Secret {
        #[serde(rename = "type")]
        kind: String,
        length: u32,
    },
    /// For a plain algorithm pattern: a short code excerpt.
    Pattern { excerpt: String },
}

/// Conditional alternative to the primary recommendation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alternative {
    pub algorithm: String,
    /// Usage condition that makes this alternative relevant.
    pub condition: String,
    /// Assumed cost (size, speed, certification requirement).
    pub cost: String,
}

/// Counts per migration priority.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MigrationPriorities {
    pub high: u32,
    pub medium: u32,
    pub low: u32,
}

/// Quantum block of the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quantum {
    pub exposure: QuantumExposure,
    /// True as soon as an asymmetric breakable today is present: overrides everything.
    pub at_risk: bool,
    pub classical_usages: u32,
    pub long_lived_usages: u32,
    pub pqc_ready_usages: u32,
    #[serde(default)]
    pub migration_priorities: MigrationPriorities,
}

/// Scan target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Target {
    Code {
        /// Absolute scan root; detection paths are relative to it.
        root: String,
    },
    Network {
        host: String,
        port: u16,
    },
}

/// Per-severity summary of the report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Summary {
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub info: u32,
    /// Detections muted by configuration; counted, never detailed.
    pub suppressed: u32,
}

/// Scanner, rules and algorithm reference versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scanner {
    pub version: String,
    pub rules_version: String,
    /// Version of the algorithm reference the scanner embeds. Empty
    /// when reading a report written before the field existed, so an
    /// older baseline still loads.
    #[serde(default)]
    pub reference_version: String,
}

/// Reference-table facts of the algorithm a token finding names
/// (crates/core/data/algorithms.toml): the row's lifecycle state,
/// its quantum assessment and its end-of-life dates keyed by the
/// source that states them. Carried by token findings so the JSON
/// report and the CBOM and SARIF exports state what the reference
/// says, not only what the engine detected. Rule findings and the
/// semantic facts without a row carry none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlgorithmReference {
    /// The row's lifecycle state: recommended, acceptable, legacy,
    /// deprecated, disallowed, broken.
    pub state: String,
    /// The row's quantum assessment: vulnerable, weakened,
    /// resistant, n/a.
    pub quantum: String,
    /// End-of-life notes keyed by the source that states them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_of_life: Option<BTreeMap<String, String>>,
}

/// One individual detection, located and assigned a severity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoItem {
    /// Stable identifier: rule, relative path, hash of the normalized
    /// context (secret bytes excluded).
    pub id: String,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub category: String,
    pub algorithm: String,
    pub pqc: PqcState,
    pub origin: Origin,
    pub location: Location,
    /// Primary recommendation, actionable.
    pub recommendation: String,
    pub cwe: Option<String>,
    /// Compliance framework (NIST, RGS, CNSA 2.0) when it applies.
    pub referential: Option<String>,
    #[serde(default)]
    pub evidence: Option<Evidence>,
    /// NIST target for classical asymmetric cryptography.
    #[serde(default)]
    pub migration: Option<String>,
    #[serde(default)]
    pub data_lifetime: Option<DataLifetime>,
    #[serde(default)]
    pub migration_priority: Option<MigrationPriority>,
    /// True when the rule flags material breakable today in the
    /// classical sense (short keys, weak curves): drives the quantum
    /// block's at-risk flag. Typed, never derived from the category
    /// string.
    #[serde(default)]
    pub breakable_today: bool,
    #[serde(default)]
    pub alternatives: Vec<Alternative>,
    /// Reference-table facts of the algorithm (see
    /// [`AlgorithmReference`]); present only on token findings that
    /// name a reference row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<AlgorithmReference>,
}

/// Complete scan report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: u32,
    /// UUID version 5 over a defined subset, excluding the timestamp
    /// and secret bytes (filled in from phase 2).
    pub id: String,
    /// RFC 3339 timestamp in UTC.
    pub timestamp: String,
    pub target: Target,
    pub scanner: Scanner,
    pub files_scanned: u32,
    /// Files the engine could not or chose not to scan: unknown
    /// extension, unreadable, oversized, binary. Counted so that
    /// "clean" stays distinguishable from "not scanned".
    #[serde(default)]
    pub files_skipped: u32,
    #[serde(default)]
    pub items: Vec<CryptoItem>,
    #[serde(default)]
    pub summary: Summary,
    pub quantum: Quantum,
}
