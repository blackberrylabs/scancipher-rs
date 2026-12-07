//! Direct table tests of the quantum block: exposure precedence, the
//! at-risk flag (typed, not derived from a category string), usage
//! counters and the lifetime-to-priority mapping. The labeled corpus
//! only exercises the at-risk branch; these cover the rest.

use scancipher_core::models::{
    CryptoItem, DataLifetime, Location, Origin, PqcState, QuantumExposure,
};
use scancipher_core::quantum::from_items;

/// A minimal classical-asymmetric item.
fn item(pqc: PqcState, lifetime: Option<DataLifetime>, breakable_today: bool) -> CryptoItem {
    CryptoItem {
        id: format!("synthetic-{pqc:?}-{lifetime:?}-{breakable_today}"),
        rule_id: "SYNTHETIC".to_string(),
        title: "synthetic".to_string(),
        severity: scancipher_core::models::Severity::Info,
        category: "synthetic".to_string(),
        algorithm: "synthetic".to_string(),
        pqc,
        origin: Origin::FirstParty,
        location: Location::Code {
            file: "synthetic.rs".to_string(),
            line: 1,
            column: 1,
        },
        recommendation: String::new(),
        cwe: None,
        referential: None,
        evidence: None,
        migration: None,
        data_lifetime: lifetime,
        migration_priority: None,
        breakable_today,
        alternatives: Vec::new(),
            reference: None,
    }
}

#[test]
fn exposure_follows_the_precedence_of_the_specification() {
    // No item at all: none.
    assert_eq!(from_items(&[]).exposure, QuantumExposure::None);
    // PQC-ready alone: no classical exposure.
    let pqc_only = [item(PqcState::PqcReady, None, false)];
    assert_eq!(from_items(&pqc_only).exposure, QuantumExposure::None);
    // Classical asymmetric, lifetime unknown: legacy-only.
    let legacy = [item(
        PqcState::Vulnerable,
        Some(DataLifetime::Unknown),
        false,
    )];
    assert_eq!(from_items(&legacy).exposure, QuantumExposure::LegacyOnly);
    // Long-lived data: long-lived.
    let long = [item(PqcState::Vulnerable, Some(DataLifetime::Long), false)];
    assert_eq!(from_items(&long).exposure, QuantumExposure::LongLived);
    // Breakable today overrides long-lived: at-risk.
    let at_risk = [
        item(PqcState::Vulnerable, Some(DataLifetime::Long), false),
        item(PqcState::Vulnerable, Some(DataLifetime::Short), true),
    ];
    let block = from_items(&at_risk);
    assert_eq!(block.exposure, QuantumExposure::AtRisk);
    assert!(block.at_risk);
}

#[test]
fn at_risk_comes_from_the_typed_flag_not_the_category() {
    // A breakable item that is not even marked vulnerable must still
    // set at-risk, and no category string is consulted.
    let items = [item(PqcState::Na, None, true)];
    let block = from_items(&items);
    assert!(block.at_risk);
    assert_eq!(block.exposure, QuantumExposure::AtRisk);
    // Conversely a "short-key"-categorized item without the flag does
    // not trip at-risk: the coupling is gone.
    let mut mislabeled = item(PqcState::Vulnerable, Some(DataLifetime::Long), false);
    mislabeled.category = "short-key".to_string();
    let block = from_items(&[mislabeled]);
    assert!(!block.at_risk);
    assert_eq!(block.exposure, QuantumExposure::LongLived);
}

#[test]
fn lifetimes_map_to_migration_priorities() {
    let items = [
        item(PqcState::Vulnerable, Some(DataLifetime::Long), false),
        item(PqcState::Vulnerable, Some(DataLifetime::Short), false),
        item(PqcState::Vulnerable, Some(DataLifetime::Unknown), false),
        item(PqcState::Vulnerable, None, false),
    ];
    let block = from_items(&items);
    assert_eq!(block.migration_priorities.high, 1);
    assert_eq!(block.migration_priorities.low, 1);
    assert_eq!(block.migration_priorities.medium, 2);
    assert_eq!(block.classical_usages, 4);
    assert_eq!(block.long_lived_usages, 1);
    assert_eq!(block.pqc_ready_usages, 0);
}

#[test]
fn pqc_ready_usages_count_hybrids() {
    let items = [
        item(PqcState::PqcReady, None, false),
        item(PqcState::PqcHybrid, None, false),
        item(PqcState::PqcLegacyName, None, false),
    ];
    let block = from_items(&items);
    assert_eq!(block.pqc_ready_usages, 2);
    assert_eq!(block.classical_usages, 0);
}
