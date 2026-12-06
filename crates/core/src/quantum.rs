//! Quantum block computation: exposure is scored by what the detected
//! classical asymmetric cryptography protects, and stays separate from
//! severity (specification, sections 6.4 and 8.1).

use crate::models::{
    CryptoItem, DataLifetime, MigrationPriorities, PqcState, Quantum, QuantumExposure,
};

/// Compute the quantum block from the report items.
pub fn from_items(items: &[CryptoItem]) -> Quantum {
    let is_classical = |i: &CryptoItem| i.pqc == PqcState::Vulnerable;
    let is_pqc_ready = |i: &CryptoItem| matches!(i.pqc, PqcState::PqcReady | PqcState::PqcHybrid);

    let classical_usages = items.iter().filter(|i| is_classical(i)).count() as u32;
    let long_lived_usages = items
        .iter()
        .filter(|i| is_classical(i) && i.data_lifetime == Some(DataLifetime::Long))
        .count() as u32;
    let pqc_ready_usages = items.iter().filter(|i| is_pqc_ready(i)).count() as u32;
    // A rule flagging material breakable today in the classical sense
    // (short keys, weak curves) sets the item's typed flag: at-risk
    // overrides everything. Never derived from the category string.
    let at_risk = items.iter().any(|i| i.breakable_today);

    let exposure = if at_risk {
        QuantumExposure::AtRisk
    } else if long_lived_usages > 0 {
        QuantumExposure::LongLived
    } else if classical_usages > 0 {
        QuantumExposure::LegacyOnly
    } else {
        QuantumExposure::None
    };

    let mut migration_priorities = MigrationPriorities::default();
    for item in items.iter().filter(|i| is_classical(i)) {
        match item.data_lifetime {
            Some(DataLifetime::Long) => migration_priorities.high += 1,
            Some(DataLifetime::Short) => migration_priorities.low += 1,
            _ => migration_priorities.medium += 1,
        }
    }

    Quantum {
        exposure,
        at_risk,
        classical_usages,
        long_lived_usages,
        pqc_ready_usages,
        migration_priorities,
    }
}
