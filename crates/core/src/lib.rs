//! scan-crypto-core : moteur de scan-crypto-rs.
//!
//! Phase 1 : modèles de données du rapport (cahier des charges, section 8.1).
//! Le moteur de règles et le parcours de fichiers arrivent en phase 2,
//! l'audit TLS en phase 4 derrière la feature `network`.

pub mod models;

/// Version du schéma du rapport, incrémentée à chaque changement incompatible.
pub const SCHEMA_VERSION: u32 = 1;
