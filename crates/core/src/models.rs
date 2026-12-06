//! Modèles de données du rapport de scan.
//!
//! Conventions du cahier des charges, section 8.1 :
//! - la sévérité mesure le risque classique, l'exposition quantique
//!   mesure le risque post-quantique, les deux échelles sont séparées ;
//! - `evidence` ne porte jamais la valeur d'un secret, seulement son
//!   type et sa longueur ;
//! - chaque règle porte une recommandation principale et jusqu'à deux
//!   alternatives conditionnelles avec leur coût.

use serde::{Deserialize, Serialize};

/// Sévérité d'une détection : le risque classique.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// État post-quantique d'une détection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PqcState {
    /// Algorithme standardisé NIST détecté (ML-KEM, ML-DSA, SLH-DSA).
    PqcReady,
    /// Combinaison classique et post-quantique (ex. X25519MLKEM768).
    PqcHybrid,
    /// Nom de la ronde 3 encore présent dans le code (kyber, dilithium, falcon, sphincs, liboqs).
    PqcLegacyName,
    /// Asymétrique classique : cassable par un adversaire quantique.
    Vulnerable,
    /// Symétrique ou haché : pas d'exposition quantique propre.
    Na,
}

/// Origine d'une détection : code écrit dans le projet ou bibliothèque de dépendance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Origin {
    FirstParty,
    Dependency,
}

/// Durée de vie des données protégées par un usage asymétrique.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DataLifetime {
    Short,
    Long,
    Unknown,
}

/// Priorité de migration, dérivée de la durée de vie des données.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MigrationPriority {
    High,
    Medium,
    Low,
}

/// Exposition quantique de la cible, distincte de la sévérité.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QuantumExposure {
    /// Aucun asymétrique classique détecté.
    None,
    /// Asymétrique classique limité aux données à courte durée de vie.
    LegacyOnly,
    /// Asymétrique classique protégeant des données de longue durée.
    LongLived,
    /// Asymétrique cassable dès aujourd'hui au sens classique : migration immédiate.
    AtRisk,
}

/// Localisation d'une détection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Location {
    Code {
        /// Chemin relatif à la racine scannée.
        file: String,
        line: u32,
        column: u32,
    },
    Network {
        host: String,
        port: u16,
    },
}

/// `evidence` d'une détection, rédigé selon la catégorie.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Evidence {
    /// Pour un secret : type, longueur, position. Jamais la valeur, jamais d'empreinte.
    Secret {
        #[serde(rename = "type")]
        kind: String,
        length: u32,
    },
    /// Pour un motif d'algorithme : extrait court du code.
    Pattern { excerpt: String },
}

/// Alternative conditionnelle à la recommandation principale.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alternative {
    pub algorithm: String,
    /// Condition d'usage qui rend cette alternative pertinente.
    pub condition: String,
    /// Coût assumé (taille, vitesse, exigence de certification).
    pub cost: String,
}

/// Comptes par priorité de migration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MigrationPriorities {
    pub high: u32,
    pub medium: u32,
    pub low: u32,
}

/// Bloc quantique du rapport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quantum {
    pub exposure: QuantumExposure,
    /// Vrai dès qu'un asymétrique cassable dès aujourd'hui est présent : prime sur tout.
    pub at_risk: bool,
    pub classical_usages: u32,
    pub long_lived_usages: u32,
    pub pqc_ready_usages: u32,
    #[serde(default)]
    pub migration_priorities: MigrationPriorities,
}

/// Cible du scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Target {
    Code {
        /// Racine absolue du scan, les chemins des détections sont relatifs à elle.
        root: String,
    },
    Network {
        host: String,
        port: u16,
    },
}

/// Résumé des sévérités du rapport.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Summary {
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub info: u32,
    /// Détections muées par la configuration ; comptées, jamais détaillées.
    pub suppressed: u32,
}

/// Version du scanner et de ses règles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scanner {
    pub version: String,
    pub rules_version: String,
}

/// Une détection individuelle, localisée et sévérisée.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoItem {
    /// Identifiant stable : règle, chemin relatif, empreinte du contexte
    /// normalisé (les octets d'un secret en sont exclus).
    pub id: String,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub category: String,
    pub algorithm: String,
    pub pqc: PqcState,
    pub origin: Origin,
    pub location: Location,
    /// Recommandation principale, actionnable.
    pub recommendation: String,
    pub cwe: Option<String>,
    /// Référentiel de conformité (NIST, RGS, CNSA 2.0) quand il s'applique.
    pub referential: Option<String>,
    #[serde(default)]
    pub evidence: Option<Evidence>,
    /// Cible NIST pour l'asymétrique classique.
    #[serde(default)]
    pub migration: Option<String>,
    #[serde(default)]
    pub data_lifetime: Option<DataLifetime>,
    #[serde(default)]
    pub migration_priority: Option<MigrationPriority>,
    #[serde(default)]
    pub alternatives: Vec<Alternative>,
}

/// Rapport de scan complet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: u32,
    /// UUID version 5 dérivé d'un sous-ensemble défini, hors horodatage
    /// et hors octets de secrets (renseigné à partir de la phase 2).
    pub id: String,
    /// Horodatage RFC 3339 en UTC.
    pub timestamp: String,
    pub target: Target,
    pub scanner: Scanner,
    pub files_scanned: u32,
    #[serde(default)]
    pub items: Vec<CryptoItem>,
    #[serde(default)]
    pub summary: Summary,
    pub quantum: Quantum,
}
