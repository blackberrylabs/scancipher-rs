//! Le rapport sérialise et revient à l'identique, et les conventions
//! d'écriture du cahier des charges (tirets, minuscules) sont tenues.

use scan_crypto_core::models::{
    CryptoItem, Evidence, Location, Origin, PqcState, Quantum, QuantumExposure, ScanReport,
    Scanner, Severity, Summary, Target,
};

fn rapport_minimal() -> ScanReport {
    ScanReport {
        schema_version: 1,
        id: "urn:uuid:00000000-0000-5000-8000-000000000000".to_string(),
        timestamp: "2026-12-06T09:00:00Z".to_string(),
        target: Target::Code {
            root: "/projet".to_string(),
        },
        scanner: Scanner {
            version: "0.1.0".to_string(),
            rules_version: "2026-12".to_string(),
        },
        files_scanned: 1,
        items: vec![CryptoItem {
            id: "demo-0001".to_string(),
            rule_id: "PY-HASH-001".to_string(),
            title: "Emploi de MD5".to_string(),
            severity: Severity::High,
            category: "algo-casse".to_string(),
            algorithm: "MD5".to_string(),
            pqc: PqcState::Na,
            origin: Origin::FirstParty,
            location: Location::Code {
                file: "app/legacy.py".to_string(),
                line: 3,
                column: 12,
            },
            recommendation: "Remplacer MD5 par SHA-256 au minimum".to_string(),
            cwe: Some("CWE-327".to_string()),
            referential: None,
            evidence: Some(Evidence::Pattern {
                excerpt: "hashlib.md5(...)".to_string(),
            }),
            migration: None,
            data_lifetime: None,
            migration_priority: None,
            alternatives: Vec::new(),
        }],
        summary: Summary {
            critical: 0,
            high: 1,
            medium: 0,
            low: 0,
            info: 0,
            suppressed: 0,
        },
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
fn rapport_complet_serialise_et_revient() {
    let rapport = rapport_minimal();
    let json = serde_json::to_string(&rapport).unwrap();
    let relu: ScanReport = serde_json::from_str(&json).unwrap();
    assert_eq!(relu, rapport);
}

#[test]
fn exposition_quantique_s_ecrit_avec_des_tirets() {
    let cas = [
        (QuantumExposure::None, "\"none\""),
        (QuantumExposure::LegacyOnly, "\"legacy-only\""),
        (QuantumExposure::LongLived, "\"long-lived\""),
        (QuantumExposure::AtRisk, "\"at-risk\""),
    ];
    for (valeur, attendu) in cas {
        assert_eq!(serde_json::to_string(&valeur).unwrap(), attendu);
    }
}

#[test]
fn etats_pqc_separent_les_trois_cas() {
    assert_eq!(
        serde_json::to_string(&PqcState::PqcReady).unwrap(),
        "\"pqc-ready\""
    );
    assert_eq!(
        serde_json::to_string(&PqcState::PqcHybrid).unwrap(),
        "\"pqc-hybrid\""
    );
    assert_eq!(
        serde_json::to_string(&PqcState::PqcLegacyName).unwrap(),
        "\"pqc-legacy-name\""
    );
}

#[test]
fn evidence_d_un_secret_ne_porte_pas_de_valeur() {
    let json = serde_json::to_string(&Evidence::Secret {
        kind: "rsa-private-key".to_string(),
        length: 1704,
    })
    .unwrap();
    assert!(json.contains("\"type\":\"rsa-private-key\""));
    assert!(json.contains("\"length\":1704"));
    assert!(!json.contains("value"));
}

#[test]
fn severite_reserve_ses_noms_a_la_seule_echelle_classique() {
    // Les niveaux quantiques ne partagent pas les noms de sévérité :
    // un consommateur ne confondra pas summary.critical et exposure.
    let severite = serde_json::to_string(&Severity::Critical).unwrap();
    assert_eq!(severite, "\"critical\"");
    assert_ne!(
        serde_json::to_string(&QuantumExposure::AtRisk).unwrap(),
        severite
    );
}
