# scan-crypto-rs

Scanner d'inventaire cryptographique et d'analyse de conformité post-quantique, écrit en Rust. Il audite une base de code et un endpoint TLS, sort ses résultats en JSON, en CBOM CycloneDX 1.6 ou en SARIF, et s'exécute entièrement en local : pas de télémétrie, pas d'API distante, pas d'envoi de rapport.

Chaque usage d'asymétrique classique détecté (RSA, ECC, DH) s'accompagne de sa cible de remplacement NIST (ML-KEM, ML-DSA, SLH-DSA) et de sa priorité de migration, dérivée de la durée de vie des données protégées.

État : cadrage validé, moteur non écrit. Le dépôt contient pour l'instant les documents de pilotage :

- [docs/CAHIER_DES_CHARGES.md](docs/CAHIER_DES_CHARGES.md) : le cahier des charges (v0.3), ancré dans l'actualité cryptographique de décembre 2026.
- [docs/PHASES_DE_CONSTRUCTION.md](docs/PHASES_DE_CONSTRUCTION.md) : le plan de construction en sept phases, avec critères de fin mesurables.

Licence MIT, voir [LICENSE](LICENSE).
