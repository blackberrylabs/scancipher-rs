# scan-crypto-rs

Scanner d'inventaire cryptographique et d'analyse de conformité post-quantique, écrit en Rust. Il audite une base de code et un endpoint TLS, sort ses résultats en JSON, en CBOM CycloneDX 1.6 ou en SARIF, et s'exécute entièrement en local : pas de télémétrie, pas d'API distante, pas d'envoi de rapport.

Chaque usage d'asymétrique classique détecté (RSA, ECC, DH) s'accompagne de sa cible de remplacement NIST (ML-KEM, ML-DSA, SLH-DSA) et de sa priorité de migration, dérivée de la durée de vie des données protégées.

État : phase 1 livrée (workspace Cargo compilable en quatre crates, CI GitHub Actions, notices tierces). Le moteur de scan arrive en phase 2. Les documents de pilotage :

- [docs/CAHIER_DES_CHARGES.md](docs/CAHIER_DES_CHARGES.md) : le cahier des charges (v0.4), ancré dans l'actualité cryptographique de décembre 2026.
- [docs/PHASES_DE_CONSTRUCTION.md](docs/PHASES_DE_CONSTRUCTION.md) : le plan de construction en sept phases, avec critères de fin mesurables.
- [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) : notices tierces et politique de licences.

Les quatre noms (`scan-crypto-rs`, `scan-crypto-core`, `scan-crypto-mcp`, `scan-crypto-gui`) sont vérifiés libres sur crates.io ; leur réservation se fera avec le propriétaire avant toute publication.

## Développement

```bash
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

Le crate de fuzzing (`fuzz/`) est détaché du workspace et exige la chaîne nightly : `cargo +nightly fuzz run` à partir des phases 3 et 4.

Licence MIT, voir [LICENSE](LICENSE).
