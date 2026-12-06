# Phases de construction de scan-crypto-rs

Découpage arrêté le 6 décembre 2026, sur la base du cahier des charges version 0.3 (intègre la contre-relecture indépendante). Chaque phase produit un état de l'outil utilisable et testable ; une phase ne commence que si la précédente satisfait ses critères de fin. Le découpage vise un développement mené par une personne seule, avec des jalons mesurables. Les phases 4 et 7 sont les plus lourdes : le client TLS maison et le packaging signé représentent la majorité du travail, et le plan les traite comme telles.

## Vue d'ensemble

| Phase | Objet | Livrable principal |
|---|---|---|
| 1 | Socle du workspace | Quatre crates compilables, CI et chaîne d'appro en place |
| 2 | Moteur statique v1 | `scan-repo` mesuré sur corpus étiqueté |
| 3 | Secrets, suppressions, CBOM, dépendances | Secrets masqués, export CBOM validé, inventaire des dépendances |
| 4 | Audit TLS | `scan-endpoint` avec énumération maison |
| 5 | Serveur MCP | Deux outils MCP sur stdio |
| 6 | Interface graphique | Application Tauri v2 |
| 7 | Durcissement et publication | v0.1.0 taguée, packaging signé et notarisé |

Les phases 4 et 5 peuvent se chevaucher : le serveur MCP livre son outil de scan de code sans attendre l'audit TLS, et son critère de fin n'exige pas la cible hôte. La phase 6 ne dépend que des phases 2 et 3. L'approfondissement du moteur statique (confirmation par arbre syntaxique, lecture réelle des PEM et DER) ne fait pas une phase : il démarre après la phase 3, seulement si les seuils de la phase 2 ne sont pas tenus, et son arbitrage est écrit (grammaires à écrire, coût de maintenance, gain de rappel mesuré).

## Phase 1 : socle du workspace

Contenu : `Cargo.toml` racine et manifests des quatre crates, `core` avec les types de base, `mcp` et `cli` compilables, `gui` en coquille sans dépendance Tauri (le frontend arrive en phase 6), manifeste du crate de fuzz (`fuzz/`, détaché du workspace, chaîne nightly), CI GitHub Actions (build, test, clippy, rustfmt, `cargo-deny`, `cargo-audit`, compilation sans la feature `network`), `rust-version = 1.94` et `deny.toml` dès le départ, notices tierces, README de démarrage, `.gitignore`. La disponibilité des noms `scan-crypto-rs` et `scan-crypto-core` sur crates.io est vérifiée et leur réservation planifiée avec Alexandre.

Critères de fin : `cargo build` et `cargo test` passent depuis un clone neuf, sans dépendance système (aucun webkit2gtk, aucun cmake à ce stade), y compris avec `--no-default-features` ; clippy sans avertissement ; la CI échoue effectivement quand on y introduit volontairement un avertissement clippy et une violation de licence `cargo-deny` (la CI est testée elle-même, être verte ne suffit pas).

## Phase 2 : moteur statique v1

Contenu : modèles complets (`ScanReport`, `CryptoItem`, sévérités, exposition quantique, localisations), moteur regex avec capture ligne et colonne et préfiltre `aho-corasick`, règles v1 en TOML (25 familles de règles déclinées par langage, cible une centaine de règles actives, couvrant la section 6.1 hors secrets), remplacement sur chaque règle (classique ou cible NIST selon la table de correspondance 6.5) avec jusqu'à deux alternatives conditionnelles et leur coût, parcours `ignore` avec gestion de l'UTF-16, bloc quantique version 1 (exposition, priorités), sous-commandes et auto-détection de cible, sorties texte et JSON, options `--quiet`, `--output`, `--fail-severity` (défaut `high`), `--baseline`, `--explain`, `--jobs`, codes de retour 0/1/2/3, corpus étiqueté (fichier, ligne, règle attendue) figé avec sa somme SHA-256.

Critères de fin : sur le corpus étiqueté, rappel d'au moins 90 pour cent et précision d'au moins 85 pour cent par catégorie, hors indices à confirmer et hors taille de clé lue sur PEM/DER (reportée à l'itération conditionnelle) ; au plus un faux positif pour 1 000 fichiers sur trois dépôts réels figés et vendés au dépôt (sous-ensembles de `rust-lang/rust`, `django`, `kubernetes`, somme SHA-256, aucun clone réseau en CI) ; deux exécutions successives donnent un rapport identique à l'horodatage près ; un prototype du parcours traite 100 000 fichiers d'environ 1 Go et la vitesse mesurée en fichiers/s et Mo/s est notée au README, sans exigence d'optimisation à ce stade ; la sortie de `--help` est figée en snapshot testé ; le défaut de `--fail-severity` et la sémantique de `--baseline` sont couverts par des tests.

## Phase 3 : secrets, suppressions, CBOM, dépendances

Contenu : heuristique d'entropie et motifs type gitleaks (crédités dans les notices tierces) pour les secrets, détection des clés privées distincte du matériel versionné (certificats, clés publiques, Info), rédaction stricte de `evidence` (type, longueur, position), identifiants stables dont l'empreinte exclut les octets des secrets, fichier `.scan-crypto.toml` (profils `default`, `rgs`, `strict`, `quantum`, exclusions, suppressions datées, annotations de durée de vie des données), lecture des fichiers de dépendances (`Cargo.lock`, `package-lock.json`, `go.sum`, `requirements.txt`, `pom.xml`) avec marquage `dependency`, types CBOM complets dès le départ (`algorithm`, `certificate`, `protocol`, `related-crypto-material`, ce dernier sans valeur de secret), export CBOM et SARIF 2.1.0 (schémas épinglés dans `crates/core/data/`), rapports d'or dans `corpus/expected/`.

Critères de fin : un fixture contenant une clé privée jetable générée pour les tests est détecté, et les octets du secret, comme ses sous-chaînes de 6 caractères et plus, sont introuvables dans toutes les surfaces produites (sorties, fichiers, journaux, paniques) ; l'empreinte de l'identifiant du secret exclut les octets du secret, vérifiée ; tous les rapports d'or du corpus, dans tous les formats, passent la validation par schéma en CI ; un fixture annoté `long` produit une priorité de migration haute et une exposition `long-lived` ; une dépendance cryptographique connue dans un `Cargo.lock` de fixture est inventoriée avec le marquage `dependency` ; la documentation des profils et un exemple complet figurent au README.

## Phase 4 : audit TLS

Contenu : client TLS maison d'énumération par la méthode testssl (un ClientHello propose toutes les suites d'une version, on retire la suite retenue, on recommence), vérificateur maison qui accepte les poignées de main à certificat invalide et laisse le moteur classer, lecture des certificats avec `x509-parser` (feuille et intermédiaires), contrôles de la section 7.1, sonde Heartbleed et lecture de l'extension compression, négociation de référence avec `rustls` sur le fournisseur `aws-lc-rs` (cmake et NASM ajoutés à la CI), sous-commande `scan-endpoint`, timeouts bornés, méthode de production des serveurs de test écrite et épinglée (image figée ou serveur Rust minimal), cibles de fuzzing dans `fuzz/` sur les parseurs (poignées de main, PEM, DER, règles TOML) avec limites de taille et de profondeur.

Critères de fin : les serveurs de test locaux, du plus faible au plus moderne (TLS 1.3 uniquement, suites ECDHE), sont classés exactement selon des rapports d'or versionnés et comparés champ à champ ; cinq scans répétés du même serveur donnent le même rapport ; les cibles de fuzz tournent sans crash sur leur corpus initial ; aucun test n'accède à Internet ; un échange avec un endpoint réel est vérifié une fois à la main et documenté.

## Phase 5 : serveur MCP

Contenu : serveur MCP sur stdio via `rmcp` (négociation de version, capabilities, pagination, annulation), lancé par la sous-commande `scan-crypto-rs mcp` du binaire unique (le crate `cli` dépend du crate `mcp`), deux outils (`crypto_scan`, `crypto_export_cbom`) avec descriptions disjonctes et mentions « local, sans réseau », plafonds de réponse avec champ `truncated`, canonisation des chemins (liens symboliques compris) et enracinement au projet, rédaction par défaut de `evidence`, tests d'intégration avec un client MCP simulé qui pilote le binaire sur stdin, checklist d'acceptation manuelle avec des clients réels (Claude Code, Cursor, Qwen local) pour les cibles hors CI.

Critères de fin : un échange complet (initialisation, liste, appel des deux outils sur fichier et dossier) rejoué dans les tests passe ; un scan demandé hors du projet est refusé, y compris via un lien symbolique ; aucune valeur de secret ne sort, y compris en mode `full` ; un appel à `crypto_export_cbom` renvoie un chemin et un résumé, pas un CBOM en ligne ; la configuration d'un assistant est documentée avec un exemple par éditeur.

## Phase 6 : interface graphique

Contenu : application Tauri v2 (les dépendances système entrent ici : webkit2gtk en CI Linux, WebView2 sous Windows), quatre vues (cible, rapport, actions, export), commandes Tauri appelant `core`, événements de progression, filtres par sévérité et catégorie, vue des cinq migrations les plus urgentes triées par priorité et effort, exports JSON, CBOM et SARIF, distribution assumée (installateur Windows, AppImage Linux avec WebKitGTK embarqué et reliaison LGPL créditée, bundle macOS).

Critères de fin : l'application scanne un dossier choisi via glisser-déposer et affiche le rapport complet avec filtres actifs ; un export produit depuis l'interface est identique à celui de la CLI sur la même cible, à l'horodatage et au numéro de série près ; un test d'architecture vérifie que le crate `gui` ne dépend pas des données de règles et que les commandes ne sérialisent qu'un `ScanReport`.

## Phase 7 : durcissement et publication

Contenu : optimisation sur le corpus de charge, garde-fou de non-régression de vitesse sur un moteur CI épinglé, signature des archives (SHA-256, minisign), compilation verrouillée et dépendances vendues, notarisation Apple (Developer ID, `notarytool`), matrice CI ubuntu, macos, windows (version, scan de fixture, test de l'interface graphique), publication sur crates.io (`scan-crypto-core` d'abord, puis le binaire `scan-crypto-rs`, serveur MCP inclus), option `--lang en`, README complet, tag `v0.1.0`.

Critères de fin : la cible de performance du cahier des charges est tenue sur le corpus de charge, le chiffre est publié, et le garde-fou de non-régression le protège ; chaque archive publiée passe sa vérification de signature et le bundle macOS passe la notarisation sur une machine neuve ; `cargo install scan-crypto-rs` installe la CLI depuis crates.io ; `cargo-audit` ne remonte aucune vulnérabilité connue au moment du tag.

## Risques connus et replis

- **Client TLS maison** : risque technique le plus élevé (parsing de poignées de main à la main, exposé à des serveurs hostiles, d'où le fuzzing en continu). Repli possible : bindings OpenSSL pour l'énumération legacy, au prix de la dépendance native et de la compilation croisée. Décision au début de la phase 4, sur des critères écrits, pas avant.
- **Corpus étiqueté** : le seuil de rappel et de précision dépend entièrement de la qualité de l'étiquetage. Le corpus est construit en phase 2, ses erreurs d'étiquetage corrigées à mesure, et la somme SHA-256 publiée avec chaque révision.
- **Faux positifs des secrets** : l'heuristique d'entropie génère du bruit. Réglage par seuil ajustable dans `.scan-crypto.toml`, la suppression documentée reste la sortie de secours.
- **Périmètre de tree-sitter** : six grammaires à intégrer et maintenir. Il ne démarre que si les seuils de la phase 2 ne sont pas tenus sans lui, avec un arbitrage écrit (nombre de grammaires, coût, gain de rappel).
- **Tenue des délais par phase** : aucune date calée. Un blocage de plus d'une semaine sur une phase déclenche un arbitrage explicite, pas une dérive silencieuse du périmètre.
- **Charge globale** : les phases 4 et 7 pèsent plus lourd que les autres. Si le projet doit être livré en deux temps, la v0.1 peut être publiée après la phase 5 (CLI plus serveur MCP, sans GUI), la phase 6 restant indépendante.
