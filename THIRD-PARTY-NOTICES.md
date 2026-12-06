# Notices tierces

Ce fichier tient les mentions que les licences de nos dépendances et de nos emprunts imposent ou méritent. Il se remplit au fil des phases ; les entrées ci-dessous marquent des engagements déjà pris dans le cahier des charges.

## Emprunts prévus, crédit à l'usage réel

- gitleaks (MIT). Des motifs de détection de secrets seront portés en TOML dans `crates/core/rules/` à la phase 3. Le crédit complet (dépôt, auteurs, licence) sera ajouté ici le jour du port, et les motifs portés garderont une trace de leur origine dans le fichier de règles.
- WebKitGTK (LGPL-2.1 et suivantes). L'AppImage Linux de l'interface graphique, livrée en phase 6, embarquera WebKitGTK avec reliaison assumée. La mention LGPL et le moyen d'obtenir les sources seront joints au paquet.
- CBOMkit et son plugin sonar-cryptography (Apache-2.0, donnés à la PQCA par IBM Research). Référence de mapping CBOM uniquement, aucun code copié. Si du code un jour l'était, l'entrée deviendrait obligatoire ici.
- testssl.sh (GPLv2). Méthode d'énumération TLS uniquement, aucune ligne de code ni table de suites recopiée. C'est la raison pour laquelle la licence du projet (MIT) et la nôtre restent compatibles.

## Dépendances du moment

Phase 1 : `clap`, `serde`, `serde_json`, `thiserror` (MIT ou Apache-2.0). Le relevé complet des licences de l'arbre de dépendances sera généré en phase 7 et archivé avec chaque release.

## Politique

`deny.toml` refuse GPL et AGPL dans l'arbre de dépendances. MPL-2.0 est acceptée (cas de `webpki-roots`, magasin de racines TLS) ; l'écart avec la politique initiale est documenté dans le cahier des charges, section 11.
