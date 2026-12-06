# scan-crypto-rs : cahier des charges

Version 0.4. Rédigé le 6 décembre 2026, intègre les deux contre-relectures indépendantes du même jour et les quatre arbitrages du propriétaire (GUI sans Tauri en phase 1, sous-commande `mcp`, MPL-2.0 acceptée, MSRV 1.94).

## 1. Objet

scan-crypto-rs est un scanner d'inventaire cryptographique et d'analyse de conformité, écrit en Rust. Il répond à deux questions sur une cible : quels algorithmes, protocoles et clés sont utilisés, et lesquels résisteraient à un attaquant disposant d'un ordinateur quantique ou d'une cryptanalyse assistée par IA. Deux types de cibles sont couverts : une base de code (dépôt ou dossier de fichiers) et un endpoint réseau (hôte TLS). Les résultats sortent en JSON natif, en CBOM CycloneDX 1.6, en SARIF pour la CI, ou en texte lisible dans le terminal.

L'outil est conçu comme un instrument de migration post-quantique, pas comme une simple liste de défauts : chaque usage d'asymétrique classique détecté s'accompagne de sa cible de remplacement NIST et de sa priorité de migration, dérivée de la durée de vie des données qu'il protège.

L'outil offre trois surfaces qui partagent le même moteur : une CLI, un serveur MCP pour les assistants de code, et une application de bureau. Un premier diagnostic ne demande qu'une commande : `scan-crypto-rs .` sur un chemin, `scan-crypto-rs exemple.fr` sur un hôte. Les sous-commandes explicites `scan-repo` et `scan-endpoint` restent disponibles ; la cible est détectée automatiquement quand aucune n'est donnée.

## 2. Contexte : la cryptographie asymétrique en fin d'année 2026

Début décembre 2026, la tenue de la cryptographie asymétrique classique, RSA en tête avec sa taille de déploiement dominante de 2048 bits, a quitté les revues spécialisées pour les dépêches générales.

Le 1er décembre, Anthropic a annoncé avoir trouvé, avec des modèles Claude non publiés, une voie théorique pour casser des chiffrements qui protègent Internet. Le Cryptography Incident Review Group, corps de cryptographes de MIT, Stanford et d'autres institutions, a examiné les résultats ; Scott Aaronson a estimé qu'aucun système déployé n'était en danger immédiat. Le 5 décembre, Anthropic et OpenAI ont déclaré conjointement avoir identifié des « faiblesses » dans des protocoles cryptographiques, sans « menace immédiate » pour le public, et avoir rapporté ces travaux au gouvernement américain ; le New York Times rapporte que la NSA leur a demandé de suspendre leurs recherches en cryptanalyse.

Le 2 décembre, la NSA, l'Office of the National Cyber Director et la CISA ont déclaré ensemble que l'IA et l'informatique quantique « représentent une menace significative pour les systèmes cryptographiques » en usage, sans constituer une « menace immédiate et généralisée », et ont demandé d'accélérer immédiatement la transition vers la cryptographie post-quantique pour les systèmes de sécurité nationale. Le 3 décembre, l'Union européenne a repris cet appel, dans la foulée du Quantum Act présenté fin novembre. Les échéances circulant dans ces annonces : 2031 pour les organisations à haut risque, 2035 pour le reste. Aux États-Unis, le document NIST IR 8547 fixe la même trajectoire : dépréciation de RSA-2048 vers 2030, interdiction après 2035.

La règle « récolter maintenant, déchiffrer plus tard » rend le sujet urgent même sans ordinateur quantique : des données capturées aujourd'hui pourront être déchiffrées le jour où la cassure devient praticable, donc toute donnée confidentielle à longue durée de vie protégée par de l'asymétrique classique est dès maintenant en risque différé.

La conséquence opérationnelle est un inventaire : chaque organisation doit savoir où se trouvent ses algorithmes asymétriques classiques, ses clés, et la durée de vie des données qu'ils protègent. C'est précisément ce que scan-crypto-rs produit, au format CBOM attendu par les programmes de transition. L'actualité de décembre 2026 est la raison d'être du projet et non un habillage : sans inventaire, aucun plan de migration ne démarre.

## 3. Positionnement

Trois outils open source servent de référence. CryptoScan (IBM Research, Python) audite le code source et produit des CBOM ; il reste lent sur les grosses bases et suppose une machine virtuelle. CBOMkit (IBM) apporte la partie services et tableaux de bord, en Java, avec des composants serveur à déployer. testssl.sh (bash) reste la référence de l'audit TLS en ligne de commande ; il requiert bash et des binaires externes, et ne couvre pas le code source. Aucun des trois ne s'exécute comme un binaire unique et local, sans service déployé, et aucun n'articule l'inventaire du code avec des priorités de migration post-quantique.

scan-crypto-rs occupe ce créneau, avec une précision : la CLI est un binaire unique sans dépendance d'exécution ; l'application graphique est un paquet distinct qui embarque ou installe sa visionneuse web (amorçage WebView2 sous Windows, WebKitGTK sous Linux), car Tauri l'exige. L'outil unifie l'audit du code et l'audit TLS, chiffre l'exposition quantique par la durée de vie des données, et expose ses capacités aux assistants IA via MCP. Le public visé est l'ingénieur sécurité, la chaîne d'intégration continue, et l'agent IA qui écrit du code.

## 4. Principes

**Local par défaut.** L'outil n'envoie rien : pas de télémétrie, pas d'API distante, pas d'envoi de rapport. La nuance doit être écrite : un assistant IA qui consomme le serveur MCP peut être distant, et ce qui entre dans son contexte quitte la machine. Le serveur MCP rédige donc le champ `evidence` par défaut, et sa documentation le dit. La vérification de révocation des certificats, qui interroge l'autorité émettrice, est hors périmètre de la v0.1.

**Déterministe pour la partie code.** Deux exécutions sur la même base de code produisent le même rapport, à l'horodatage près : détections triées dans un ordre stable (chemin relatif, ligne, règle), horodatages en UTC au format RFC 3339, identifiant de rapport en UUID version 5 dérivé d'un sous-ensemble défini (racine, version des règles, détections normalisées), qui exclut l'horodatage et les octets de secrets, avec un espace de noms figé dans le code, chemins relatifs à la racine scannée. L'audit réseau est soumis au temps par nature (expiration de certificat) et l'état du serveur : pour lui, la garantie porte sur l'ordre des sondes et le tri des résultats, pas sur l'identité des rapports.

**Simple par défaut.** `scan-crypto-rs .` fonctionne sans configuration et affiche un rapport lisible. Chaque option avancée a une valeur par défaut raisonnable. L'outil ne demande jamais de compte, de clé d'API, ni de connexion réseau pour la partie code. Un seul mécanisme de suppression en v0.1 : le fichier `.scan-crypto.toml`, versionnable et relu en revue de code. Le commentaire en ligne de suppression viendra après la v0.1, avec une syntaxe par langage (`#` en Python, `//` en Rust et Go, `--` en SQL), testé en table par extension.

**Orienté migration.** Toute détection d'asymétrique classique porte trois champs supplémentaires : la cible de remplacement NIST (ML-KEM, ML-DSA, SLH-DSA ou hybride), la priorité de migration (haute, moyenne ou basse, selon la durée de vie des données protégées), et la référence du standard visé (FIPS 203, 204 ou 205). Toute règle porte aussi son remplacement classique : remplacer MD5 par SHA-256, 3DES par AES-256, RC4 par AES-GCM, relève de la même discipline de migration, au sens classique cette fois. Un rapport sans plan de sortie ne sert pas la transition.

**Confidentiel.** Quand un secret codé en dur est détecté, le rapport signale sa présence, son type, sa longueur et sa position, rien de plus. Aucun extrait, aucune empreinte : un préfixe tronqué réduit l'espace de recherche d'un attaquant et une empreinte non salée permet de confirmer une clé candidate hors ligne. La non-divulgation est testée automatiquement (voir section 11).

**Open source.** Licence MIT pour le code, règles et documentation incluses. Les emprunts de motifs à gitleaks (MIT) et l'obligation de reliaison LGPL de WebKitGTK sont crédités dans le fichier de notices tierces.

## 5. Architecture

Le projet est un workspace Cargo de quatre crates. Le moteur est une librairie sans interface utilisateur (parcours de fichiers, réseau et sérialisation y vivent) : la CLI, le serveur MCP et l'application graphique se contentent de l'appeler et de mettre en forme ses résultats. La pile réseau de `core` est isolée derrière la feature Cargo `network`, désactivable pour l'audit de code seul.

```
scan-crypto-rs/
  Cargo.toml            # racine du workspace
  fuzz/                 # cibles cargo-fuzz, manifeste détaché (nightly)
  crates/
    core/               # moteur de scan, modèles, règles (feature network)
      data/cyclonedx/   # schémas CycloneDX 1.6 épinglés, publiers avec le crate
      rules/*.toml      # règles de détection, données versionnées
    cli/                # binaire scan-crypto-rs, sous-commande mcp incluse
    mcp/                # serveur MCP sur stdio (rmcp), appelé par cli
    gui/                # application Tauri v2 (phase 6)
  corpus/               # labeled, healthy, tls, expected (rapports d'or)
```

Les règles de détection sont des données, pas du code. Chaque règle vit dans `crates/core/rules/*.toml`, embarquée à la compilation par `include_str!` et désérialisée au démarrage. Une règle précise son identifiant (parmi une famille par langage, par exemple `PY-RND-001`), sa catégorie, son motif, sa sévérité, sa recommandation, sa référence (CWE, publication NIST, référentiel), et son remplacement : l'algorithme moderne pour un déprécié classique (MD5 vers SHA-256), la cible NIST pour l'asymétrique classique. Ce découpage permet de tester les règles en table, d'en ajouter sans toucher au moteur, et de les versionner : le rapport contient `rules_version`. Un corpus étiqueté (fichier, ligne, règle attendue) fige le comportement attendu ; sans lui, aucun rappel ni aucune précision ne se mesurent.

Dépendances retenues, à figer lors de la phase concernée :

| Domaine | Crates |
|---|---|
| CLI et erreurs | `clap` (derive), `serde`, `serde_json`, `thiserror` |
| Parcours et règles | `ignore` (parcours parallèle intégré), `rayon` (traitement), `regex` avec `aho-corasick` (filtrage multi-motifs), `toml`, `sha2` (identifiants stables), `uuid` (v5, espace de noms figé), `time` (RFC 3339) |
| Encodage | `encoding_rs` (fichiers non UTF-8, UTF-16) |
| Réseau et certificats (feature `network`) | `tokio`, `rustls` avec son fournisseur `aws-lc-rs` (groupes hybrides ML-KEM ; cmake requis à la compilation), `x509-parser`, `webpki-roots` (MPL-2.0, acceptée) |
| Serveur MCP | `rmcp` (MIT/Apache) |
| Interface graphique (phase 6) | `tauri` v2, frontend HTML/TypeScript + Tailwind |
| Tests et validation | `jsonschema`, `quick-xml` (`pom.xml`), `rcgen` et `tokio-rustls` (serveurs de test), `cargo-fuzz` |

`walkdir` n'est pas retenu : la crate `ignore` fournit le parcours parallèle. La confirmation par arbre syntaxique via `tree-sitter` reste une piste conditionnelle, arbitrée après la phase 3 sur des critères écrits (rappel mesuré, nombre de grammaires, coût de maintenance), pas un engagement de version.

## 6. Audit du code source (scan-repo)

### 6.1 Catégories de détection

| Catégorie | Détections | Sévérité par défaut |
|---|---|---|
| Algorithme cassé | MD5, SHA-1, DES, RC4 | High |
| Algorithme déprécié | 3DES, Blowfish | Medium |
| Clé trop courte | RSA < 2048 bits (profil RGS : 3072), ECC < 224 bits, courbes faibles (secp112r1, secp128r1, brainpoolP160r1) | High |
| Mode faible | AES-ECB | High |
| Nonce ou IV | IV fixe ou réutilisé sur chiffrement authentifié (AEAD, GCM) : Critical ; indice « CBC sans MAC » ou « IV réutilisé » entre fichiers : Low, marqué à confirmer | selon cas |
| Aléa non cryptographique | `Math.random`, `random.random`, `java.util.Random`, `rand.Intn`, `System.Random`, `rand(time(NULL))` : une règle par langage | Medium |
| Risque quantique | RSA, ECC, ECDSA, ECDH, DH, EdDSA | Info (profil `quantum` : Medium) |
| PQC détecté | ML-KEM, ML-DSA, SLH-DSA (états `pqc-ready`, `pqc-hybrid`), noms round-3 encore présents dans le code réel : `kyber`, `dilithium`, `falcon`, `sphincs`, `liboqs`, `oqs` (état `pqc-legacy-name`, Info) | Info, mention positive |
| Secret codé en dur | fichiers de clé privée, blocs `BEGIN PRIVATE KEY`, clé symétrique littérale (heuristique d'entropie) | Critical |
| Matériel cryptographique versionné | certificats et clés publiques dans le dépôt (`.pem`, `.crt`, `.pub`) | Info, alimente le CBOM |

Deux mises en garde de conception. Un état `pqc-ready` signifie « algorithme standardisé détecté », pas « implémentation validée » : la conformité FIPS d'une implémentation ne se lit pas dans le code appelant, et le rapport ne le prétend pas. Les indices « CBC sans MAC » et « IV réutilisé » sont des propriétés inter-fichiers qu'un moteur de motifs ne peut pas établir : ils sont émis en Low avec une mention d'incertitude, exclus des seuils de rappel, et la détection inter-procédurale reste hors périmètre.

Les seuils dépendent du référentiel visé : le profil `default` suit les seuils NIST, le profil `rgs` suit l'annexe B1 du référentiel général de sécurité français (tailles RSA visées plus élevées), le profil `strict` monte les indices et le profil `quantum` monte l'asymétrique classique. La règle porte son référentiel, le rapport l'affiche.

### 6.2 Moteur de détection

Première itération du moteur : regex sur le contenu texte, ligne par ligne, avec capture ligne et colonne, filtrage multi-motifs par `aho-corasick` avant l'application fine. Le regex sert de préfiltre, une heuristique de confirmation limite les faux positifs : contexte d'appel (`hashlib.md5(` compte, le mot `md5` dans une URL de documentation ne compte pas), langage déduit de l'extension, motifs de test reconnus comme tels et signalés à part.

Le comportement est mesuré sur un corpus étiqueté avec des seuils explicites (rappel et précision par catégorie, voir le fichier des phases). La deuxième itération (confirmation par arbre syntaxique pour six langages, lecture réelle des fichiers PEM et DER pour la taille de clé effective) ne démarre que si les seuils ne sont pas atteints sans elle.

### 6.3 Parcours et performance

Le parcours s'appuie sur la crate `ignore`, qui respecte `.gitignore` et `.ignore` et exclut `.git`. Les fichiers binaires sont sautés après détection d'un octet nul ; l'exception est traitée : les fichiers UTF-16 et UTF-32 (sources Windows, Java, C#) sont reconnus par leur marque d'ordre d'octets et transcodés avec `encoding_rs` au lieu d'être ignorés en silence. La taille scannée est plafonnée à 10 Mo par fichier, le traitement est parallélisé. Cible : vitesse mesurée en fichiers par seconde et Mo/s sur un corpus de 100 000 fichiers d'environ 1 Go, en moins de 30 secondes sur un portable à 8 cœurs, suivie en non-régression sur un moteur CI épinglé. L'option `--jobs` borne le parallélisme.

### 6.4 Durée de vie des données et priorité de migration

Le risque quantique se chiffre par ce que l'algorithme protège, pas seulement par l'algorithme. Le fichier `.scan-crypto.toml` permet d'annoter des chemins du projet avec la durée de vie des données qu'ils manipulent : `short` (session, jeton éphémère), `long` (clé persistante, certificat, archive, donnée personnelle), `unknown` par défaut. Toute détection d'asymétrique classique hérite de la durée de vie du chemin le plus proche et en dérive sa priorité de migration :

| Durée de vie des données | Priorité de migration | Justification |
|---|---|---|
| `long` | Haute | donnée exposée au scénario « récolter maintenant, déchiffrer plus tard » |
| `unknown` | Moyenne | à clarifier avec le responsable du code |
| `short` | Basse | la fenêtre d'exposition dépasse rarement la cassure |

Chaque cible de remplacement suit les standards NIST : échange de clé RSA ou ECDH vers ML-KEM (FIPS 203) ou hybride X25519+ML-KEM ; signature RSA, ECDSA ou EdDSA vers ML-DSA (FIPS 204) ou SLH-DSA (FIPS 205) selon le contexte de certification.

L'exposition quantique du rapport se dérive ainsi : un asymétrique cassable dès aujourd'hui (RSA < 2048, DH < 2048, courbe faible) présent dans la cible donne `at-risk`, qui prime sur tout le reste ; sinon la présence d'un usage `long` donne `long-lived` ; sinon tout asymétrique classique détecté donne `legacy-only`, les usages `unknown` y comptant avec leur priorité moyenne et une mention « à clarifier » ; l'absence totale d'asymétrique classique donne `none`. Pour une cible réseau, le bloc quantique rapporte l'acceptation de l'hybride X25519MLKEM768 et une exposition dérivée de l'échange observé : `at-risk` si la clé du certificat est de taille insuffisante, `long-lived` sinon, le certificat étant par nature un secret de longue durée.

### 6.5 Algorithmes post-quantiques validés et table de correspondance

L'outil n'implémente aucune primitive cryptographique. Écrire un KEM ou une signature sans fuite par canal auxiliaire demande des compétences de cryptographie implémentationnelle (temps constant, matériel) que le projet n'a pas vocation à mobiliser : une implémentation maison serait le maillon faible d'un outil qui se veut garde-fou. L'outil recommande des algorithmes validés et, quand il doit négocier (audit TLS), s'appuie sur des implémentations existantes et éprouvées : `rustls` 0.23.22 et suivants intègre les groupes hybrides X25519MLKEM768 et SecP256r1MLKEM768 via sa fonctionnalité `prefer-post-quantum`, avec le fournisseur cryptographique `aws-lc-rs`.

Les algorithmes existent et sont validés. État des standards au 6 décembre 2026 :

| Algorithme | Ancien nom | Standard NIST | Statut | Usage |
|---|---|---|---|---|
| ML-KEM | Kyber | FIPS 203 (août 2024) | publié | encapsulation de clé |
| ML-DSA | Dilithium | FIPS 204 (août 2024) | publié | signature générale |
| SLH-DSA | SPHINCS+ | FIPS 205 (août 2024) | publié | signature, sécurité fondée sur les hachés |
| FN-DSA | Falcon | FIPS 206 | brouillon attendu fin 2026 ou début 2027 | signature compacte ; non recommandable avant publication |
| HQC | | sélection du 11 mars 2025 | standard attendu vers 2027 | secours de ML-KEM pour l'encapsulation |

Positions des autorités qui cadrent les recommandations de l'outil :

- NIST (IR 8547) : dépréciation de RSA-2048 vers 2030, interdiction après 2035.
- NSA (suite CNSA 2.0, pour les systèmes de sécurité nationale américains) : ML-KEM-1024, ML-DSA-87, LMS et XMSS pour le firmware, transition complète visée vers 2033.
- ANSSI (avis suivi de décembre 2023, repris dans ses positions récentes) : hybridation systématique entre un algorithme classique éprouvé et un algorithme post-quantique, sauf pour les signatures fondées sur les hachés (SLH-DSA, XMSS, LMS) ; systèmes sensibles migrés d'ici fin 2030 ; exigences de qualification intégrant la menace quantique dès 2027 pour les produits les plus critiques, 2028 pour les autres. Position alignée sur celle du BSI allemand.

Table de correspondance que l'outil applique dans ses recommandations, pour le remplacement classique et pour la cible post-quantique :

| Détection | Cible recommandée |
|---|---|
| MD5, SHA-1 (hachage) | SHA-256 au minimum, SHA-3 pour les usages à longue durée de vie |
| DES, 3DES, RC4, Blowfish (chiffrement symétrique) | AES-256 en GCM, ou ChaCha20-Poly1305 |
| AES-ECB, CBC sans MAC (modes) | AES-GCM, chiffrement authentifié |
| Aléa non cryptographique | générateur certifié du langage (`crypto/rand`, `secrets`, `crypto.getRandomValues`) |
| Courbes ECC faibles | X25519 ou P-256 en transition, puis ML-KEM hybride |
| RSA, ECDH, DH pour l'échange de clé (TLS et assimilés) | ML-KEM hybride X25519MLKEM768 ; ML-KEM-1024 pour les usages visés par CNSA 2.0 |
| RSA, ECDSA, EdDSA pour la signature générale | ML-DSA-65 ; ML-DSA-87 pour les usages CNSA 2.0 |
| Signature de certification ou de grande durée de vie | SLH-DSA |
| Signature de firmware ou de mises à jour | LMS ou XMSS |
| Toute autre encapsulation de clé | ML-KEM (HQC cité en secours une fois son standard publié) |

Chaque règle porte une recommandation principale, celle que la majorité des cas doit suivre sans débat, et jusqu'à deux alternatives conditionnelles, affichées seulement quand le contexte change vraiment la réponse : régime de certification, firmware, contrainte de taille ou de vitesse. Une alternative porte toujours sa condition et son coût. Exemples : SLH-DSA se vérifie plus lentement et produit des signatures plus grandes que ML-DSA, en échange d'une sécurité fondée uniquement sur les hachés ; ML-KEM-1024 alourdit les échanges face à ML-KEM-768, exigé par CNSA 2.0. Le profil (`default`, `rgs`, `strict`, `quantum`) choisit la recommandation principale ; les alternatives restent visibles dans les sorties complètes.

### 6.6 Inventaire des dépendances

Le code écrit à la main n'est pas la majorité du matériel cryptographique d'un projet : les bibliothèques le sont. Le moteur lit les fichiers de dépendances des gestionnaires usuels (`Cargo.lock`, `package-lock.json`, `go.sum`, `requirements.txt`, `pom.xml`, lu avec `quick-xml`), verrouillages ou manifests selon le cas, et associe les bibliothèques cryptographiques connues (`ring`, `openssl`, `bouncycastle`, `liboqs`, et autres) aux algorithmes qu'elles fournissent. La couverture transitive varie selon le gestionnaire : le rapport le dit au lieu de le suggérer. Ces détections sont marquées `dependency` et distinguées du code first-party dans le rapport comme dans le CBOM. L'inventaire n'est pas un rapprochement CVE (hors périmètre, section 12) : il décrit ce qui est présent, pas ce qui est vulnérable.

### 6.7 Suppressions et profils

Un seul mécanisme en v0.1 : le fichier `.scan-crypto.toml` du projet (règles ignorées, motifs de chemins exclus, durée de validité d'une suppression datée). Les alertes supprimées sont comptées dans le résumé, sans détail, pour rester honnête sur ce qui a été ignoré. Une suppression expirée fait changer le rapport alors que la cible n'a pas bougé : c'est une exception assumée au déterminisme, propre à la partie code et documentée comme telle. Quatre profils prédéfinis portent le référentiel et la sévérité : `default` (NIST), `rgs` (annexe B1 du référentiel français), `strict`, `quantum`.

## 7. Audit réseau (scan-endpoint)

Appel : `scan-crypto-rs scan-endpoint exemple.fr` (port 443 par défaut, option `--port`).

### 7.1 Contrôles

- Certificat : expiration (moins de 30 jours : Medium ; expiré : Critical), algorithme de signature de la feuille et des intermédiaires (SHA-1 : High ; SHA-256 et au-delà : conforme), taille des clés de la chaîne (RSA < 2048 : High), auto-signé (High), autorité émettrice inconnue (High, distinct de l'auto-signé), discordance de nom d'hôte (High), chaîne incomplète (Medium), non-conformité RFC 5280 et contrainte de base violée (Medium).
- Protocoles : SSLv3, TLS 1.0 ou TLS 1.1 acceptés : High. TLS 1.2 et TLS 1.3 acceptés : Info, mention positive.
- Suites de chiffrement : RC4, 3DES, NULL, EXPORT : High. Suites sans échange de clés éphémère, donc sans forward secrecy : Medium. Suites ECDHE (forward secrecy) : Info, mention positive. Le rapport affiche la suite la plus forte négociée et la plus faible acceptée.
- Négociation PQC : échange hybride X25519MLKEM768 accepté (détecté via la négociation `rustls` avec `prefer-post-quantum` activée) : Info, mention positive ; absence : mention dans le bloc quantique du rapport, sans sévérité, car la disponibilité dépend du serveur.
- Sonde Heartbleed (requête heartbeat malformée, lecture de la réponse) et lecture de l'extension compression TLS (CRIME) : deux sondes à coût faible, incluses dans la version 1 de l'audit TLS.

### 7.2 Note technique : l'énumération TLS

`rustls` ne négocie ni SSLv3 ni TLS 1.0/1.1, et n'implémente que des suites modernes. Il ne peut donc pas constater qu'un serveur accepte un protocole faible : on ne détecte pas ce qu'on refuse de parler. L'énumération s'appuie sur un client TLS minimal maison (ClientHello forgés, lecture des ServerHello et des alertes), mais pas en ouvrant une connexion par suite : la méthode est celle de testssl.sh, un ClientHello propose toutes les suites d'une version donnée, on lit la suite retenue par le serveur, on la retire, on recommence. Le coût est proportionnel au nombre de suites acceptées, pas au nombre de suites existantes ; la cible de 20 secondes par endpoint reste tenable.

Deuxième point : `rustls` interrompt la poignée de main dès qu'un certificat est invalide (expiré, auto-signé, autorité inconnue). Un scanner doit rapporter ces cas, pas s'arrêter : la négociation de référence utilise donc un vérificateur maison qui accepte la poignée de main, collecte la chaîne et laisse le moteur classer. `rustls` reste la référence pour la négociation saine et la validation cryptographique. Cette couche maison est la part la plus coûteuse du projet ; elle est isolée dans un module dédié de `core`, testée sans réseau contre des serveurs locaux, et ses parseurs (poignées de main, PEM, DER) sont des cibles de fuzzing en continu.

### 7.3 Déterminisme et révocation

Timeouts bornés à 5 secondes par tentative, protocoles et suites sondés dans un ordre fixe, résultats triés : deux scans d'un serveur inchangé donnent le même rapport à l'horodatage près. La vérification de révocation (OCSP ou liste de révocation de l'autorité émettrice) est hors périmètre de la v0.1 : elle exige une communication avec un tiers, sa conformité au principe local se discute, et elle sera arbitrée après la phase 4.

## 8. Rapports

### 8.1 Format natif ScanReport

Structure JSON principale :

```json
{
  "schema_version": 1,
  "id": "urn:uuid:5e7a2c41-9b6d-5f8e-a3c2-1d4b7e9f0a2c",
  "timestamp": "2026-12-06T09:00:00Z",
  "target": { "type": "code", "root": "/chemin/du/projet" },
  "scanner": { "version": "0.1.0", "rules_version": "2026-12" },
  "files_scanned": 412,
  "items": [],
  "summary": { "critical": 1, "high": 3, "medium": 2, "low": 0, "info": 8, "suppressed": 4 },
  "quantum": {
    "exposure": "long-lived",
    "at_risk": false,
    "classical_usages": 5,
    "long_lived_usages": 2,
    "pqc_ready_usages": 1,
    "migration_priorities": { "high": 2, "medium": 3, "low": 0 }
  }
}
```

L'identifiant `id` du rapport est un UUID version 5 dérivé du sous-ensemble défini en section 4, hors horodatage et hors octets de secrets. Chaque `CryptoItem` contient : un identifiant stable (règle, chemin relatif, empreinte du contexte normalisé ; pour un secret, l'empreinte exclut les octets du secret), `rule_id`, titre, sévérité (`Info`, `Low`, `Medium`, `High`, `Critical`), catégorie, algorithme concerné, état PQC (`pqc-ready`, `pqc-hybrid`, `pqc-legacy-name`, `vulnerable`, `n/a`), origine (`first-party` ou `dependency`), localisation (chemin relatif, ligne, colonne pour le code ; hôte, port pour le réseau), recommandation actionnable, référence CWE et référentiel, et `evidence` rédigé selon la catégorie (type, longueur, position pour un secret ; extrait court pour un simple motif d'algorithme). Pour l'asymétrique classique s'ajoutent : `migration` (algorithme cible NIST), `data_lifetime` (`short`, `long`, `unknown`) et `migration_priority` (`high`, `medium`, `low`), et pour toute règle jusqu'à deux `alternatives` (algorithme, condition d'usage, coût), présentes dans le rapport complet et détaillées par `--explain`, jamais imposées dans l'affichage de base.

L'exposition quantique du bloc `quantum` suit une échelle propre, distincte de la sévérité pour éviter qu'un lecteur confonde `summary.critical` et le niveau quantique :

| Champ `exposure` | Lecture |
|---|---|
| `none` | aucun asymétrique classique détecté |
| `legacy-only` | asymétrique classique limité aux données à courte durée de vie |
| `long-lived` | asymétrique classique protégeant des données de longue durée |
| `at-risk` | asymétrique cassable dès aujourd'hui au sens classique : la migration s'impose immédiatement, indépendamment de la durée de vie |

La sévérité mesure le risque classique (MD5, clé trop courte), l'exposition mesure le risque quantique (présence d'asymétrique classique et durée de vie du secret). Les deux échelles sont volontairement séparées : face à l'algorithme de Shor, RSA-1024 et RSA-4096 tombent pareillement, et c'est la sévérité qui note la faiblesse classique de RSA-1024, pas l'exposition quantique.

### 8.2 Export CBOM CycloneDX 1.6

Le mapping suit strictement le schéma 1.6 :

- un composant par algorithme distinct (dédupliqué par primitive, jeu de paramètres et OID), pas une entrée par occurrence ; les occurrences sont des références depuis le matériel et les protocoles,
- `assetType` prend ses valeurs du schéma : `algorithm`, `certificate`, `protocol`, `related-crypto-material`,
- les certificats sont des actifs `certificate` avec `certificateProperties` (sujet, émetteur, validité, algorithme de signature, format) ; `related-crypto-material` couvre les clés et matériels (privée, publique, symétrique), sans jamais porter leur valeur,
- l'origine (first-party ou dependency) accompagne les occurrences en références ; la clé de déduplication reste le triplet (primitive, jeu de paramètres, OID),
- les endpoints audités deviennent des actifs `protocol` avec `protocolProperties` (type `tls`, version, suites négociées et acceptées), émis dès la phase TLS.

Le document produit est validé dans les tests contre le JSON Schema officiel CycloneDX 1.6 et ses fichiers référencés (`spdx.schema.json`, `jsf-0.82.schema.json`), embarqués et épinglés dans `crates/core/data/cyclonedx/` (dans le crate, pas à la racine du dépôt, pour que `cargo publish` les embarque) afin que la validation ne dépende pas du réseau. Le numéro de série du CBOM est un UUID version 5 dérivé du contenu, pour que deux exports d'une même cible ne diffèrent que par l'horodatage. Le CBOM est le format d'inventaire attendu par les programmes de transition post-quantique : c'est la sortie à viser quand l'inventaire doit sortir de l'équipe sécurité.

### 8.3 Terminal et codes de retour

Sans option, le rapport s'affiche en texte : compteurs par sévérité, détections triées, recommandations, et un bloc quantique (exposition, priorités de migration). Options : `--format json|cbom|sarif|text`, `--output <fichier>`, `--quiet` (résumé en une ligne), `--explain <rule_id>` (affiche la règle, sa référence, son remède et ses alternatives avec conditions et coûts), `--baseline <rapport>` (ne s'arrête que sur les détections nouvelles, pour installer l'outil sur un dépôt existant), `--fail-severity <niveau>` (défaut `high` : les détections High et Critical font échouer le run), `--jobs <n>`. L'affichage texte par défaut ne montre que la recommandation principale : les alternatives sont une demande explicite, pas un bruit permanent.

Sémantique de `--baseline` : la comparaison se fait par identifiant de détection, avec le même `schema_version` exigé ; les suppressions s'appliquent avant la comparaison ; seules les détections absentes du rapport de référence déclenchent le seuil de `--fail-severity`.

L'export SARIF suit la version 2.1.0 : une `reportingDescriptor` par règle, un `ruleId` par résultat, le schéma SARIF épinglé dans `crates/core/data/` et validé dans les tests comme les autres formats. Le texte et les recommandations sont en français dans la v0.1 ; les noms de champs et les valeurs d'enum restent les termes techniques anglais ; l'ouverture `--lang en` est inscrite en dernière phase.

Codes de retour : 0 si aucune détection n'atteint le seuil demandé, 1 si le seuil est atteint, 2 pour une erreur d'usage (les erreurs d'arguments de `clap`, qui sortent déjà en 2), 3 pour une erreur d'exécution (chemin inexistant, cible injoignable). Ce contrat est pensé pour la chaîne d'intégration continue.

## 9. Serveur MCP

Le serveur parle MCP sur stdio via la crate `rmcp` (MIT/Apache, conforme à la politique de licences) : la spécification MCP (négociation de version, capabilities, notifications, pagination de `tools/list`, annulation, contenu structuré) est trop fine pour être réimplémentée à moitié, et les clients stricts rejettent un serveur approximatif. Il se lance par la sous-commande `scan-crypto-rs mcp` : un seul binaire publié, le crate `cli` dépend du crate `mcp`. Deux outils, aux descriptions disjonctes :

1. `crypto_scan` : `{ "target": string, "format": "summary"|"full" }`. La cible est un fichier, un dossier ou un hôte (avec port optionnel) ; `summary` (défaut) renvoie les compteurs et les 20 premières détections, `full` s'arrête au plafond de 100 avec un champ `truncated` explicite. La description de l'outil dit explicitement que le scan est local et sans réseau pour la partie code.
2. `crypto_export_cbom` : `{ "target": string }`. Écrit le CBOM dans un fichier sous la racine du projet et renvoie son chemin avec un résumé ; le CBOM complet n'est jamais renvoyé en ligne, il sature le contexte de l'assistant.

Les chemins reçus sont canonisés (résolution des liens symboliques comprise) avant contrôle, et refusés hors du projet sauf configuration explicite. Les réponses sont plafonnées (100 détections, champ `truncated` explicite), et le champ `evidence` est rédigé par défaut, plus strictement encore pour les secrets (type, longueur, position). Un agent IA qui écrit du code reçoit ainsi un garde-fou direct : l'outil signale l'asymétrique classique et propose la cible NIST, avant que le code ne parte en production.

## 10. Application graphique

Tauri v2, fenêtre unique, quatre vues : cible (glisser-déposer d'un dossier ou saisie d'un hôte), rapport (filtres par sévérité et catégorie), actions (les cinq migrations les plus urgentes, triées par priorité et effort), export (JSON, CBOM, SARIF). Aucune logique de scan dans le frontend : chaque action appelle `core` via une commande Tauri, vérifié par un test d'architecture (le crate `gui` ne dépend pas des données de règles, les commandes ne sérialisent qu'un `ScanReport`). Le frontend est du HTML/TypeScript avec Tailwind. La progression est diffusée en événements Tauri pendant le scan. Le bloc quantique est affiché en tête du rapport. La distribution assume sa dépendance hôte, créditée dans les notices tierces : installateur Windows avec amorçage WebView2, bundle macOS sur la visionneuse système, AppImage Linux embarquant WebKitGTK (obligation de reliaison LGPL assumée).

## 11. Exigences non fonctionnelles

- Performance : vitesse mesurée en fichiers par seconde et Mo/s, cible 100 000 fichiers d'environ 1 Go en moins de 30 secondes sur un portable à 8 cœurs ; un endpoint en moins de 20 secondes. Mesures sur un moteur CI épinglé (processeur connu), avec un garde-fou de non-régression, et le chiffre publié au README.
- Tests : règles testées en table (une entrée par règle et par contre-exemple), corpus étiqueté avec seuils chiffrés (rappel et précision par catégorie), rapports d'or comparés champ à champ pour chaque fixture et chaque format, schéma CBOM et ses dépendances embarqués, tests TLS contre des serveurs locaux, aucun accès réseau dans les tests et corpus vendés au dépôt, tests MCP avec un client simulé, compilation sans la feature `network` testée en CI.
- Non-divulgation des secrets, testée automatiquement : les octets du secret d'un fixture et leurs sous-chaînes de 6 caractères et plus sont recherchés dans toutes les surfaces produites (sorties standard et d'erreur, `--quiet`, fichier `--output`, JSON, CBOM, SARIF, journaux, messages de panique).
- Fuzzing : les parseurs exposés à des entrées non fiables (poignées de main TLS, PEM et DER, règles TOML) sont des cibles `cargo-fuzz`, avec limites de taille et de profondeur.
- Qualité : `rustfmt`, `clippy -D warnings`, MSRV figée sur 1.94 (`rust-version`) et `deny.toml` de `cargo-deny` installés dès la première phase, avec la règle que toute nouvelle dépendance passe par la CI.
- Chaîne d'approvisionnement : `cargo-deny` (licences MIT, Apache-2.0, BSD, ISC et MPL-2.0 acceptées ; GPL et AGPL refusées), `cargo-audit` en CI (le rapprochement CVE sur les dépendances de l'outil lui-même, distinct de la cible scannée, reste en périmètre). La base d'avis RustSec consultée par ces deux outils est la seule sortie réseau des jobs CI, autorisée explicitement et documentée comme telle.
- Distribution signée : sommes SHA-256 et signature minisign pour chaque archive, compilation verrouillée (`--locked`) et dépendances vendées pour des livrables reproductibles, notarisation Apple pour macOS (Developer ID, `notarytool`).
- Installation : une archive par plateforme (Linux x86-64, Windows, macOS) publiée avec chaque release ; `cargo install scan-crypto-rs` fonctionne aussi, ce qui suppose la publication sur crates.io du crate `scan-crypto-core` puis du binaire `scan-crypto-rs` (les deux noms sont vérifiés disponibles et réservés en première phase).
- Documentation : README en français avec cinq exemples de commandes couvrant les usages courants, un fichier par format de sortie, notices tierces (gitleaks, reliaison LGPL de WebKitGTK) tenues dès la première phase.

## 12. Hors périmètre

Pas de rapprochement CVE sur les dépendances de la cible : d'autres outils le font, et un export SBOM, qui permettrait à ces outils de reprendre l'inventaire crypto, reste une décision ouverte, pas un engagement. Pas de correction automatique du code. Pas d'analyse de trafic réseau passif. Pas de service en ligne ni de base de résultats. Pas d'analyse inter-procédurale (les indices inter-fichiers restent en Low à confirmer). Pas d'audit de l'historique Git : une clé supprimée du dernier commit reste dans l'historique, l'outil ne regarde que l'état courant, et ce choix est documenté pour éviter le sentiment de couverture. La vérification de révocation est hors v0.1 (arbitrage après la phase TLS). L'outil ne remplace pas une analyse de risque formelle : il fournit l'inventaire et les priorités, la décision de migration reste à l'organisation.

## 13. Glossaire

- CBOM : inventaire cryptographique d'un logiciel, standardisé par CycloneDX 1.6 (`cryptoProperties`).
- SARIF : format d'échange de résultats d'analyse statique, compris par GitHub Code Scanning et GitLab.
- PQC : cryptographie post-quantique. Standards NIST : ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), FN-DSA (FIPS 206, en cours) et HQC (sélectionné, standard attendu).
- Hybridation : combinaison d'un algorithme classique éprouvé et d'un algorithme post-quantique dans un même échange ou une même signature ; recommandée par l'ANSSI et le BSI partout, sauf pour les signatures fondées sur les hachés.
- Forward secrecy : propriété d'un échange de clés où la compromission d'une clé privée de long terme ne déchiffre pas les sessions passées.
- Récolter maintenant, déchiffrer plus tard : capturer des données chiffrées aujourd'hui pour les déchiffrer quand la cassure deviendra praticable.
- MCP : protocole ouvert qui expose des outils à un assistant IA, typiquement sur stdio.
- Détection (finding) : un résultat individuel produit par une règle, localisé et sévérisé.
