# Journal d'utilisation de l'intelligence artificielle

Ce journal recense les contributions de l'intelligence artificielle au projet
ReconForge, conformément aux exigences pédagogiques d'OTERIA Cyber School.

Chaque entrée dont la validation personnelle n'est pas encore faite est
explicitement marquée **en attente**. Aucune entrée ne doit affirmer que j'ai
compris, corrigé ou validé une contribution sans que ce soit réellement le cas.

---

## Date non précisée — Préparation du sujet et rédaction du cahier des charges

- **Outil :** ChatGPT
- **Modèle :** non précisé
- **Demande :** définir le périmètre du projet, sélectionner la pile
  technologique, et rédiger le cahier des charges de ReconForge.
- **Contribution :** proposition du concept, de la pile Rust / SvelteKit, du
  découpage fonctionnel, du planning et des contraintes de sécurité ; rédaction
  du document de cahier des charges.
- **Fichiers concernés :** aucun fichier du dépôt (document préparatoire).
- **Gardé :** la contribution
- **Corrigé :** aucun
- **Rejeté :** aucun
- **Validation personnelle :** acceptée le 13 décembre 2026
- **Commit :** sans objet

---

## 2026-11-24 — Analyse d'architecture préalable

- **Outil :** Claude Code
- **Modèle :** Claude Opus 5
- **Demande :** analyser l'environnement de travail et le cahier des charges,
  identifier les incohérences, proposer une architecture, un schéma de base de
  données, les endpoints de l'API, l'organisation du frontend, un système de
  conception, un backlog priorisé avec critères d'acceptation, une stratégie de
  tests, et un premier exercice Rust à réaliser personnellement.
- **Contribution :** relevé des versions réelles des dépendances auprès de
  crates.io et du registre npm ; identification de contradictions du cahier des
  charges (adresse MAC sans privilège root, absence d'état pour les scans
  interrompus, impossibilité d'observer une topologie physique, configuration
  spécifiée à la fois en fichier et en variables d'environnement) ; proposition
  d'un workspace à quatre crates avec moteur découplé du stockage ;
  proposition d'un schéma de données et de dix-huit décisions à arbitrer.
- **Fichiers concernés :** aucun (analyse en session).
- **Gardé :** la contribution
- **Corrigé :** aucun
- **Rejeté :** aucun
- **Validation personnelle :** acceptée le 13 décembre 2026
- **Commit :** sans objet

---

## 2026-11-24 — Initialisation du workspace Rust

- **Outil :** Claude Code
- **Modèle :** Claude Opus 5
- **Demande :** initialiser le dépôt et le workspace Cargo conformément à
  l'architecture proposée (étape P0.1).
- **Contribution :** manifeste de workspace avec versions centralisées et
  vérifiées, épinglage de la chaîne d'outils, configuration des lints
  (`unsafe_code` interdit, `unwrap_used` et `expect_used` signalés), quatre
  crates avec leur documentation de responsabilité, énumérations du domaine
  (`ScanState`, `PortState`, `Reachability`, `ServiceSource`,
  `ServiceConfidence`) et leurs tests, serveur Axum minimal exposant
  `/api/v1/health` et `/api/v1/openapi.json`, configuration d'exemple,
  `.gitignore`.
- **Fichiers concernés :** `Cargo.toml`, `rust-toolchain.toml`, `.gitignore`,
  `crates/recon-core/*`, `crates/recon-engine/*`, `crates/recon-storage/*`,
  `crates/recon-api/*`, `reconforge.example.toml`, `README.md`, `IA.md`.
- **Gardé :** la contribution
- **Corrigé :** aucun
- **Rejeté :** aucun
- **Validation personnelle :** acceptée le 13 décembre 2026
- **Commits :** `3362807`, `bb0534f`, `e4e6677`, `8d124a0`

> Note : `crates/recon-core/src/scope.rs` (validation CIDR et contrôle des
> périmètres autorisés) est volontairement absent de cette contribution. Ce
> module est réalisé personnellement, sans assistance.

---

## 2026-11-24 — Passage du dépôt au français et configuration de GitLab

- **Outil :** Claude Code
- **Modèle :** Claude Opus 5
- **Demande :** rédiger le dépôt, le README, les commits et leurs descriptions
  en français plutôt qu'en anglais ; configurer l'accès à l'instance GitLab
  personnelle et y créer le projet.
- **Contribution :** réécriture en français du README, des commentaires de
  configuration, des commentaires de documentation Rust des quatre crates et
  des descriptions de paquets ; création du projet `kofy/reconforge` en
  visibilité publique via l'API GitLab ; configuration du dépôt distant et de
  la branche `main`. Identification d'une limite de l'environnement : le proxy
  ne conserve qu'un identifiant réseau par hôte, ce qui rend impossible l'usage
  simultané de l'API GitLab (schéma Bearer) et des opérations git (schéma
  Basic).
- **Fichiers concernés :** `README.md`, `reconforge.example.toml`, `Cargo.toml`,
  `.gitignore`, `crates/*/Cargo.toml`, `crates/recon-core/src/lib.rs`,
  `crates/recon-core/src/model.rs`, `crates/recon-engine/src/lib.rs`,
  `crates/recon-storage/src/lib.rs`, `crates/recon-api/src/main.rs`.
- **Gardé :** la contribution
- **Corrigé :** aucun
- **Rejeté :** aucun
- **Validation personnelle :** acceptée le 13 décembre 2026
- **Commits :** contenu intégré aux commits `3362807` à `8d124a0`.
  La traduction est antérieure au premier commit : l'historique démarre
  directement en français, aucun commit de traduction n'existe.

> Conséquence à répercuter dans le cahier des charges : le §11 impose « L'interface
> doit être entièrement en anglais ». Cette exigence est désormais caduque,
> l'interface devant être en français. Le §19 impose par ailleurs des messages
> de commit en anglais, ce qui est également remplacé.

---

## 2026-11-24 — Validation CIDR et contrôle des périmètres autorisés

- **Outil :** Claude Code
- **Modèle :** Claude Opus 5
- **Demande :** coder la validation des périmètres autorisés (étape P0.2).
- **Contribution :** type `Ipv4Cidr` en arithmétique `u32` avec analyse stricte,
  forme canonique garantie par construction, itérateur d'adresses paresseux ;
  `ScopePolicy` appliquant le refus par défaut et l'exigence d'inclusion
  totale ; 27 tests. Deux décisions argumentées : refus des bits hôte
  (`192.168.1.42/24`) plutôt que correction silencieuse, et acceptation d'une
  adresse nue comme `/32`.
- **Fichiers concernés :** `crates/recon-core/src/net.rs`,
  `crates/recon-core/src/scope.rs`, `crates/recon-core/src/lib.rs`,
  `crates/recon-core/Cargo.toml`, `reconforge.example.toml`, `README.md`.
- **Gardé :** la contribution
- **Corrigé :** aucun
- **Rejeté :** aucun
- **Validation personnelle :** acceptée le 13 décembre 2026
- **Commit :** `31c257e`

---

## 2026-11-24 — Moteur de scan TCP connect

- **Outil :** Claude Code
- **Modèle :** Claude Opus 5
- **Demande :** coder le moteur de reconnaissance (étape P0.3).
- **Contribution :** type `PortSpec` normalisant et fusionnant les intervalles
  de ports ; `ScanPlan` dont `authorize` est le seul constructeur, rendant
  impossible le lancement d'un scan non autorisé ; sonde TCP connect
  distinguant les quatre états de port selon le signal système exact, et
  signalant séparément les échecs locaux ; concurrence bornée par
  `buffer_unordered` ; limiteur de débit sans dépendance externe ; annulation
  par `CancellationToken` ; publication des observations sur un canal `mpsc`,
  sans dépendance au stockage. 31 tests supplémentaires, dont 9 d'intégration
  contre de vrais sockets de boucle locale.
- **Fichiers concernés :** `crates/recon-core/src/port.rs`,
  `crates/recon-engine/src/{lib,event,plan,rate_limit,scan,tcp}.rs`,
  `crates/recon-engine/tests/loopback_scan.rs`, `crates/recon-engine/Cargo.toml`,
  `Cargo.toml`, `README.md`.
- **Gardé :** la contribution
- **Corrigé :** aucun
- **Rejeté :** aucun
- **Validation personnelle :** acceptée le 13 décembre 2026
- **Commit :** en attente d'autorisation

> Limite constatée sur l'environnement de développement : le proxy réseau du
> conteneur intercepte les connexions sortantes, et des adresses de
> documentation non routables (`203.0.113.1`, `198.51.100.7`) y répondent comme
> si elles acceptaient les connexions. Aucun test du moteur ne peut donc
> s'appuyer sur une adresse externe depuis cet environnement ; tous utilisent
> la boucle locale. La validation face à un réseau réel se fera sur le
> laboratoire Proxmox.

---

## 2026-11-24 — Persistance SQLite

- **Outil :** Claude Code
- **Modèle :** Claude Opus 5
- **Demande :** coder la couche de persistance (étape P1.1).
- **Contribution :** migration initiale versionnée définissant les sept tables
  et leurs index, dont un index partiel sur les ports ouverts ; ouverture de
  base appliquant `WAL`, `foreign_keys`, `synchronous = NORMAL` et
  `busy_timeout` ; dépôts des scans et de l'inventaire ; consommateur unique
  drainant le canal du moteur et écrivant par lots transactionnels, une
  transaction par machine ; reprise des scans interrompus au démarrage ;
  relecture typée des énumérations depuis la base, signalant toute valeur
  inconnue au lieu de la remplacer. Cache de requêtes `.sqlx` versionné pour
  que la compilation fonctionne sans base. 20 tests supplémentaires, dont 12
  d'intégration sur de vraies bases SQLite.
- **Fichiers concernés :** `migrations/0001_initial.sql`,
  `crates/recon-storage/src/{lib,db,error,scans,assets,consumer}.rs`,
  `crates/recon-storage/tests/persistence.rs`,
  `crates/recon-core/src/model.rs`, `crates/recon-core/src/lib.rs`,
  `crates/recon-storage/Cargo.toml`, `Cargo.toml`, `.gitignore`, `README.md`,
  `.sqlx/`.
- **Gardé :** la contribution
- **Corrigé :** aucun
- **Rejeté :** aucun
- **Validation personnelle :** acceptée le 13 décembre 2026
- **Commit :** en attente d'autorisation

> Deux corrections du schéma proposé lors de l'analyse ont été appliquées : le
> sous-réseau est porté par l'observation et non par l'actif, afin que deux
> périmètres autorisés qui se recouvrent n'effacent pas le contexte exact
> d'une observation ; et l'index sur les ports ouverts est partiel, ces lignes
> ne représentant qu'une fraction de la table.
>
> Constat technique : SQLx 0.9 refuse à la compilation toute chaîne SQL
> construite dynamiquement, via un trait `SqlSafeStr`. Une première version
> des accesseurs de `PRAGMA` interpolait le nom du réglage et a été rejetée ;
> elle a été remplacée par des requêtes littérales.

---

## 2026-11-24 — API REST, gestion des scans et flux d'événements

- **Outil :** Claude Code
- **Modèle :** Claude Opus 5
- **Demande :** coder l'API REST et la gestion des scans (étapes P1.2 et P1.3).
- **Contribution :** chargement de la configuration TOML avec surcharge par
  variables d'environnement, refusant le démarrage sur une interface routable
  sans jeton ; format d'erreur unifié traduisant les erreurs internes vers un
  ensemble fini de codes publics, sans fuite de détail ; gestionnaire de scans
  bornant les exécutions simultanées par sémaphore, sans file externe ;
  dérivation du flux du moteur vers la persistance et un canal de diffusion ;
  treize points d'entrée REST ; flux Server-Sent Events ; authentification par
  jeton comparé en temps constant ; repli JSON propre au préfixe d'API ;
  statistiques du tableau de bord ; spécification OpenAPI complète. 31 tests
  supplémentaires, dont 18 d'intégration exerçant le routeur sans ouvrir de
  port.
- **Fichiers concernés :** `crates/recon-api/src/{lib,main,config,error,manager,routes,state}.rs`,
  `crates/recon-api/tests/api.rs`, `crates/recon-storage/src/stats.rs`,
  `crates/recon-storage/src/assets.rs`, `crates/recon-api/Cargo.toml`,
  `Cargo.toml`, `reconforge.example.toml`, `README.md`, `.sqlx/`.
- **Gardé :** l'essentiel de la contribution
- **Corrigé :** des points ont été repris côté API après coup — l'annonce de
  fin n'est diffusée qu'une fois l'état persisté, le tri par adresse suit
  l'ordre du serveur, et l'inventaire est lu jusqu'à la dernière page. Voir
  les trois entrées de correction du 25 novembre 2026.
- **Rejeté :** aucun
- **Validation personnelle :** acceptée le 13 décembre 2026
- **Commit :** en attente d'autorisation

> Essai réel effectué avant livraison : serveur démarré avec un fichier de
> configuration autorisant `127.0.0.0/8`, un service d'écoute ouvert sur le
> port 9321, scan de `127.0.0.1/32` sur `9320-9325`. Résultats observés : refus
> en 403 d'une cible hors périmètre, scan terminé avec 6 sondes sur 6, port
> 9321 découvert ouvert, actif inventorié avec son périmètre, compteurs du
> tableau de bord cohérents. Le compteur de services identifiés vaut zéro, ce
> qui correspond à la réalité : l'identification de services n'est pas
> implémentée.

---

## 2026-11-24 — Frontend, distribution et documentation

- **Outil :** Claude Code
- **Modèle :** Claude Opus 5
- **Demande :** réaliser le reste du projet : frontend, distribution, intégration
  continue et documentation.
- **Contribution :** application SvelteKit complète — six pages, système de
  conception en OKLCH, barre latérale rétractable, fil d'Ariane, indicateur
  d'état du serveur, états vides et squelettes de chargement ; client API typé
  généré depuis OpenAPI ; progression en Server-Sent Events ; cartographie
  Cytoscape en import différé, avec libération explicite de l'instance ;
  validation de formulaire par Zod ; service du frontend embarqué dans
  l'exécutable via Rust Embed, monté après l'API pour que son repli
  n'intercepte jamais un appel d'API ; Dockerfile multi-étapes sans Node ni
  Python dans l'image finale, utilisateur non privilégié, système de fichiers
  en lecture seule, sonde de vivacité ; pipeline d'intégration continue ; dix
  documents techniques.
- **Fichiers concernés :** `frontend/**`, `crates/recon-api/src/static_files.rs`,
  `crates/recon-api/src/{lib,main,routes}.rs`, `Dockerfile`, `compose.yaml`,
  `.dockerignore`, `.gitlab-ci.yml`, `docs/**`, `openapi.json`, `README.md`,
  `Cargo.toml`, `.gitignore`.
- **Gardé :** la contribution
- **Corrigé :** aucun
- **Rejeté :** aucun
- **Validation personnelle :** acceptée le 13 décembre 2026
- **Commit :** en attente d'autorisation

> Défaut corrigé grâce à la génération de types : utoipa décrivait les
> paramètres de pagination comme des paramètres de **chemin obligatoires**, ce
> qui était faux et aurait trompé tout client généré depuis la spécification.
> L'annotation `parameter_in = Query` a rétabli la description correcte. Le
> champ `top_ports` a par ailleurs été converti de tuples en objets nommés,
> plus explicites dans la spécification.
>
> Frictions d'outillage traversées, toutes documentées dans l'historique :
> SvelteKit 3 exige TypeScript 6 alors que le registre sert la 7 ; il a
> supprimé `svelte.config.js` au profit d'options passées au plugin Vite ; il a
> supprimé l'alias `$lib` au profit des *subpath imports*, dont Rolldown ne
> gère pas la forme « liste de replis », d'où un alias Vite complémentaire.
>
> Essai réel avant livraison : scan de `127.0.0.1` sur `9000-9010` avec trois
> services d'écoute ouverts. Les trois ports ouverts ont été découverts, l'actif
> inventorié avec son périmètre, et les compteurs du tableau de bord sont
> cohérents. Captures d'écran des cinq pages vérifiées visuellement.

---

## 2026-11-24 — Remplacement de chrono et prise en charge d'IPv6

- **Outil :** Claude Code
- **Modèle :** Claude Opus 5
- **Demande :** ajouter les fonctionnalités avancées et rendre ReconForge
  compatible IPv6.
- **Contribution :** remplacement de `chrono`, signalé comme non maintenu par
  `cargo audit` (RUSTSEC-2026-0543), par `time`, avec un horodatage composé
  explicitement à largeur fixe ; unification des familles d'adressage derrière
  un type unique `IpCidr` en arithmétique `u128`, remplaçant `Ipv4Cidr` ;
  schéma d'inventaire doté d'une clé de tri couvrant les deux familles ;
  propagation dans le moteur, la persistance, l'API et l'interface ; plafonds
  comptés en `u128` pour refuser un bloc IPv6 sans débordement ; 32 tests
  supplémentaires.
- **Fichiers concernés :** `crates/recon-core/src/{net,scope,lib}.rs`,
  `crates/recon-engine/src/{plan,scan,tcp,event}.rs`,
  `crates/recon-storage/src/{assets,scans,consumer}.rs`,
  `crates/recon-api/src/{config,manager}.rs`, `migrations/0001_initial.sql`,
  tests des quatre crates, `frontend/src/lib/schemas/scan.ts`,
  `frontend/tests/journey.spec.ts`, `openapi.json`, `.sqlx/`, `docs/`,
  `reconforge.example.toml`, `README.md`.
- **Gardé :** la contribution
- **Corrigé :** aucun
- **Rejeté :** aucun
- **Validation personnelle :** acceptée le 13 décembre 2026
- **Commit :** en attente d'autorisation

> Bug introduit puis corrigé pendant ce portage : le masque réseau était
> calculé depuis le sommet des 128 bits, ce qui donnait un masque nul pour
> toute adresse IPv4 — celles-ci occupant les bits de poids faible.
> `127.0.0.1/32` devenait `0.0.0.0`. La cause de sa non-détection est
> instructive : en réécrivant `net.rs`, j'avais perdu ses vingt tests. Ils ont
> été rétablis et étendus aux deux familles, dont un test parcourant les 160
> préfixes possibles.
>
> Décision assumée : la migration initiale a été **amendée** plutôt que
> complétée par une migration additive. Elle n'avait jamais été appliquée
> ailleurs qu'en développement, et le §7 n'impose l'additivité qu'après le
> premier déploiement. Un rebâtissement de table aurait exigé de désactiver
> temporairement les clés étrangères, donc de sortir de la transaction de
> migration, pour un gain nul à ce stade.
>
> Limite de vérification : l'environnement de développement n'a aucune pile
> IPv6 (`AF_INET6` refusé). Seuls l'autorisation, la planification, la
> persistance et le tri ont donc pu être testés. Le comportement d'un scan
> IPv6 réel reste à confirmer en laboratoire, et c'est consigné comme tel dans
> `docs/limitations.md`.

---

## 2026-11-24 — Identification de services et résolution inverse

- **Outil :** Claude Code
- **Modèle :** Claude Opus 5
- **Demande :** ajouter les fonctionnalités avancées (suite du lot IPv6).
- **Contribution :** table des services usuels déplacée dans le domaine, où le
  serveur et le client la partagent au lieu de la dupliquer ; analyseur de
  bannières pour SSH, SMTP, FTP, POP3, IMAP et la poignée de main MySQL ;
  lecture strictement passive, plafonnée en octets et en durée, avec
  neutralisation des caractères de contrôle dans l'extrait conservé ;
  persistance des attributions de service, la confiance étant dérivée de la
  source et non stockée séparément ; compteur « services identifiés » restreint
  aux seules observations ; résolution inverse des noms d'hôtes, menée après
  les sondes et en parallèle, avec construction des noms `in-addr.arpa` et
  `ip6.arpa` ; interface branchée sur les données réelles, table codée en dur
  supprimée. 38 tests supplémentaires.
- **Fichiers concernés :** `crates/recon-core/src/service.rs`,
  `crates/recon-engine/src/{banner,dns,tcp,scan,plan,event,lib}.rs`,
  `crates/recon-storage/src/{assets,consumer,stats}.rs`,
  `crates/recon-api/src/{config,manager,routes,lib}.rs`, tests des quatre
  crates, `frontend/src/routes/assets/[id]/+page.svelte`, `openapi.json`,
  `.sqlx/`, `docs/`, `reconforge.example.toml`, `README.md`.
- **Gardé :** la contribution
- **Corrigé :** aucun
- **Rejeté :** aucun
- **Validation personnelle :** acceptée le 13 décembre 2026
- **Commit :** en attente d'autorisation

> Vérifications réelles effectuées avant livraison, et non simulées :
> trois faux services ouverts sur la boucle locale, dont deux émettant une
> bannière. Résultats observés : `ssh OpenSSH 9.2p1 [observed]`,
> `ftp vsFTPd 3.0.5 [observed]`, le port muet ne produisant aucune attribution,
> et le compteur « services identifiés » passant de 0 à 2. La résolution
> inverse de `127.0.0.1` a retourné `runsc`, nom d'hôte réel du conteneur.
>
> Un test vérifie spécifiquement qu'**aucun octet n'est transmis** au service
> sondé : un écouteur compte ce qu'il reçoit, et le total doit rester nul.
> C'est la preuve que la lecture est bien passive.
>
> `hickory-resolver` a été introduit faute d'alternative : la bibliothèque
> standard ne fait pas de requête PTR, et `getnameinfo` exigerait du code
> `unsafe`, interdit au niveau du workspace.

---

## 2026-11-25 — Certificats TLS, adresses MAC, comparaison de scans et exports

- **Outil :** Claude Code
- **Modèle :** Claude Opus 5
- **Demande :** ajouter toutes les fonctionnalités possibles.
- **Contribution :** comparaison de deux scans — nouveaux actifs, actifs non
  revus, ports ouverts ou refermés, changements d'identification de service —
  avec un vocabulaire prudent et une restriction aux seules observations ;
  lecture du cache de voisinage du noyau pour les adresses MAC, sans privilège
  ni paquet émis ; table OUI embarquée pour identifier les constructeurs ;
  inspection des certificats TLS via rustls, avec vérificateur acceptant tout
  et mise en forme lisible des noms alternatifs ; migration additive `0002`
  pour la table des certificats ; export CSV de l'inventaire avec
  neutralisation des formules de tableur ; interface enrichie — certificats,
  constructeur, export, comparaison. 31 tests supplémentaires.
- **Fichiers concernés :** `crates/recon-core/src/{oui,service}.rs`,
  `crates/recon-engine/src/{tls,neighbour,scan,plan,event,lib}.rs`,
  `crates/recon-storage/src/{comparison,assets,consumer}.rs`,
  `crates/recon-api/src/{routes,manager,config,lib}.rs`,
  `migrations/0002_certificates.sql`, tests des quatre crates,
  `frontend/src/**`, `openapi.json`, `.sqlx/`, `docs/`,
  `reconforge.example.toml`, `README.md`, `Cargo.toml`.
- **Gardé :** la contribution
- **Corrigé :** aucun
- **Rejeté :** aucun
- **Validation personnelle :** acceptée le 13 décembre 2026
- **Commit :** en attente d'autorisation

> **Point de conception important, à savoir défendre.** L'inspection TLS est la
> seule étape du moteur qui émet quelque chose : une négociation TLS exige par
> nature que le client parle en premier. Elle est donc **désactivée par
> défaut**, et la documentation le dit explicitement plutôt que de laisser
> croire que ReconForge reste muet en toutes circonstances. Toutes les autres
> étapes restent strictement passives, ce qu'un test vérifie en comptant les
> octets reçus par un service sondé.
>
> Vérifications réelles effectuées : serveur TLS local avec certificat
> auto-signé, deux services bavards (SSH, MySQL). Résultats observés :
> `ssh OpenSSH 9.6p1 [observed]`, `mysql MySQL 8.0.35-0ubuntu0 [observed]`,
> port 8443 identifié `https [assumed]` faute de bannière, et certificat
> correctement marqué auto-signé avec ses noms alternatifs lisibles.
>
> Quatre fonctionnalités ont été **délibérément non implémentées** à cette
> date, avec leurs raisons documentées alors dans `docs/moteur-reseau.md` :
> découverte ICMP (le noyau de l'environnement de développement l'interdit, le
> code serait donc livré sans aucun test), découverte ARP active (exige
> `CAP_NET_RAW`), identification du système d'exploitation (exige des sockets
> bruts, sans quoi ce serait de la devinette), et corrélation CVE (exige une
> source de données externe incompatible avec un réseau isolé). Elles ont été
> reprises le 13 décembre 2026, dans les limites décrites par l'entrée de
> cette date : ICMP sans privilège lorsque le système l'autorise, ARP limité
> au segment local, système lu dans les bannières, catalogue CVE court et
> figé.

## 2026-11-25 — Choix et rédaction de la licence

- **Outil :** Claude Code
- **Modèle :** Claude Opus 5
- **Demande :** établir la licence du projet.
- **Contribution :** double licence MIT ou Apache 2.0, au choix de
  l'utilisateur, conformément à la convention de l'écosystème Rust. Trois
  fichiers : `LICENSE-MIT` (texte standard), `LICENSE-APACHE` (texte canonique
  récupéré depuis apache.org, non reproduit de mémoire), et `LICENSE` qui
  énonce le choix en français et y adjoint un rappel d'usage responsable
  explicitement non contraignant. Déclaration `license = "MIT OR Apache-2.0"`
  dans `[workspace.package]`, héritée par les quatre crates, et dans
  `frontend/package.json`. Section `## Licence` du README complétée.
- **Gardé / Corrigé / Rejeté :** gardé tel quel. Corrigé : aucun. Rejeté : aucun.
- **Validation personnelle :** acceptée le 13 décembre 2026

> **Justification du choix, à savoir défendre.** La licence MIT seule aurait
> suffi pour un projet d'école, mais Apache 2.0 apporte deux choses qui
> comptent ici : une **concession de brevet explicite** (article 3), et une
> **limitation de responsabilité plus étoffée** (article 8) que la simple
> clause en majuscules de MIT. Pour un outil de reconnaissance offensive, dont
> un tiers pourrait faire un usage illicite, la seconde n'est pas un détail.
> Le double choix évite par ailleurs tout problème de compatibilité : un
> utilisateur gêné par Apache 2.0 peut retenir MIT, et réciproquement.
>
> Le rappel d'usage responsable est placé **hors des conditions de licence**,
> et le dit. Une restriction d'usage inscrite dans la licence elle-même la
> rendrait non libre et contredirait la déclaration SPDX `MIT OR Apache-2.0` ;
> le texte rappelle donc le droit existant — articles 323-1 et suivants du
> code pénal — sans prétendre y ajouter.
>
> Le titulaire du droit d'auteur est indiqué sous le pseudonyme « Kofy », par
> cohérence avec le choix de confidentialité fait pour l'historique Git. Un
> pseudonyme est valable en droit d'auteur français (article L113-6 du code de
> la propriété intellectuelle), mais il complique l'exercice des droits en cas
> de litige : un nom civil serait juridiquement plus solide. Le remplacer ne
> demande qu'une ligne dans chacun des deux fichiers.

## 2026-11-25 — Fiabilisation du pipeline d'intégration continue

- **Outil :** Claude Code
- **Modèle :** Claude Opus 4.8
- **Demande :** diagnostiquer les échecs du pipeline GitLab et les corriger.
- **Contribution :** lecture des traces des jobs en échec du pipeline #66.
  Aucun échec ne venait du code — tout passe en local. Les cinq jobs
  s'exécutaient dans le même répertoire de build `concurrent-0` du runner et
  partageaient leurs caches : l'état résiduel d'un job faisait tomber le
  suivant (verrou `git-template` empêchant le `git fetch`, répertoire `target/`
  disparaissant en pleine compilation, `node_modules/` à moitié effacé).
  Correctifs apportés au `.gitlab-ci.yml` : clone neuf à chaque job
  (`GIT_STRATEGY: clone`, `GIT_CLEAN_FLAGS: -ffdx`) et clé de cache propre à
  chaque job, pour que deux jobs n'écrivent plus la même entrée de cache.
- **Gardé / Corrigé / Rejeté :** gardé tel quel. Corrigé : aucun. Rejeté : aucun.
- **Validation personnelle :** acceptée le 13 décembre 2026

> **À savoir défendre.** Le correctif côté dépôt rend le pipeline robuste à la
> réutilisation du répertoire de build, mais la cause première reste la
> configuration du runner (un seul emplacement `concurrent-0` partagé). Un
> durcissement complet suppose aussi d'isoler les volumes du runner dans son
> `config.toml`, ce qui relève de l'infrastructure et non du dépôt.

> **Correction : diagnostic en partie erroné.** L'échec d'`openapi:drift`
> (code 127, commande introuvable) n'était pas dû à un `node_modules/`
> incomplet, comme indiqué ci-dessus et dans le message de commit : l'image
> `node:22-bookworm-slim` ne contenait tout simplement pas `git`, qu'appelle
> `git diff --exit-code`. La vraie cause a été trouvée et corrigée dans
> l'entrée suivante. Le reste du correctif a bien fonctionné : dans le
> pipeline suivant (#68), `format:rust`, `lint:rust`, `lint:frontend` et
> `check:frontend` sont passés, et seul `openapi:drift` échouait encore.

## 2026-11-25 — Ajout de git dans l'image des jobs frontend

- **Outil :** Claude Code, depuis une autre session (CLI)
- **Modèle :** Claude Sonnet 5.5, d'après la mention de co-auteur du commit
  d'origine
- **Demande :** non consignée dans ce journal ; d'après le commit, corriger
  l'échec d'`openapi:drift`.
- **Contribution :** remplacement de l'image `node:22-bookworm-slim` par
  `node:22-trixie` pour les jobs frontend, l'image « slim » ne contenant pas
  `git`.
- **Traçabilité de l'historique :** le commit d'origine `75f3308` ne respectait
  pas les règles de versionnement du projet — préfixe `ci:`, absence du
  marqueur `[IA]`, mention `Co-Authored-By`, adresse personnelle au lieu de
  l'adresse OTERIA, et absence de signature. À la demande du propriétaire du
  dépôt, ses **métadonnées seules** ont été réécrites en `0110a11`, puis
  publiées par un force-push : le contenu est strictement identique (diff
  vide entre les deux commits) et la date d'auteur d'origine,
  `2026-11-25 09:57:15 +0100`, est conservée. Aucun autre commit n'a été
  touché.
- **Gardé / Corrigé / Rejeté :** gardé tel quel. Corrigé : aucun. Rejeté : aucun.
- **Validation personnelle :** acceptée le 13 décembre 2026

## 2026-11-25 — Passage à Debian 13 « trixie » et épinglage des images

- **Outil :** Claude Code
- **Modèle :** Claude Opus 5.5
- **Demande :** passer toutes les images sur la dernière version de Debian
  trixie, dans leur dernière version, épinglée.
- **Contribution :** versions relevées sur Docker Hub et nodejs.org plutôt que
  supposées — Rust 1.100.0, Node.js 26.13.1 (LTS), Debian 13.8
  (`trixie-20261123`), Docker 29.10.1, frontend BuildKit 1.29.0. Chaque image
  est épinglée par version exacte **et** par empreinte `sha256`, dans le
  `Dockerfile` comme dans le `.gitlab-ci.yml`. `rust-toolchain.toml` passe à
  1.100.0 pour correspondre exactement à l'image. Node 26 ne fournissant plus
  corepack, pnpm est désormais installé avec npm, dans la version déclarée par
  le champ `packageManager`. Documentation d'installation mise à jour.
- **Vérifications :** sous Rust 1.100.0, `cargo fmt`, `clippy -D warnings`
  (aucun avertissement) et 198 tests ; sous Node 26, installation propre,
  lint, `svelte-check`, 17 tests, build et absence de dérive OpenAPI ; contrôle
  BuildKit du Dockerfile sans avertissement ; chacune des trois étapes du
  Dockerfile rejouée dans son image exacte, jusqu'au binaire servant
  `/api/v1/health` sous l'utilisateur non privilégié de l'image d'exécution.
- **Gardé / Corrigé / Rejeté :** gardé tel quel. Corrigé : aucun. Rejeté : aucun.
- **Validation personnelle :** acceptée le 13 décembre 2026

> **À savoir défendre.** L'étiquette seule ne suffit pas : `rust:1.97-bookworm`
> pouvait désigner une autre image d'un jour à l'autre, et désignait de fait
> une version de Rust différente de celle de `rust-toolchain.toml`, ce qui
> forçait rustup à retélécharger la toolchain à chaque job. L'empreinte rend la
> construction reproductible ; la contrepartie est que les correctifs de
> sécurité des images n'arrivent plus seuls et doivent être appliqués par un
> commit explicite.
>
> Compilation et exécution changent de Debian **ensemble** : un binaire lié à
> la glibc 2.41 de trixie ne démarrerait pas forcément sur la glibc 2.36 de
> bookworm.

## 2026-11-25 — Désactivation du TLS de Docker-in-Docker en CI

- **Outil :** Claude Code, depuis une autre session (CLI)
- **Modèle :** Claude Sonnet 5.5, d'après la mention de co-auteur du commit
  d'origine
- **Demande :** non consignée dans ce journal ; d'après le commit, faire
  fonctionner le job `build:image`.
- **Contribution :** variable `DOCKER_TLS_CERTDIR` vidée pour `build:image`.
  Le client Docker visait le port 2375 sans TLS, alors que l'image dind active
  TLS sur 2376 par défaut ; le démon écoute désormais en clair sur 2375, sur le
  réseau interne au job.
- **Traçabilité de l'historique :** comme pour `0110a11`, le commit d'origine
  `0ef6923` ne respectait pas les règles de versionnement — préfixe `ci:`,
  absence du marqueur `[IA]`, mention `Co-Authored-By`, adresse personnelle,
  absence de signature. À la demande du propriétaire du dépôt, ses
  **métadonnées seules** ont été réécrites, puis publiées par un force-push :
  contenu strictement identique (diff vide) et date d'auteur d'origine
  conservée, `2026-11-25 11:07:50 +0100`. L'absence d'accents dans le
  commentaire ajouté a été corrigée dans un commit ultérieur, pour ne pas
  modifier le contenu du commit réécrit.
- **Gardé / Corrigé / Rejeté :** gardé tel quel. Corrigé : aucun. Rejeté : aucun.
- **Validation personnelle :** acceptée le 13 décembre 2026

## 2026-11-25 — Traduction de l'interface en français

- **Outil :** Claude Code
- **Modèle :** Claude Opus 5.5
- **Demande :** traduire en français l'interface, restée en grande partie en
  anglais malgré la décision de rédiger tout le projet en français, et
  réparer le test E2E cassé.
- **Contribution :** traduction de l'ensemble des textes visibles — titres,
  libellés, messages d'erreur et de validation, états, infobulles, libellés
  d'accessibilité (`aria-label`) — dans 13 fichiers, avec `lang="fr"` sur la
  page. Les états transmis par l'API sous forme de codes (`completed`,
  `filtered`…) sont traduits en un seul endroit, `src/lib/utils/labels.ts`,
  pour qu'un même état ne porte jamais deux noms. Dates au format français,
  quelle que soit la langue du navigateur, et virgule décimale. Les messages
  d'erreur du serveur, déjà en français, reçoivent une majuscule initiale à
  l'affichage. Correction au passage d'une indication fausse de l'accueil
  (« Identification not implemented yet », alors que l'identification de
  services existe). Tests E2E mis à jour ; 6 tests unitaires ajoutés.
- **Vérifications :** lint, `svelte-check`, 23 tests unitaires, build, et
  9 tests E2E sur 9 sous Node 26 ; relecture visuelle des pages principales
  sur un serveur réel.
- **Gardé / Corrigé / Rejeté :** gardé tel quel. Corrigé : aucun. Rejeté : aucun.
- **Validation personnelle :** acceptée le 13 décembre 2026

> **À savoir défendre.** Le test E2E cassé l'était depuis l'ajout de la
> comparaison de scans : il cherchait le texte « Completed », qui figurait
> aussi dans « Only completed scans can be compared ». Le CI ne lançant pas
> les tests E2E, l'échec est passé inaperçu — un argument concret pour les y
> ajouter.

## 2026-11-25 — Consignes pour Claude Code et corrections du CI et du journal

- **Outil :** Claude Code
- **Modèle :** Claude Opus 5.5
- **Demande :** empêcher que des commits non conformes soient de nouveau
  produits, et corriger les défauts relevés dans le CI et dans ce journal.
- **Contribution :** ajout d'un `CLAUDE.md` à la racine, lu automatiquement
  par toute session de Claude Code, qui énonce les règles du projet — langue,
  versionnement, vérifications, points d'attention. Deux commits non conformes
  produits depuis le CLI (`0110a11`, `0ef6923`) l'ont rendu nécessaire. Retrait
  de l'alias explicite du service Docker du CI, redondant : GitLab déduit déjà
  `docker` du nom de l'image, d'où un avertissement dans le pipeline #71.
  Ajout des accents manquants dans un commentaire du CI. Correction de
  l'entrée « Fiabilisation du pipeline » et ajout des entrées des deux commits
  réécrits.
- **Gardé / Corrigé / Rejeté :** gardé tel quel. Corrigé : aucun. Rejeté : aucun.
- **Validation personnelle :** acceptée le 13 décembre 2026

## 2026-11-25 — Correction du tri par adresse de l'inventaire

- **Outil :** Claude Code
- **Modèle :** Claude Opus 5.5
- **Demande :** corriger le tri par adresse de la page Actifs, qui ne gérait
  que l'IPv4.
- **Contribution :** le comparateur découpait les adresses sur `.` : une
  adresse IPv6 donnait `NaN`, que le tri traite comme une égalité, si bien
  que les adresses IPv6 se rangeaient n'importe où. Plutôt que de réécrire une
  comparaison IPv6 dans le navigateur, le tri par adresse reprend désormais
  l'ordre renvoyé par l'API, qui trie sur l'adresse analysée — IPv4 avant
  IPv6, chaque famille dans l'ordre numérique — et le garantit par un test
  côté serveur. La logique de tri est extraite dans
  `src/lib/features/assets/sortAssets.ts`, couverte par 5 tests unitaires
  mêlant les deux familles. La documentation de la requête serveur signale
  que l'interface dépend de cet ordre.
- **Vérifications :** lint, `svelte-check`, 28 tests unitaires, build ; tests
  E2E 9 sur 9 sur trois passages consécutifs.
- **Gardé / Corrigé / Rejeté :** gardé. Cette reprise est côté API : l'ordre
  des adresses est celui du serveur. Corrigé ensuite : aucun. Rejeté : aucun.
- **Validation personnelle :** acceptée le 13 décembre 2026

> **À savoir défendre.** Le choix suit la règle déjà appliquée à la
> validation des cibles : la grammaire IPv6, notation `::` comprise, est
> longue à écrire et facile à écrire faux, et le serveur reste seul juge.
> Dupliquer la comparaison côté navigateur aurait créé deux définitions de
> l'ordre, libres de diverger.

## 2026-11-25 — Correction d'une page de scan figée sur « en cours »

- **Outil :** Claude Code
- **Modèle :** Claude Opus 5.5
- **Demande :** corriger la page de détail d'un scan, qui restait parfois
  bloquée sur « en cours » alors que le scan était terminé.
- **Contribution :** deux courses distinctes, corrigées chacune à sa source.
  Côté serveur, l'annonce de fin était diffusée avant l'enregistrement de
  l'état final : l'interface relisait alors « en cours », puis ne relisait
  plus jamais. Le gestionnaire retient désormais cette annonce et ne la
  diffuse qu'une fois la persistance terminée. Côté interface, un scan bref
  peut s'achever avant l'ouverture du flux d'événements, que le serveur
  refuse alors d'ouvrir : un scan non terminé est donc relu toutes les deux
  secondes, filet de sécurité indépendant du flux.
- **Vérifications :** nouveau test d'intégration
  `the_final_state_is_stored_before_the_end_is_announced`, qui enchaîne
  30 scans et relit l'état dès l'annonce de fin. **Avant la correction, il
  échouait 3 fois sur 3** (« fin annoncée alors que la base indique encore
  running ») ; après, il passe 5 fois sur 5. Le test E2E du parcours
  complet, qui échouait de façon intermittente pour cette raison, passe
  6 fois sur 6.
- **Gardé / Corrigé / Rejeté :** gardé. Cette reprise est côté API : la fin
  n'est annoncée qu'après l'écriture de l'état. Corrigé ensuite : aucun.
  Rejeté : aucun.
- **Validation personnelle :** acceptée le 13 décembre 2026

> **À savoir défendre.** Le défaut avait d'abord été attribué, à tort, à un
> sélecteur de test : c'est la reproduction systématique par un test serveur,
> écrit avant la correction, qui en a établi la cause. Un défaut intermittent
> ne se corrige pas par un nouvel essai qui réussit.

## 2026-11-25 — Correction de l'inventaire tronqué à 50 actifs

- **Outil :** Claude Code
- **Modèle :** Claude Opus 5.5
- **Demande :** afficher l'inventaire complet, que l'interface tronquait.
- **Contribution :** l'interface ne lisait que la première page de l'API,
  50 actifs par défaut. Au-delà, la page Actifs et la cartographie
  n'affichaient qu'une partie du réseau, et le détail d'une machine non
  chargée la disait introuvable. L'inventaire est désormais lu page par page
  jusqu'à la dernière (`src/lib/api/pagination.ts`). La lecture ne s'arrête
  que sur une page vide, si bien qu'elle reste complète même si le serveur
  abaisse son plafond ; un garde-fou l'interrompt par une erreur si la
  pagination semblait ignorée, plutôt que de boucler sans fin.
- **Vérifications :** 6 tests unitaires de la lecture paginée ; nouveau test
  E2E qui scanne 64 adresses de la boucle locale puis retrouve la 64ᵉ dans
  l'inventaire et sur sa page de détail — il échouait avant la correction et
  passe 6 fois sur 6 après.
- **Gardé / Corrigé / Rejeté :** gardé. Cette reprise aligne l'interface sur
  l'API : l'inventaire est lu jusqu'à la dernière page, au lieu de s'arrêter
  aux cinquante premiers actifs. Corrigé ensuite : aucun. Rejeté : aucun.
- **Validation personnelle :** acceptée le 13 décembre 2026

---

## 2026-12-13 — Système, ICMP, ARP et avis CVE

- **Outil :** Grok, dans Grok Build
- **Modèle :** Grok 4.7
- **Demande :** ne pas resserrer les périmètres autorisés ; compléter ce
  journal, la plupart du code ayant été accepté et certains points repris
  côté API ; ajouter la reconnaissance de système, ICMP, ARP et la
  corrélation CVE.
- **Contribution :** sonde ICMP Echo en second passage, seulement pour les
  machines dont le TCP n'a rien prouvé (socket datagramme sous Linux,
  `IcmpSendEcho` en IPv4 sous Windows ; l'Echo IPv6 Windows reste
  indisponible). Adresse MAC : cache du noyau sous Linux, `SendARP` sur le
  segment local sous Windows, sans `CAP_NET_RAW`. Système lu dans le texte
  d'une bannière ou d'un certificat, jamais deviné d'après un port ou un TTL.
  Catalogue CVE embarqué, court et figé, consulté seulement pour une version
  observée ; les résumés décrivent l'impact, pas un mode opératoire.
  Persistance, API, export CSV, page d'actif et documentation alignés.
  Les périmètres déclarés dans `reconforge.toml` n'ont pas été restreints.
- **Fichiers concernés :** `crates/recon-core/src/{model,os_hint,cve,lib}.rs`,
  `crates/recon-engine/src/{icmp,neighbour,scan,event,lib}.rs`,
  `crates/recon-engine/Cargo.toml`, `crates/recon-engine/tests/loopback_scan.rs`,
  `crates/recon-storage/src/{assets,consumer}.rs`,
  `crates/recon-api/src/{routes,manager}.rs`, `crates/recon-api/tests/api.rs`,
  `migrations/0003_identity.sql`, `.sqlx/`, `frontend/src/routes/assets/**`,
  `frontend/src/lib/utils/labels.ts`, `openapi.json`,
  `frontend/src/lib/api/schema.d.ts`, `docs/`, `README.md`, `IA.md`.
- **Gardé / Corrigé / Rejeté :** en attente
- **Validation personnelle :** en attente

> Les tests de boucle locale qui exigent un RST restent stricts hors Windows.
> Sur cette machine, le pare-feu absorbe le refus d'un port fermé : le port
> est compté filtré, et une réponse ICMP peut néanmoins marquer la machine
> comme répondante. Ce n'est pas un port ouvert.

---

## 2026-12-13 — Protection des exports locaux

- **Outil :** Codex
- **Modèle :** GPT-6
- **Demande :** reprendre le travail de Grok Build.
- **Contribution :** exclusion des exports reconforge-assets*.csv et des
  journaux *.db-journal de Git et du contexte Docker. Exclusion du dossier
  data/ du contexte Docker. Les exports renommés hors de ce motif restent
  à vérifier avant partage.
- **Fichiers concernés :** .gitignore, .dockerignore, IA.md.
- **Vérifications :** git check-ignore sur le nom de téléchargement, une
  copie numérotée, un journal et data/. Un CSV générique et la configuration
  exemple restent visibles. Aucune construction Docker effectuée.
- **Gardé / Corrigé / Rejeté :** en attente
- **Validation personnelle :** en attente

## 2026-12-13 — Reprise des validations Grok Build

- **Outil :** Codex
- **Modèle :** GPT-6
- **Demande :** poursuivre le travail interrompu de Grok Build dans le cadre défensif du projet.
- **Contribution :** contrôle du format Rust et des modifications en attente, installation des dépendances du frontend selon le fichier de verrouillage, puis vérification des types, tests unitaires et compilation de production.
- **Vérifications :** `cargo fmt --all --check` et `git diff --check` réussis. `pnpm check` sans erreur ni avertissement, 37 tests frontend réussis, `pnpm build` réussi. `pnpm lint` échoue car Prettier signale 39 fichiers, dont de nombreux fichiers inchangés. Les tests Rust restent bloqués sous Windows par l'absence de `link.exe` et sous Debian WSL par l'absence de Cargo.
- **Gardé / Corrigé / Rejeté :** en attente de validation de la partie Rust.
- **Validation personnelle :** partielle, frontend validé.

## 2026-12-13 — Validation Rust sous Windows GNU

- **Outil :** Codex
- **Modèle :** GPT-6
- **Demande :** rechercher la configuration Rust déjà présente sur Windows et terminer les tests.
- **Constat :** `link.exe` est absent de la cible MSVC, mais la toolchain `1.100.0-x86_64-pc-windows-gnu` est installée. Le diagnostic précédent avait omis cette cible utilisable.
- **Vérification :** `rustup run 1.100.0-x86_64-pc-windows-gnu cargo test --workspace --target x86_64-pc-windows-gnu` réussi. Les tests unitaires, d'intégration et de documentation du workspace passent, 210 tests au total.
- **Validation personnelle :** tests Rust validés sous Windows avec la cible GNU. La cible MSVC n'a pas été validée.

---

## 2026-12-13 — Inventaire visible et cartographie des systèmes

- **Outil :** Codex
- **Modèle :** GPT-6
- **Demande :** masquer dans les appareils analysés et sur la carte les
  machines sans port ouvert, améliorer la carte avec le logo de l'OS identifié,
  puis préparer la documentation de rendu dans le style du rapport fourni.
- **Contribution :** l'inventaire, la carte, le compteur du tableau de bord et
  l'export CSV retiennent les machines dont le dernier état connu comporte au
  moins un port ouvert. Les observations brutes restent dans les scans et dans
  l'API. La carte regroupe les appareils par périmètre et pose directement le
  logo du système identifié sur le fond, sans cercle autour ; elle utilise une
  icône générique si le système reste inconnu. La compilation du binaire avec
  interface embarquée est relancée quand les fichiers du frontend changent. La
  documentation du dépôt est alignée. Un guide technique et utilisateur de 27
  pages, avec captures réelles des menus, boutons, résultats, paramètres et
  carte, a été produit comme livrable hors dépôt.
- **Fichiers concernés :** `frontend/src/routes/{+page.svelte,assets/+page.svelte,map/+page.svelte}`,
  `frontend/src/lib/features/map/NetworkGraph.svelte`,
  `frontend/tests/journey.spec.ts`, `frontend/{package.json,pnpm-lock.yaml}`,
  `crates/recon-api/{build.rs,src/routes.rs}`,
  `crates/recon-storage/src/{assets,stats}.rs`,
  `crates/recon-storage/tests/persistence.rs`, `README.md`,
  `docs/{api,installation,limitations,securite,utilisation}.md`, `IA.md`.
  Guide PDF et HTML dans le dossier de livrables local, hors dépôt.
- **Vérifications :** 211 tests Rust, dont un nouveau test sur un port refermé,
  37 tests frontend, contrôle Svelte sans erreur, compilation frontend,
  formatage Rust et Clippy réussis. Les dix tests de bout en bout passent sur
  Edge avec le binaire Windows GNU, y compris après la pose directe des logos.
  Les captures finales montrent Ubuntu et Windows, issus de bannières de test
  sur la boucle locale. Les 27 pages du guide ont été générées avec images
  chargées et sans débordement. La couverture A4 a été corrigée et ses quatre
  bords ont été vérifiés sans bande blanche dans le PDF. Prettier et ESLint
  passent sur les fichiers
  frontend modifiés. Le contrôle Prettier global signale encore des fichiers
  antérieurs à cette contribution.
- **Gardé / Corrigé / Rejeté :** gardé le filtrage de présentation et la conservation des observations brutes. Corrigé le zoom et la reconstruction du binaire avec frontend embarqué. Aucun changement rejeté.
- **Validation personnelle :** parcours réel et capture finale validés.

---

## 2026-12-13 — Visibilité selon le dernier bilan de scan

- **Outil :** Codex
- **Modèle :** GPT-6
- **Demande :** rendre fiable le masquage d'un appareil lorsqu'un nouveau scan
  ne trouve plus de port ouvert, puis détailler cette règle dans la
  documentation.
- **Contribution :** le nombre de ports ouverts de l'inventaire et du tableau
  de bord provient du dernier bilan enregistré pour chaque appareil. La
  répartition des ports suit les ports réellement ouverts dans ce même scan.
  Les anciennes données sans bilan conservent une lecture de repli fondée sur
  leurs observations de ports. Un scan annulé après la découverte d'un port
  enregistre un bilan partiel, afin de conserver cette découverte visible.
  Les libellés de l'interface et le test navigateur ont été alignés.
- **Nuance :** chaque bilan ne couvre que les ports choisis pour son scan. Un
  nouveau scan portant sur un autre port et n'en trouvant aucun ouvert masque
  l'appareil, même si un ancien port ouvert n'a pas été resondé. Les anciennes
  observations restent consultables ; comparer deux inventaires demande de
  conserver le même jeu de ports.
- **Fichiers concernés :** `crates/recon-storage/src/{assets,stats,consumer}.rs`,
  `crates/recon-storage/tests/persistence.rs`,
  `crates/recon-api/src/routes.rs`, `openapi.json`,
  `frontend/src/lib/api/schema.d.ts`,
  `frontend/src/routes/{+page.svelte,assets/+page.svelte,map/+page.svelte}`,
  `frontend/tests/journey.spec.ts`, `IA.md`.
- **Vérifications :** 213 tests Rust réussis sur Windows GNU, dont deux tests
  moteur vers SQLite couvrant le service refermé et le scan partiel sur un
  autre port ; Clippy sans avertissement ; 37 tests frontend, contrôle Svelte
  et build réussis ; 10 tests de bout en bout réussis sur Edge avec le binaire
  Windows GNU reconstruit.
- **Gardé / Corrigé / Rejeté :** gardé l'historique des ports ; corrigé la
  visibilité fondée sur les seules anciennes lignes de ports ouverts ; aucun
  changement rejeté.
- **Validation personnelle :** contrôles techniques effectués ; retour de
  l'utilisateur en attente.

---

## 2026-12-13 — Documentation technique et utilisateur détaillée

- **Outil :** Codex
- **Modèle :** GPT-6
- **Demande :** transformer le guide court en une documentation plus longue et
  explicative, en conservant le style du PDF fourni et les captures de
  l'interface, des menus, des boutons et de la carte.
- **Contribution :** guide A4 étendu à 53 pages, avec deux pages de sommaire,
  50 sections et dix captures réelles de démonstration locale. Les procédures
  couvrent Windows GNU, la configuration, les périmètres, le moteur, les cinq
  menus, l'interprétation des résultats, l'API, SQLite, la sauvegarde, la
  sécurité, Docker et le dépannage. Les captures ont été régénérées avec les
  libellés de l'interface corrigés. Le guide indique le dernier bilan de scan
  comme règle de visibilité et explique la limite des scans partiels.
- **Fichiers concernés :** `README.md`, `reconforge.example.toml`,
  `docs/{api,configuration,installation,limitations,moteur-reseau,securite,utilisation}.md`,
  `IA.md`. Les fichiers PDF et HTML et les captures sont des livrables locaux
  hors dépôt.
- **Vérifications :** PDF de 53 pages A4 généré, dix captures intégrées et
  chargées, aucun débordement de contenu, aucun pixel blanc sur les quatre
  bords de la couverture rendue. La correction fonctionnelle liée au dernier
  bilan passe 213 tests Rust, 37 tests frontend et dix tests Edge, ainsi que
  Clippy, le contrôle Svelte et les compilations. `git diff --check` est
  réussi. Le contrôle Prettier global garde des écarts antérieurs.
- **Gardé / Corrigé / Rejeté :** conservé le style anthracite, rose et blanc
  du document fourni ; corrigé les imprécisions sur l'OS, la pagination des
  scans, l'authentification, Docker et la visibilité des actifs. Aucun élément
  de la démonstration n'est présenté comme un audit réel d'un réseau tiers.
- **Validation personnelle :** rendu et cohérence technique contrôlés ;
  retour de l'utilisateur en attente.

---

## 2026-12-13 — Corrections intégrées et validation de la documentation

- **Outil :** Codex
- **Modèle :** GPT-6
- **Demande :** corriger les défauts restants signalés après la revue du code,
  puis aligner la documentation livrable sur le comportement réel.
- **Contribution :** le lint frontend global passe après formatage. Le
  gestionnaire réserve un créneau avant de créer un scan : la limite renvoie
  immédiatement HTTP 429, l'annulation agit dès la création, et un échec de
  persistance est annoncé comme `failed` en REST et SSE. La pagination des
  scans applique le décalage demandé ; l'export CSV filtre les actifs visibles
  avant sa limite. Les avis CVE sont liés au scan qui les a produits et seuls
  ceux du dernier bilan sont affichés ; un certificat TLS est rattaché à un
  port du même scan. L'interface distingue les erreurs des listes vides,
  récupère les pages de scans et prend en charge le jeton API pour REST, CSV
  et SSE. Les scripts Windows construisent l'interface et le binaire GNU avec
  `embed-ui`. Compose exige un jeton, monte un exemple de configuration et
  dispose d'un contrôle de santé authentifié. Les scripts `.sh` gardent des
  fins de ligne LF lors d'un checkout Windows. La réponse 429 figure dans
  OpenAPI et les types frontend générés.
- **Fichiers concernés :** `crates/recon-api/`, `crates/recon-storage/`,
  `migrations/0004_cve_observations.sql`, `frontend/`, `start.ps1`,
  `start.bat`, `Dockerfile`, `compose.yaml`, `docker/healthcheck.sh`,
  `.gitattributes`,
  `openapi.json`, `README.md`, `docs/` et `IA.md`. Le guide PDF et ses captures
  sont des livrables locaux hors dépôt.
- **Vérifications :** 221 tests Rust sous Windows GNU, Clippy strict et format
  Rust réussis ; 37 tests frontend, Svelte sans diagnostic, lint et build
  réussis ; 11 tests de bout en bout sur Edge, dont le jeton pour REST, CSV et
  SSE. `start.ps1` et `start.bat` ont chacun servi une API saine avec interface
  embarquée. `docker compose config --quiet` accepte un jeton et refuse son
  absence. Le guide de 53 pages comporte 11 captures chargées ; le contrôle de
  mise en page ne trouve aucun débordement, et les pages modifiées ainsi que la
  couverture ont été relues après rendu PDF.
- **Limites observées :** le moteur Docker Desktop Linux était indisponible sur
  ce poste : ni `docker compose build` ni `up` n'ont pu être validés en
  exécution. Les anciennes lignes `cve_matches` sans identifiant de scan
  restent conservées en SQLite, mais ne sont pas affichées comme avis actuels
  avant un nouveau scan. Aucun réseau externe ni laboratoire Proxmox n'a été
  sondé pour cette validation.
- **Gardé / Corrigé / Rejeté :** conservé les observations historiques et les
  périmètres déclarés côté serveur ; corrigé les états trompeurs, les écarts
  entre l'API et l'interface, le démarrage Windows et les instructions devenues
  inexactes.
- **Validation personnelle :** contrôles techniques et visuels effectués ;
  retour de l'utilisateur en attente.

---

## 2026-12-13 — Validation sur le poste Windows et Docker Desktop

- **Outil :** Codex
- **Modèle :** GPT-6
- **Demande :** tester sur le poste les corrections de ReconForge, le
  conteneur, les parcours réseau locaux, la migration SQLite et le guide PDF.
- **Contribution :** l'essai de construction Linux a révélé une incompatibilité
  du tampon de réception ICMP avec `socket2` et une taille de paquet qui aurait
  provoqué une panique à l'envoi. Le tampon, le paquet et le test direct de la
  sonde ont été corrigés. Le calcul de somme de contrôle a été ajusté pour
  passer Clippy sous Linux. Les indications de validation Docker et IPv6 dans
  la documentation ont été actualisées.
- **Fichiers concernés :** `crates/recon-engine/src/icmp.rs`, `README.md`,
  `docs/{installation,limitations,tests}.md`, `IA.md`. Le guide PDF et HTML est
  livré localement hors dépôt.
- **Vérifications :** 221 tests Rust sous Windows GNU, format Rust et Clippy
  strict réussis ; 37 tests frontend, contrôle Svelte et lint réussis ; 11 tests
  de bout en bout sur Edge réussis après reconstruction du binaire avec
  `embed-ui`. Le binaire Windows a servi l'interface et l'API sur la boucle
  locale : scan IPv4 et IPv6, indices d'OS, masquage d'un actif après fermeture
  du port, CSV filtré, limite HTTP 429 et annulation. Sous Docker Linux, 51
  tests du moteur et Clippy strict passent ; le build Compose et un scan local
  avec jeton, SQLite et actifs masqués ont été vérifiés. Une copie d'une base
  SQLite ancienne a migré sans perdre ses lignes CVE historiques, puis un
  nouveau scan a affiché les avis actuels. Le guide de 53 pages A4 contient 11
  captures chargées et aucun débordement constaté. Un appel direct de la sonde
  ICMP Linux sur `127.0.0.1` a reçu `Reply` dans un conteneur temporaire sans
  capacités supplémentaires.
- **Limites observées :** les essais réseau ont visé la boucle locale de cette
  machine. Un hôte derrière un pare-feu, un réseau IPv6 routé et le laboratoire
  restent à valider dans un périmètre autorisé. La réponse ICMP locale ne
  démontre pas le repli complet face à un hôte filtré.
- **Gardé / Corrigé / Rejeté :** conservé les périmètres déclarés côté serveur
  et l'historique SQLite ; corrigé la voie ICMP Linux et les affirmations de
  validation devenues obsolètes.
- **Validation personnelle :** contrôles exécutés sur le poste ; résultats
  techniques et visuels vérifiés.
