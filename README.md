# ReconForge

Plateforme de reconnaissance réseau offensive et de cartographie d'actifs.

ReconForge automatise les premières phases d'un audit de sécurité autorisé :
découverte des machines, scan de ports TCP, identification des services,
inventaire centralisé des actifs et cartographie réseau interactive. Le moteur
de reconnaissance est écrit intégralement en Rust à partir de sockets
asynchrones : ce n'est pas une surcouche de `nmap`, et aucun processus externe
n'est lancé.

> **Usage strictement autorisé.** ReconForge est destiné aux réseaux dont vous
> êtes propriétaire ou pour lesquels vous disposez d'une autorisation écrite
> d'audit. Scanner une infrastructure tierce sans autorisation est illégal dans
> la plupart des juridictions. Les périmètres autorisés sont déclarés côté
> serveur dans le fichier de configuration, et toute cible située en dehors est
> rejetée.

---

## État du projet

Projet académique (OTERIA Cyber School, B2 2026/2027). **L'outil est fonctionnel** pour la présentation et les tests sur périmètres autorisés.

| Composant | État |
|---|---|
| Workspace Cargo, outillage, énumérations du domaine | Terminé |
| Validation des périmètres autorisés (CIDR) | Terminé |
| Moteur : scan TCP connect, concurrence bornée, annulation | Terminé |
| Identification de services par lecture passive de bannières | Terminé |
| Adresses MAC et identification des constructeurs | Terminé |
| Sonde ICMP pour les machines muettes en TCP | Terminé |
| Système d'exploitation lu dans les bannières | Terminé |
| Avis CVE sur un catalogue embarqué, incomplet | Terminé |
| Inspection des certificats TLS (désactivée par défaut) | Terminé |
| Comparaison de scans et détection des changements | Terminé |
| Export CSV de l'inventaire | Terminé |
| Résolution inverse des noms d'hôtes | Terminé |
| Persistance SQLite : schéma, migrations, écrivain unique | Terminé |
| API REST, SSE, authentification, configuration | Terminé |
| Frontend SvelteKit : six pages, temps réel, cartographie | Terminé |
| Binaire autonome et intégration continue | Terminé |
| Déploiement Docker avec interface authentifiée | Implémenté ; validation Docker en laboratoire à effectuer |

Le déploiement Docker dispose d'une configuration Compose, d'un contrôle de
santé authentifié et d'une saisie du jeton dans l'interface. Son exécution sur
le réseau du laboratoire reste à valider.

## Architecture

Un workspace Cargo composé de quatre crates :

```
              recon-core        modèles métier, types partagés, validation
            /            \
   recon-engine        recon-storage
            \            /      moteur de scan  |  persistance SQLite
              recon-api         API REST Axum, SSE, service du frontend
```

`recon-engine` ne dépend **pas** de `recon-storage`. Le moteur transmet ses
observations par un canal, et c'est la couche API qui décide de ce qui est
persisté. C'est ce qui rend le moteur testable sans base de données, et ce qui
permet au même flux d'événements d'alimenter à la fois le stockage et la
progression affichée en direct dans le navigateur.

## Prérequis

- Rust 1.100.0 (épinglé dans `rust-toolchain.toml` ; `rustup` l'installe à la
  première compilation)
- Aucun privilège root. Le moteur utilise des sockets TCP ordinaires.
- Node.js et pnpm servent uniquement à **compiler** le frontend, jamais à
  l'exécuter en production.

## Compilation et lancement

### Linux / macOS

Les scripts de démarrage et `cargo run` lancent l'API sans interface
embarquée. Pour servir l'interface, compiler d'abord le frontend puis le
backend avec `--features embed-ui` comme indiqué dans
[l'installation](docs/installation.md).

```bash
./start.sh
# ou directement :
cargo run -p recon-api
```

### Windows

La voie testée sur ce poste est PowerShell avec la cible Rust GNU. Le script
construit l'interface, compile le serveur avec `embed-ui`, puis le lance :

```powershell
.\start.ps1
```

Pour effectuer les étapes manuellement depuis la racine du dépôt :

```powershell
pnpm --dir frontend install --frozen-lockfile
pnpm --dir frontend build
$env:SQLX_OFFLINE = 'true'
rustup run 1.100.0-x86_64-pc-windows-gnu cargo build -p recon-api --features embed-ui --target x86_64-pc-windows-gnu
if (-not (Test-Path reconforge.toml)) { Copy-Item reconforge.example.toml reconforge.toml }
.\target\x86_64-pc-windows-gnu\debug\recon-api.exe
```

Ne recopier le fichier d'exemple que si le fichier local n'existe pas déjà.
`start.bat` effectue les mêmes étapes depuis l'invite de commandes. Les deux
scripts choisissent la cible GNU : la cible MSVC par défaut réclame ici
`link.exe`, absent de ce poste.

Le serveur écoute sur `127.0.0.1:8080`. Vérifier qu'il répond :

```bash
curl http://127.0.0.1:8080/api/v1/health
```

Consulter les périmètres autorisés :

```bash
curl http://127.0.0.1:8080/api/v1/scopes
```

Lancer un scan :

```bash
curl -X POST http://127.0.0.1:8080/api/v1/scans -H 'Content-Type: application/json' -d '{"target":"127.0.0.1/32","ports":"8080"}'
```

Suivre sa progression en direct :

```bash
curl -N http://127.0.0.1:8080/api/v1/scans/<identifiant>/events
```

Consulter l'inventaire brut via l'API :

```bash
curl http://127.0.0.1:8080/api/v1/assets
```

L'interface affiche les appareils dont le dernier bilan de scan comporte au
moins un port ouvert. Un scan partiel sur d'autres ports remplace ce bilan.
Les machines sans port ouvert restent dans l'historique des scans et dans la réponse
brute de l'API. La carte montre ces mêmes appareils avec le logo du système
lorsqu'il a été identifié dans une bannière. L'export CSV de l'interface ne
contient que les appareils affichables.

La spécification complète de l'API est servie à
`http://127.0.0.1:8080/api/v1/openapi.json`.

Compilation optimisée :

```bash
cargo build --release
```

## Configuration

Copiez `reconforge.example.toml` vers `reconforge.toml` et adaptez-le. Le
fichier d'exemple documente chaque option. Le chemin peut être imposé par la
variable `RECONFORGE_CONFIG`.

**Sans fichier de configuration, aucun périmètre n'est autorisé** et toute
cible est refusée. C'est délibéré : la sécurité de l'outil ne doit pas
dépendre d'un oubli.

Trois clés sont surchargeables par l'environnement, pour les déploiements en
conteneur : `RECONFORGE__SERVER__LISTEN`, `RECONFORGE__SERVER__TOKEN` et
`RECONFORGE__STORAGE__PATH`.

Deux règles sont structurelles et ne peuvent pas être désactivées par
configuration :

- Le serveur écoute sur la boucle locale par défaut, et refuse de démarrer sur
  une interface routable sans jeton d'authentification.
- Les périmètres autorisés proviennent uniquement du fichier de configuration.
  L'API les expose en lecture seule : aucun endpoint ne permet d'en créer, d'en
  modifier ou d'en supprimer un.

## Tests et vérifications

```bash
cargo fmt --all -- --check
```

```bash
cargo clippy --workspace --all-targets -- -D warnings
```

```bash
cargo test --workspace
```

```bash
cargo audit
```

Les requêtes SQL sont vérifiées à la compilation contre le schéma réel. Le
cache `.sqlx/` est versionné, si bien qu'une compilation sans base de données
— en intégration continue comme dans l'image Docker — fonctionne sans
configuration. Après toute modification d'une requête ou du schéma :

```bash
DATABASE_URL="sqlite://$PWD/dev.db" cargo sqlx prepare --workspace -- --all-targets
```

Frontend :

```bash
pnpm --dir frontend check
```

```bash
pnpm --dir frontend lint
```

```bash
pnpm --dir frontend test
```

Les tests de bout en bout s'exécutent contre le vrai binaire, frontend embarqué :

```bash
pnpm --dir frontend build && cargo build -p recon-api --features embed-ui
```

```bash
pnpm --dir frontend test:e2e
```

Sous Windows sur ce poste, utiliser la cible GNU et `SQLX_OFFLINE=true` pour
les commandes Rust ; [docs/tests.md](docs/tests.md) donne la suite complète.

## Limites connues

- IPv4 et IPv6 sont pris en charge. La pile IPv6 étant absente de
  l'environnement de développement, le comportement réseau en IPv6 n'a pu être
  vérifié que structurellement : autorisation, planification, persistance et
  tri. Le comportement d'un scan IPv6 réel doit être confirmé en laboratoire.
- La découverte d'hôtes repose sur des sondes TCP. Une machine allumée mais
  n'écoutant sur aucun des ports sondés peut répondre à une sonde ICMP ; une
  absence de réponse ne prouve jamais qu'elle est éteinte. Les vues d'actifs
  ne montrent que les adresses dont le dernier bilan contient un port ouvert.
- Les adresses MAC proviennent du voisinage local : cache noyau sous Linux,
  `SendARP` pour IPv4 sous Windows. Elles ne couvrent pas les machines au-delà
  d'un routeur.
- La cartographie regroupe les actifs par périmètre autorisé. Il s'agit d'un
  regroupement **logique**, et non d'une topologie physique observée, qu'un
  scan TCP connect ne permet pas de révéler.
- L'état « filtré » n'est pas couvert de bout en bout par les tests : le
  reproduire exigerait un filtre réseau, donc les privilèges que le moteur se
  refuse à demander. La traduction des erreurs système est vérifiée
  unitairement, et le comportement réel devra être confirmé sur le laboratoire
  Proxmox, face à un pare-feu.
- Le scan TCP connect achève la poignée de main à trois temps : il est visible
  dans les journaux de la cible. C'est un choix assumé pour un outil d'audit
  autorisé, et non une limite à contourner.

## Documentation

| Document | Contenu |
|---|---|
| [docs/architecture.md](docs/architecture.md) | Découpage en crates, flux d'un scan, choix écartés |
| [docs/installation.md](docs/installation.md) | Compilation, Docker, premier lancement |
| [docs/configuration.md](docs/configuration.md) | Fichier TOML, variables d'environnement |
| [docs/utilisation.md](docs/utilisation.md) | Interface, ligne de commande, lecture des résultats |
| [docs/moteur-reseau.md](docs/moteur-reseau.md) | TCP Connect, états de port, concurrence, annulation |
| [docs/api.md](docs/api.md) | Points d'entrée, codes d'erreur, définition des compteurs |
| [docs/securite.md](docs/securite.md) | Refus par défaut, périmètres, authentification, privilèges |
| [docs/laboratoire.md](docs/laboratoire.md) | Plan de validation Proxmox — **à compléter par des mesures réelles** |
| [docs/tests.md](docs/tests.md) | Commandes, répartition, ce qui n'est pas couvert |
| [docs/limitations.md](docs/limitations.md) | Limites connues, toutes assumées |

## Licence

Double licence, au choix : [MIT](LICENSE-MIT) ou [Apache 2.0](LICENSE-APACHE).
C'est la convention de l'écosystème Rust — la licence MIT est brève et
permissive, la licence Apache 2.0 ajoute une concession de brevet explicite et
une limitation de responsabilité plus étoffée.

Toute contribution est réputée placée sous cette même double licence.

Un rappel d'usage responsable accompagne la licence dans [LICENSE](LICENSE). Il
n'est pas une condition de licence et ne restreint aucun droit : il rappelle ce
que la loi impose déjà.

## Utilisation de l'intelligence artificielle

Les contributions produites avec l'assistance d'une IA sont documentées dans
[`IA.md`](IA.md) et signalées par le marqueur `[IA]` dans l'historique des
commits.
