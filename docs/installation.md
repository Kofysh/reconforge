# Installation

L'exécutable natif est la méthode vérifiée de bout en bout sur ce poste.
Compose fournit aussi un démarrage avec jeton et interface authentifiée ; sa
configuration est décrite plus bas.

## Prérequis

| Outil | Version | Nécessaire pour |
|---|---|---|
| Rust | 1.100.0 | Compiler le backend. `rustup` l'installe à la première compilation grâce à `rust-toolchain.toml` |
| Node.js | 26 (LTS) | Compiler le frontend — **jamais à l'exécution** |
| pnpm | 10.28.0 | Dépendances du frontend. Node 26 ne fournit plus corepack : `npm install --global pnpm@10.28.0` |
| Docker | 24+ | Construction facultative de l'image |

ReconForge n'exige **aucun privilège** : le moteur n'utilise que des sockets TCP
ordinaires.

## Exécutable natif

```bash
git clone https://github.com/Kofysh/reconforge.git && cd reconforge
```

Compiler le frontend, puis le backend qui l'embarque :

```bash
pnpm --dir frontend install --frozen-lockfile && pnpm --dir frontend build
```

```bash
cargo build --release -p recon-api --features embed-ui
```

L'exécutable se trouve dans `target/release/recon-api`. Il est autonome : il
contient le frontend, les migrations de base de données et le schéma.

Pour ne compiler que l'API, sans interface :

```bash
cargo build --release -p recon-api
```

### Procédure vérifiée sous Windows

Sur le poste Windows utilisé pour le projet, Rust 1.100.0 avec la cible GNU
est installé. La cible MSVC ne peut pas lier le projet sans `link.exe`.
Depuis PowerShell, à la racine du dépôt, le script complet est :

```powershell
.\start.ps1
```

Il installe les dépendances frontend, construit l'interface, compile le
serveur avec `embed-ui` sur la cible Windows GNU puis le lance. `start.bat`
effectue les mêmes opérations depuis l'invite de commandes. Pour exécuter les
étapes séparément :

```powershell
pnpm --dir frontend install --frozen-lockfile
pnpm --dir frontend build
$env:SQLX_OFFLINE = 'true'
rustup run 1.100.0-x86_64-pc-windows-gnu cargo build -p recon-api --features embed-ui --target x86_64-pc-windows-gnu
if (-not (Test-Path reconforge.toml)) { Copy-Item reconforge.example.toml reconforge.toml }
# Adapter les périmètres autorisés dans reconforge.toml.
.\target\x86_64-pc-windows-gnu\debug\recon-api.exe
```

Le binaire obtenu sert l'interface et l'API à `http://127.0.0.1:8080`.

## Docker Compose

```bash
export RECONFORGE_TOKEN='un-jeton-long-et-aleatoire'
docker compose up --build
```

L'image finale ne contient ni Node.js, ni Python, ni `nmap`. Elle s'exécute sous
un utilisateur non privilégié, en système de fichiers en lecture seule, toutes
capacités retirées.

Sous PowerShell, définir la variable dans la session avant le démarrage :

```powershell
$env:RECONFORGE_TOKEN = 'un-jeton-long-et-aleatoire'
docker compose up --build
```

Le port est publié uniquement sur `127.0.0.1:8080` de l'hôte. Dans le
conteneur, le serveur écoute `0.0.0.0:8080` et exige le jeton. L'interface
demande ce jeton pour ses appels API ; le contrôle de santé Compose l'envoie
également et vérifie que SQLite est disponible. L'exemple monté en lecture
seule autorise seulement `127.0.0.0/8` **dans le conteneur**. Pour un autre
périmètre autorisé, copier le fichier TOML, l'adapter et définir
`RECONFORGE_CONFIG_FILE` sur son chemin avant `docker compose up`. Le fichier
de base de données reste dans le volume `reconforge-data`.

L'accès distant demande en plus un proxy inverse avec TLS et une gestion
adaptée du jeton. La validation réseau de Compose sur un laboratoire reste à
effectuer ; le parcours natif Windows est celui vérifié de bout en bout.

## Premier lancement

```bash
cp reconforge.example.toml reconforge.toml
```

Déclarer au moins un périmètre autorisé, puis :

```bash
./target/release/recon-api
```

**Sans périmètre déclaré, toute cible est refusée.** C'est délibéré.

## Développement

Backend seul, rechargé à la main :

```bash
cargo run -p recon-api
```

Frontend avec rechargement à chaud, qui relaie `/api` vers le backend :

```bash
pnpm --dir frontend dev
```

Pour modifier une requête SQL, régénérer le cache de vérification :

```bash
DATABASE_URL="sqlite://$PWD/dev.db" cargo sqlx prepare --workspace -- --all-targets
```
