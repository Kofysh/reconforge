# Installation

Deux méthodes. L'exécutable natif suffit ; Docker est facultatif.

## Prérequis

| Outil | Version | Nécessaire pour |
|---|---|---|
| Rust | 1.100.0 | Compiler le backend. `rustup` l'installe à la première compilation grâce à `rust-toolchain.toml` |
| Node.js | 26 (LTS) | Compiler le frontend — **jamais à l'exécution** |
| pnpm | 10.28.0 | Dépendances du frontend. Node 26 ne fournit plus corepack : `npm install --global pnpm@10.28.0` |
| Docker | 24+ | Méthode de déploiement alternative |

ReconForge n'exige **aucun privilège** : le moteur n'utilise que des sockets TCP
ordinaires.

## Exécutable natif

```bash
git clone https://gitlab.yipyip.fr/kofy/reconforge.git && cd reconforge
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

## Docker

```bash
docker compose build
```

```bash
docker compose up -d
```

L'image finale ne contient ni Node.js, ni Python, ni `nmap`. Elle s'exécute sous
un utilisateur non privilégié, en système de fichiers en lecture seule, toutes
capacités retirées.

Le port n'est publié que sur la boucle locale de l'hôte. Pour l'exposer
au-delà, définir `RECONFORGE__SERVER__TOKEN` : le serveur refuse sinon de
démarrer.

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
