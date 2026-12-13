# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Toutes les images sont épinglées par version exacte et par empreinte
# `sha256`, et reposent sur Debian 13 « trixie ». La compilation et
# l'exécution partagent ainsi la même glibc : un binaire compilé sur une
# Debian plus récente que celle qui l'exécute peut refuser de démarrer.

# ---------------------------------------------------------------------------
# Étape 1 — compilation du frontend
#
# Node n'existe qu'ici : l'image finale n'en contient aucune trace, conformément
# au §12 qui proscrit tout runtime Node en production.
# ---------------------------------------------------------------------------
FROM node:26.13.1-trixie-slim@sha256:abe7e5a82b61a8ef67b315b85497c9e65173387ccf2f4a029248184b8e020be5 AS frontend
WORKDIR /build

# Les dépendances sont installées avant le code source : tant que les
# manifestes ne changent pas, cette couche est réutilisée telle quelle.
COPY frontend/package.json frontend/pnpm-lock.yaml ./frontend/

# Node 26 ne fournit plus corepack. pnpm est installé avec npm, dans la
# version exacte que déclare le champ `packageManager` de package.json.
RUN cd frontend && \
    npm install --global "$(node -p 'require("./package.json").packageManager')"

RUN --mount=type=cache,target=/root/.local/share/pnpm/store \
    cd frontend && pnpm install --frozen-lockfile

COPY openapi.json ./
COPY frontend ./frontend
RUN cd frontend && pnpm run build

# ---------------------------------------------------------------------------
# Étape 2 — compilation du backend
#
# La fonctionnalité `embed-ui` incorpore les fichiers statiques produits à
# l'étape précédente directement dans l'exécutable.
# ---------------------------------------------------------------------------
FROM rust:1.100.0-trixie@sha256:e84068000361bf3d4a5ba2b7647f62893528b1eb9f847d7a23b493f5ce8ea254 AS backend
WORKDIR /build

# Les requêtes SQL sont vérifiées à la compilation contre le cache `.sqlx`
# versionné : aucune base de données n'est nécessaire pour compiler.
ENV SQLX_OFFLINE=true

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
COPY migrations ./migrations
COPY .sqlx ./.sqlx
COPY --from=frontend /build/frontend/build ./frontend/build

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --release -p recon-api --features embed-ui && \
    cp target/release/recon-api /usr/local/bin/recon-api

# ---------------------------------------------------------------------------
# Étape 3 — image d'exécution
#
# Debian slim plutôt qu'une image « distroless » : SQLite est compilé
# statiquement, mais le binaire reste lié à la glibc du système.
# ---------------------------------------------------------------------------
FROM debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS runtime

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl && \
    rm -rf /var/lib/apt/lists/*

# Utilisateur non privilégié : ReconForge n'a besoin d'aucune capacité
# particulière, puisqu'il n'utilise que des sockets TCP ordinaires.
RUN groupadd --system --gid 10001 reconforge && \
    useradd --system --uid 10001 --gid reconforge --no-create-home reconforge

COPY --from=backend /usr/local/bin/recon-api /usr/local/bin/recon-api
COPY docker/healthcheck.sh /usr/local/bin/reconforge-healthcheck

# Les données persistantes vivent dans un volume, jamais dans la couche image.
RUN mkdir -p /data && chown reconforge:reconforge /data
VOLUME ["/data"]
WORKDIR /data

USER reconforge:reconforge

ENV RECONFORGE_CONFIG=/data/reconforge.toml \
    RECONFORGE__STORAGE__PATH=/data/reconforge.db \
    RECONFORGE__SERVER__LISTEN=0.0.0.0:8080 \
    RUST_LOG=info

EXPOSE 8080

# Sonde de vivacité : le jeton est nécessaire pour toutes les routes API.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD sh /usr/local/bin/reconforge-healthcheck

ENTRYPOINT ["/usr/local/bin/recon-api"]
