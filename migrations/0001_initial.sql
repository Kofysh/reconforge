-- Schéma initial de ReconForge.
--
-- Deux familles de tables, et c'est ce qui répond à l'exigence de conserver
-- l'historique sans écraser :
--
--   * `assets` porte le dernier état connu d'une machine, et est mise à jour ;
--   * les tables `*_observations` sont en ajout seul, jamais modifiées, et
--     chacune est rattachée au scan qui l'a produite.
--
-- Les horodatages sont des chaînes ISO-8601 en UTC. Ce format se trie
-- correctement par comparaison lexicographique, reste lisible à l'inspection
-- manuelle, et SQLx le convertit nativement.

-- Périmètres autorisés.
--
-- Le fichier de configuration reste la source de vérité ; cette table en est
-- un miroir, synchronisé au démarrage. Elle existe pour qu'un scan puisse
-- référencer le périmètre qui l'a approuvé, et que cette trace survive à une
-- modification ultérieure de la configuration.
CREATE TABLE authorized_scopes (
    id            INTEGER PRIMARY KEY,
    cidr          TEXT NOT NULL UNIQUE,
    label         TEXT,
    first_seen_at TEXT NOT NULL
);

CREATE TABLE scans (
    id                 INTEGER PRIMARY KEY,
    -- Identifiant exposé dans les URL. Distinct de `id` pour ne pas publier
    -- de compteur séquentiel énumérable, tout en gardant des jointures sur
    -- entier et le bénéfice du rowid de SQLite.
    public_id          TEXT    NOT NULL UNIQUE,
    state              TEXT    NOT NULL
                       CHECK (state IN ('pending','running','completed','failed','cancelled')),
    scope_id           INTEGER REFERENCES authorized_scopes(id),
    target_cidr        TEXT    NOT NULL,
    port_spec          TEXT    NOT NULL,
    concurrency        INTEGER NOT NULL,
    connect_timeout_ms INTEGER NOT NULL,
    -- Tentatives de connexion par seconde ; NULL signifie « sans limite ».
    rate_limit_cps     INTEGER,
    created_at         TEXT    NOT NULL,
    started_at         TEXT,
    finished_at        TEXT,
    probes_total       INTEGER NOT NULL DEFAULT 0,
    probes_done        INTEGER NOT NULL DEFAULT 0,
    -- Un scan interrompu par un redémarrage est enregistré en 'failed' avec
    -- error_kind = 'interrupted' : l'ensemble des états reste fermé tout en
    -- conservant la raison exacte.
    error_kind         TEXT,
    error_message      TEXT
);

-- Inventaire : dernier état connu de chaque machine.
CREATE TABLE assets (
    id            INTEGER PRIMARY KEY,
    -- Famille d'adressage : 4 ou 6.
    ip_version    INTEGER NOT NULL CHECK (ip_version IN (4, 6)),
    -- Clé de tri couvrant les deux familles : le numéro de version, puis
    -- l'adresse sur 128 bits en hexadécimal minuscule, complétée à gauche par
    -- des zéros.
    --
    -- Trier sur `ip_text` classerait 192.168.1.10 avant 192.168.1.9, et
    -- mélangerait les deux familles sans ordre utile. Cette clé de largeur
    -- fixe se compare lexicographiquement dans le bon ordre, regroupe l'IPv4
    -- avant l'IPv6, et sert aussi de contrainte d'unicité.
    ip_key        TEXT    NOT NULL UNIQUE,
    ip_text       TEXT    NOT NULL,
    hostname      TEXT,
    mac           TEXT,
    -- Dernier périmètre dans lequel la machine a été observée.
    last_subnet   TEXT,
    first_seen_at TEXT    NOT NULL,
    last_seen_at  TEXT    NOT NULL
);

-- Historique par scan. Le sous-réseau est porté ici et non sur `assets` :
-- si deux périmètres autorisés se recouvrent, une même machine peut être
-- observée dans l'un puis dans l'autre, et chaque observation doit garder
-- le périmètre exact dans lequel elle a eu lieu.
CREATE TABLE asset_observations (
    id                INTEGER PRIMARY KEY,
    asset_id          INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    scan_id           INTEGER NOT NULL REFERENCES scans(id)  ON DELETE CASCADE,
    observed_at       TEXT    NOT NULL,
    reachability      TEXT    NOT NULL
                      CHECK (reachability IN ('responsive','unresponsive','unreachable')),
    subnet            TEXT    NOT NULL,
    hostname          TEXT,
    mac               TEXT,
    open_count        INTEGER NOT NULL DEFAULT 0,
    closed_count      INTEGER NOT NULL DEFAULT 0,
    filtered_count    INTEGER NOT NULL DEFAULT 0,
    unreachable_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE port_observations (
    id          INTEGER PRIMARY KEY,
    scan_id     INTEGER NOT NULL REFERENCES scans(id)  ON DELETE CASCADE,
    asset_id    INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    port        INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    protocol    TEXT    NOT NULL DEFAULT 'tcp',
    state       TEXT    NOT NULL
                CHECK (state IN ('open','closed','filtered','unreachable')),
    latency_us  INTEGER,
    observed_at TEXT    NOT NULL
);

-- `source` porte la distinction entre service supposé et service identifié :
-- 'port_guess' implique 'assumed', une bannière ou un certificat impliquent
-- 'observed'. L'interface doit rendre cette différence visible.
CREATE TABLE service_observations (
    id                  INTEGER PRIMARY KEY,
    port_observation_id INTEGER NOT NULL REFERENCES port_observations(id) ON DELETE CASCADE,
    source              TEXT    NOT NULL CHECK (source IN ('port_guess','banner','tls')),
    confidence          TEXT    NOT NULL CHECK (confidence IN ('assumed','observed')),
    name                TEXT    NOT NULL,
    product             TEXT,
    version             TEXT,
    raw_excerpt         TEXT
);

-- Journal d'un scan. `seq` permet à un client SSE arrivé en retard de
-- rattraper ce qu'il a manqué via l'en-tête Last-Event-ID.
CREATE TABLE scan_events (
    id      INTEGER PRIMARY KEY,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    seq     INTEGER NOT NULL,
    at      TEXT    NOT NULL,
    level   TEXT    NOT NULL CHECK (level IN ('info','warn','error')),
    kind    TEXT    NOT NULL,
    message TEXT    NOT NULL,
    UNIQUE (scan_id, seq)
);

CREATE INDEX idx_assets_ip_key        ON assets(ip_key);
CREATE INDEX idx_asset_obs_asset_time ON asset_observations(asset_id, observed_at DESC);
CREATE INDEX idx_asset_obs_scan       ON asset_observations(scan_id);
CREATE INDEX idx_port_obs_scan_asset  ON port_observations(scan_id, asset_id);
CREATE INDEX idx_port_obs_asset_port  ON port_observations(asset_id, port);
-- Index partiel : le tableau de bord ne compte que les ports ouverts, qui
-- représentent une petite fraction des lignes.
CREATE INDEX idx_port_obs_open        ON port_observations(asset_id, port) WHERE state = 'open';
CREATE INDEX idx_scans_state_created  ON scans(state, created_at DESC);
CREATE INDEX idx_scan_events_scan_seq ON scan_events(scan_id, seq);
