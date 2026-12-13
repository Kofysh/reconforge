-- Les avis CVE sont des observations d'un scan, pas un état permanent de
-- l'actif. La table historique `cve_matches` de la migration précédente ne
-- porte aucun scan : ses lignes restent conservées, mais ne peuvent pas être
-- présentées honnêtement comme des correspondances du dernier bilan.

CREATE TABLE cve_observations (
    id          INTEGER PRIMARY KEY,
    asset_id    INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    product     TEXT    NOT NULL,
    version     TEXT    NOT NULL,
    cve_id      TEXT    NOT NULL,
    severity    TEXT    NOT NULL
                CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    summary     TEXT    NOT NULL,
    observed_at TEXT    NOT NULL,
    UNIQUE (asset_id, scan_id, cve_id)
);

CREATE INDEX idx_cve_observations_asset_scan
    ON cve_observations(asset_id, scan_id);
