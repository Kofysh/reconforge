-- Système, sonde ICMP et avis publics rattachés à un actif.
--
-- Toutes les colonnes sont nullables : un scan antérieur, ou une machine
-- dont la bannière ne dit rien, ne doit pas être rejeté par la migration.

ALTER TABLE assets ADD COLUMN os_family TEXT;
ALTER TABLE assets ADD COLUMN os_detail TEXT;
ALTER TABLE assets ADD COLUMN os_confidence TEXT;
ALTER TABLE assets ADD COLUMN icmp_state TEXT
    CHECK (icmp_state IS NULL OR icmp_state IN ('reply', 'no_reply', 'unavailable'));

-- Catalogue embarqué, pas un flux externe. Une ligne est une correspondance
-- entre une version observée et un avis. L'unicité évite d'empiler le même
-- avis à chaque scan.
CREATE TABLE cve_matches (
    id          INTEGER PRIMARY KEY,
    asset_id    INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    product     TEXT    NOT NULL,
    version     TEXT    NOT NULL,
    cve_id      TEXT    NOT NULL,
    severity    TEXT    NOT NULL
                CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    summary     TEXT    NOT NULL,
    observed_at TEXT    NOT NULL,
    UNIQUE (asset_id, cve_id)
);

CREATE INDEX idx_cve_matches_asset ON cve_matches(asset_id);
