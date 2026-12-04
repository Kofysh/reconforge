-- Certificats TLS observés.
--
-- Migration **additive** : le schéma initial est publié, il n'est donc plus
-- amendé. Cette table s'ajoute sans toucher aux précédentes.
--
-- Un certificat est rattaché à une observation de port, et non à un actif :
-- une même machine peut présenter des certificats différents selon le port,
-- et l'historique doit conserver ce que chaque scan a vu.
CREATE TABLE certificate_observations (
    id                  INTEGER PRIMARY KEY,
    port_observation_id INTEGER NOT NULL
                        REFERENCES port_observations(id) ON DELETE CASCADE,
    subject             TEXT    NOT NULL,
    issuer              TEXT    NOT NULL,
    not_before          TEXT    NOT NULL,
    not_after           TEXT    NOT NULL,
    -- Noms alternatifs, séparés par des virgules. Une table dédiée serait plus
    -- normalisée, mais ces valeurs ne sont jamais interrogées individuellement.
    subject_alt_names   TEXT    NOT NULL DEFAULT '',
    -- Le sujet et l'émetteur coïncident : certificat auto-signé.
    self_signed         INTEGER NOT NULL DEFAULT 0,
    -- La date de fin de validité était dépassée au moment de l'observation.
    expired             INTEGER NOT NULL DEFAULT 0,
    observed_at         TEXT    NOT NULL
);

CREATE INDEX idx_cert_obs_port ON certificate_observations(port_observation_id);
-- Les certificats expirés ou auto-signés sont ce qu'un audit cherche en
-- priorité : un index partiel les isole sans alourdir la table.
CREATE INDEX idx_cert_obs_expired ON certificate_observations(expired) WHERE expired = 1;
