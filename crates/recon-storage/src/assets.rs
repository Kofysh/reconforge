//! Dépôt de l'inventaire : actifs, observations et ports.

use std::net::IpAddr;
use std::str::FromStr;

use recon_core::{PortState, Reachability, ServiceEvidence};
use sqlx::{Sqlite, SqlitePool, Transaction};

use crate::error::StorageError;
use crate::scans::{ScanId, now};

/// Identifiant interne d'un actif.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AssetId(i64);

impl AssetId {
    /// Valeur brute, pour les requêtes.
    #[must_use]
    pub const fn get(self) -> i64 {
        self.0
    }

    /// Reconstruit un identifiant reçu de l'extérieur.
    ///
    /// Aucune existence n'est garantie : une valeur arbitraire donne
    /// simplement une recherche vide. C'est volontaire, la validation se fait
    /// à la lecture.
    #[must_use]
    pub const fn from_raw(raw: i64) -> Self {
        Self(raw)
    }
}

/// Décompte des sondes d'une machine pour un scan donné.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ObservationCounts {
    /// Ports ouverts.
    pub open: i64,
    /// Ports ayant refusé explicitement.
    pub closed: i64,
    /// Ports sans réponse.
    pub filtered: i64,
    /// Sondes pour lesquelles la machine a été signalée injoignable.
    pub unreachable: i64,
}

/// Un actif tel qu'il est stocké.
#[derive(Debug, Clone)]
pub struct AssetRecord {
    /// Identifiant interne.
    pub id: AssetId,
    /// Adresse, sous forme lisible.
    pub ip_text: String,
    /// Nom d'hôte, si résolu.
    pub hostname: Option<String>,
    /// Adresse MAC, si disponible.
    pub mac: Option<String>,
    /// Dernier périmètre dans lequel la machine a été observée.
    pub last_subnet: Option<String>,
    /// Première observation.
    pub first_seen_at: String,
    /// Dernière observation.
    pub last_seen_at: String,
    /// Nombre de ports actuellement ouverts.
    pub open_ports: i64,
    /// Famille de système, si une bannière l'a nommée.
    pub os_family: Option<String>,
    /// Nom lisible du système.
    pub os_detail: Option<String>,
    /// Confiance de l'identification : `observed` lorsqu'elle existe.
    pub os_confidence: Option<String>,
    /// Dernière sonde ICMP : `reply`, `no_reply` ou `unavailable`.
    pub icmp_state: Option<String>,
    /// Avis du catalogue correspondant aux versions observées.
    pub cves: Vec<CveRecord>,
}

/// Avis public rattaché à un actif.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CveRecord {
    /// Actif concerné, pour le regroupement après la lecture.
    pub asset_id: i64,
    /// Identifiant public.
    pub cve_id: String,
    /// Gravité.
    pub severity: String,
    /// Résumé, sans mode opératoire.
    pub summary: String,
    /// Logiciel observé.
    pub product: String,
    /// Version observée.
    pub version: String,
}

/// Un certificat TLS tel qu'il est stocké.
#[derive(Debug, Clone)]
pub struct CertificateRecord {
    /// Sujet du certificat.
    pub subject: String,
    /// Autorité émettrice.
    pub issuer: String,
    /// Début de validité.
    pub not_before: String,
    /// Fin de validité.
    pub not_after: String,
    /// Noms alternatifs déclarés.
    pub subject_alt_names: Vec<String>,
    /// Le sujet et l'émetteur coïncident.
    pub self_signed: bool,
    /// La validité était dépassée au moment de l'observation.
    pub expired: bool,
}

/// Un service tel qu'il est stocké.
#[derive(Debug, Clone)]
pub struct ServiceRecord {
    /// D'où vient l'information : déduction ou observation.
    pub source: String,
    /// Poids de l'information.
    pub confidence: String,
    /// Nom du service.
    pub name: String,
    /// Logiciel identifié.
    pub product: Option<String>,
    /// Version identifiée.
    pub version: Option<String>,
}

/// Un port observé.
#[derive(Debug, Clone)]
pub struct PortRecord {
    /// Numéro de port.
    pub port: i64,
    /// État observé.
    pub state: PortState,
    /// Latence mesurée, en microsecondes.
    pub latency_us: Option<i64>,
    /// Date de l'observation.
    pub observed_at: String,
    /// Services attribués à ce port, observation d'abord.
    pub services: Vec<ServiceRecord>,
    /// Certificat TLS observé, le cas échéant.
    pub certificate: Option<CertificateRecord>,
}

/// Clé de tri d'une adresse, couvrant les deux familles.
///
/// Composée du numéro de version puis des 128 bits de l'adresse en
/// hexadécimal de largeur fixe. Une IPv4 est portée dans les bits de poids
/// faible. La comparaison lexicographique de cette clé coïncide donc avec
/// l'ordre numérique au sein d'une famille, et regroupe l'IPv4 avant l'IPv6.
#[must_use]
pub fn sort_key(address: IpAddr) -> String {
    let (version, bits) = match address {
        IpAddr::V4(v4) => (4_u8, u128::from(v4.to_bits())),
        IpAddr::V6(v6) => (6_u8, v6.to_bits()),
    };
    format!("{version}:{bits:032x}")
}

/// Enregistre le nom d'hôte d'un actif.
///
/// Le nom n'écrase jamais une valeur existante par une absence : une
/// résolution qui échoue ne doit pas effacer ce qu'un scan précédent avait
/// trouvé.
///
/// # Erreurs
///
/// Échoue si l'écriture échoue.
pub async fn set_hostname(
    tx: &mut Transaction<'_, Sqlite>,
    asset_id: AssetId,
    hostname: &str,
) -> Result<(), StorageError> {
    let raw = asset_id.get();
    sqlx::query!("UPDATE assets SET hostname = ? WHERE id = ?", hostname, raw)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Enregistre le système reconnu dans une bannière.
///
/// Une identification absente n'efface pas la précédente : un scan qui n'a
/// pas relu de bannière ne doit pas faire oublier ce qu'on savait.
///
/// # Erreurs
///
/// Échoue si l'écriture échoue.
pub async fn set_os(
    tx: &mut Transaction<'_, Sqlite>,
    asset_id: AssetId,
    family: &str,
    detail: &str,
) -> Result<(), StorageError> {
    let raw = asset_id.get();
    let confidence = "observed";
    sqlx::query!(
        "UPDATE assets SET os_family = ?, os_detail = ?, os_confidence = ? WHERE id = ?",
        family,
        detail,
        confidence,
        raw
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Enregistre le résultat de la sonde ICMP.
///
/// # Erreurs
///
/// Échoue si l'écriture échoue.
pub async fn set_icmp(
    tx: &mut Transaction<'_, Sqlite>,
    asset_id: AssetId,
    state: &str,
) -> Result<(), StorageError> {
    let raw = asset_id.get();
    sqlx::query!("UPDATE assets SET icmp_state = ? WHERE id = ?", state, raw)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Enregistre un avis du catalogue, ou le remplace s'il était déjà connu.
///
/// # Erreurs
///
/// Échoue si l'écriture échoue.
pub async fn record_cve(
    tx: &mut Transaction<'_, Sqlite>,
    asset_id: AssetId,
    product: &str,
    version: &str,
    cve_id: &str,
    severity: &str,
    summary: &str,
) -> Result<(), StorageError> {
    let raw = asset_id.get();
    let observed_at = now();
    sqlx::query!(
        r#"INSERT INTO cve_matches
             (asset_id, product, version, cve_id, severity, summary, observed_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(asset_id, cve_id) DO UPDATE
             SET product = excluded.product,
                 version = excluded.version,
                 severity = excluded.severity,
                 summary = excluded.summary,
                 observed_at = excluded.observed_at"#,
        raw,
        product,
        version,
        cve_id,
        severity,
        summary,
        observed_at
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Enregistre l'adresse MAC d'un actif.
///
/// # Erreurs
///
/// Échoue si l'écriture échoue.
pub async fn set_mac(
    tx: &mut Transaction<'_, Sqlite>,
    asset_id: AssetId,
    mac: &str,
) -> Result<(), StorageError> {
    let raw = asset_id.get();
    sqlx::query!("UPDATE assets SET mac = ? WHERE id = ?", mac, raw)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Crée l'actif s'il est inconnu, ou met à jour sa dernière observation.
///
/// `assets` porte le dernier état connu et est donc mis à jour ; l'historique
/// vit dans `asset_observations`, qui n'est jamais modifié.
///
/// # Erreurs
///
/// Échoue si l'écriture échoue.
pub async fn upsert(
    tx: &mut Transaction<'_, Sqlite>,
    address: IpAddr,
    subnet: &str,
) -> Result<AssetId, StorageError> {
    let ip_version = if address.is_ipv6() { 6_i64 } else { 4_i64 };
    let ip_key = sort_key(address);
    let ip_text = address.to_string();
    let seen_at = now();

    let id = sqlx::query_scalar!(
        r#"INSERT INTO assets (ip_version, ip_key, ip_text, last_subnet, first_seen_at, last_seen_at)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(ip_key) DO UPDATE
             SET last_seen_at = excluded.last_seen_at,
                 last_subnet  = excluded.last_subnet
           RETURNING id"#,
        ip_version,
        ip_key,
        ip_text,
        subnet,
        seen_at,
        seen_at
    )
    .fetch_one(&mut **tx)
    .await?;

    Ok(AssetId(id))
}

/// Ajoute une observation d'actif. N'écrase jamais les précédentes.
///
/// # Erreurs
///
/// Échoue si l'écriture échoue.
pub async fn record_observation(
    tx: &mut Transaction<'_, Sqlite>,
    asset_id: AssetId,
    scan_id: ScanId,
    subnet: &str,
    reachability: Reachability,
    counts: ObservationCounts,
) -> Result<(), StorageError> {
    let observed_at = now();
    let asset = asset_id.get();
    let scan = scan_id.get();
    let reachability = reachability.as_str();

    sqlx::query!(
        r#"INSERT INTO asset_observations
             (asset_id, scan_id, observed_at, reachability, subnet,
              open_count, closed_count, filtered_count, unreachable_count)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
        asset,
        scan,
        observed_at,
        reachability,
        subnet,
        counts.open,
        counts.closed,
        counts.filtered,
        counts.unreachable
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Enregistre un port observé.
///
/// Seuls les ports ouverts sont enregistrés individuellement. Les autres états
/// sont comptabilisés dans l'observation d'actif : un `/24` sur cent ports
/// produirait sinon plus de vingt mille lignes par scan, dont l'immense
/// majorité sans valeur pour l'inventaire.
///
/// # Erreurs
///
/// Échoue si l'écriture échoue.
pub async fn record_port(
    tx: &mut Transaction<'_, Sqlite>,
    asset_id: AssetId,
    scan_id: ScanId,
    port: u16,
    state: PortState,
    latency_us: Option<i64>,
) -> Result<i64, StorageError> {
    let observed_at = now();
    let asset = asset_id.get();
    let scan = scan_id.get();
    let port = i64::from(port);
    let state = state.as_str();

    let id = sqlx::query_scalar!(
        r#"INSERT INTO port_observations
             (scan_id, asset_id, port, protocol, state, latency_us, observed_at)
           VALUES (?, ?, ?, 'tcp', ?, ?, ?)
           RETURNING id AS "id!: i64""#,
        scan,
        asset,
        port,
        state,
        latency_us,
        observed_at
    )
    .fetch_one(&mut **tx)
    .await?;
    Ok(id)
}

/// Enregistre ce que l'on a pu établir au sujet d'un service.
///
/// La confiance n'est pas un paramètre : elle est dérivée de la source, de
/// sorte qu'une déduction ne puisse jamais être enregistrée comme une
/// observation.
///
/// # Erreurs
///
/// Échoue si l'écriture échoue.
pub async fn record_service(
    tx: &mut Transaction<'_, Sqlite>,
    port_observation_id: i64,
    evidence: &ServiceEvidence,
) -> Result<(), StorageError> {
    let source = evidence.source.as_str();
    let confidence = evidence.confidence().as_str();

    sqlx::query!(
        r#"INSERT INTO service_observations
             (port_observation_id, source, confidence, name, product, version, raw_excerpt)
           VALUES (?, ?, ?, ?, ?, ?, ?)"#,
        port_observation_id,
        source,
        confidence,
        evidence.name,
        evidence.product,
        evidence.version,
        evidence.raw_excerpt
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Enregistre un certificat TLS observé.
///
/// # Erreurs
///
/// Échoue si l'écriture échoue.
#[expect(
    clippy::too_many_arguments,
    reason = "les champs d'un certificat sont nombreux et tous nécessaires ; \
              les regrouper dans une structure dédiée au stockage ferait \
              doublon avec celle du moteur"
)]
pub async fn record_certificate(
    tx: &mut Transaction<'_, Sqlite>,
    port_observation_id: i64,
    subject: &str,
    issuer: &str,
    not_before: &str,
    not_after: &str,
    subject_alt_names: &str,
    self_signed: bool,
    expired: bool,
) -> Result<(), StorageError> {
    let observed_at = now();
    let self_signed = i64::from(self_signed);
    let expired = i64::from(expired);

    sqlx::query!(
        r#"INSERT INTO certificate_observations
             (port_observation_id, subject, issuer, not_before, not_after,
              subject_alt_names, self_signed, expired, observed_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
        port_observation_id,
        subject,
        issuer,
        not_before,
        not_after,
        subject_alt_names,
        self_signed,
        expired,
        observed_at
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Identifiant de la dernière observation d'un port pour un actif.
///
/// Sert à rattacher un certificat au port qui l'a présenté : l'inspection TLS
/// a lieu après les sondes, l'observation de port existe donc déjà.
///
/// # Erreurs
///
/// Échoue si la lecture échoue.
pub async fn latest_port_observation(
    tx: &mut Transaction<'_, Sqlite>,
    asset_id: AssetId,
    port: u16,
) -> Result<Option<i64>, StorageError> {
    let asset = asset_id.get();
    let port = i64::from(port);
    let id = sqlx::query_scalar!(
        r#"SELECT id AS "id!: i64"
             FROM port_observations
            WHERE asset_id = ? AND port = ?
            ORDER BY observed_at DESC, id DESC
            LIMIT 1"#,
        asset,
        port
    )
    .fetch_optional(&mut **tx)
    .await?;
    Ok(id)
}

/// Liste l'inventaire, trié par adresse.
///
/// Le tri s'appuie sur la clé de largeur fixe : trier sur le texte classerait
/// `192.168.1.10` avant `192.168.1.9`, et mélangerait les deux familles.
///
/// Cet ordre fait partie du contrat de l'API : l'interface ne compare pas les
/// adresses elle-même et s'appuie sur lui pour son tri par adresse
/// (`frontend/src/lib/features/assets/sortAssets.ts`). Le test
/// `both_address_families_coexist_and_sort_sensibly` le garantit.
///
/// # Erreurs
///
/// Échoue si la lecture échoue.
pub async fn list(
    pool: &SqlitePool,
    limit: i64,
    offset: i64,
) -> Result<Vec<AssetRecord>, StorageError> {
    let rows = sqlx::query!(
        r#"SELECT a.id, a.ip_text, a.hostname, a.mac, a.last_subnet,
                  a.first_seen_at, a.last_seen_at, a.os_family, a.os_detail,
                  a.os_confidence, a.icmp_state,
                  (SELECT COUNT(DISTINCT p.port)
                     FROM port_observations p
                    WHERE p.asset_id = a.id AND p.state = 'open') AS "open_ports!: i64"
             FROM assets a
            ORDER BY a.ip_key
            LIMIT ? OFFSET ?"#,
        limit,
        offset
    )
    .fetch_all(pool)
    .await?;

    let advisories = sqlx::query!(
        r#"SELECT m.asset_id AS "asset_id!: i64", m.cve_id, m.severity, m.summary,
                  m.product, m.version
             FROM cve_matches m
             INNER JOIN (
                 SELECT id FROM assets ORDER BY ip_key LIMIT ? OFFSET ?
             ) page ON page.id = m.asset_id
            ORDER BY m.cve_id"#,
        limit,
        offset
    )
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|row| {
            let cves = advisories
                .iter()
                .filter(|advisory| advisory.asset_id == row.id)
                .map(|advisory| CveRecord {
                    asset_id: advisory.asset_id,
                    cve_id: advisory.cve_id.clone(),
                    severity: advisory.severity.clone(),
                    summary: advisory.summary.clone(),
                    product: advisory.product.clone(),
                    version: advisory.version.clone(),
                })
                .collect();
            AssetRecord {
                id: AssetId(row.id),
                ip_text: row.ip_text,
                hostname: row.hostname,
                mac: row.mac,
                last_subnet: row.last_subnet,
                first_seen_at: row.first_seen_at,
                last_seen_at: row.last_seen_at,
                open_ports: row.open_ports,
                os_family: row.os_family,
                os_detail: row.os_detail,
                os_confidence: row.os_confidence,
                icmp_state: row.icmp_state,
                cves,
            }
        })
        .collect())
}

/// Nombre total d'actifs connus.
///
/// # Erreurs
///
/// Échoue si la lecture échoue.
pub async fn count(pool: &SqlitePool) -> Result<i64, StorageError> {
    let total = sqlx::query_scalar!(r#"SELECT COUNT(*) AS "count!: i64" FROM assets"#)
        .fetch_one(pool)
        .await?;
    Ok(total)
}

/// Ports observés pour un actif, du plus récent au plus ancien.
///
/// # Erreurs
///
/// Échoue si la lecture échoue, ou si un état stocké est inconnu.
pub async fn ports_for(
    pool: &SqlitePool,
    asset_id: AssetId,
) -> Result<Vec<PortRecord>, StorageError> {
    let raw = asset_id.get();
    let rows = sqlx::query!(
        r#"SELECT id, port, state, latency_us, observed_at
             FROM port_observations
            WHERE asset_id = ?
            ORDER BY observed_at DESC, port"#,
        raw
    )
    .fetch_all(pool)
    .await?;

    let mut records = Vec::with_capacity(rows.len());
    for row in rows {
        let state = PortState::from_str(&row.state).map_err(|_| StorageError::UnexpectedValue {
            field: "port_observations.state",
            value: row.state.clone(),
        })?;
        // Les observations passent avant les déductions : l'interface doit
        // montrer d'abord ce qui a été réellement constaté.
        let services = sqlx::query!(
            r#"SELECT source, confidence, name, product, version
                 FROM service_observations
                WHERE port_observation_id = ?
                ORDER BY confidence DESC, source"#,
            row.id
        )
        .fetch_all(pool)
        .await?
        .into_iter()
        .map(|service| ServiceRecord {
            source: service.source,
            confidence: service.confidence,
            name: service.name,
            product: service.product,
            version: service.version,
        })
        .collect();

        let certificate = sqlx::query!(
            r#"SELECT subject, issuer, not_before, not_after, subject_alt_names,
                      self_signed, expired
                 FROM certificate_observations
                WHERE port_observation_id = ?
                LIMIT 1"#,
            row.id
        )
        .fetch_optional(pool)
        .await?
        .map(|cert| CertificateRecord {
            subject: cert.subject,
            issuer: cert.issuer,
            not_before: cert.not_before,
            not_after: cert.not_after,
            subject_alt_names: cert
                .subject_alt_names
                .split(',')
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
                .collect(),
            self_signed: cert.self_signed != 0,
            expired: cert.expired != 0,
        });

        records.push(PortRecord {
            port: row.port,
            state,
            latency_us: row.latency_us,
            observed_at: row.observed_at,
            services,
            certificate,
        });
    }
    Ok(records)
}

/// Nombre d'observations historiques pour un actif.
///
/// Sert à vérifier qu'un nouveau scan ajoute bien à l'historique au lieu de
/// l'écraser.
///
/// # Erreurs
///
/// Échoue si la lecture échoue.
pub async fn observation_count(pool: &SqlitePool, asset_id: AssetId) -> Result<i64, StorageError> {
    let raw = asset_id.get();
    let total = sqlx::query_scalar!(
        r#"SELECT COUNT(*) AS "count!: i64" FROM asset_observations WHERE asset_id = ?"#,
        raw
    )
    .fetch_one(pool)
    .await?;
    Ok(total)
}
