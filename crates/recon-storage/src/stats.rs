//! Statistiques agrégées du tableau de bord.
//!
//! Chaque indicateur a une définition précise, écrite ici et reprise dans la
//! documentation de l'API. Sans cela, « Open Ports » pourrait désigner le
//! nombre d'observations depuis toujours ou le nombre de ports actuellement
//! ouverts — deux chiffres très différents, dont l'écart ferait passer le
//! tableau de bord pour défectueux.

use sqlx::SqlitePool;

use crate::error::StorageError;

/// Compteurs du tableau de bord.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Overview {
    /// Actifs distincts jamais observés.
    pub total_assets: i64,
    /// Couples (actif, port) dont une observation `open` existe.
    pub open_ports: i64,
    /// Noms de services distincts **réellement identifiés**.
    ///
    /// Ne compte que les attributions de confiance `observed`, c'est-à-dire
    /// celles fondées sur des données que le service a lui-même envoyées. Les
    /// déductions d'après un numéro de port en sont exclues : les inclure
    /// transformerait une convention en découverte.
    pub detected_services: i64,
    /// Scans terminés avec succès.
    pub completed_scans: i64,
    /// Scans en attente ou en cours.
    pub active_scans: i64,
    /// Scans ayant échoué ou été annulés.
    pub failed_scans: i64,
}

/// Calcule les compteurs du tableau de bord.
///
/// # Erreurs
///
/// Échoue si une lecture échoue.
pub async fn overview(pool: &SqlitePool) -> Result<Overview, StorageError> {
    let row = sqlx::query!(
        r#"SELECT
             (SELECT COUNT(*) FROM assets) AS "total_assets!: i64",
             (SELECT COUNT(*) FROM (
                SELECT DISTINCT asset_id, port FROM port_observations WHERE state = 'open'
             )) AS "open_ports!: i64",
             (SELECT COUNT(DISTINCT name)
                FROM service_observations
               WHERE confidence = 'observed') AS "detected_services!: i64",
             (SELECT COUNT(*) FROM scans WHERE state = 'completed') AS "completed_scans!: i64",
             (SELECT COUNT(*) FROM scans WHERE state IN ('pending','running')) AS "active_scans!: i64",
             (SELECT COUNT(*) FROM scans WHERE state IN ('failed','cancelled')) AS "failed_scans!: i64""#
    )
    .fetch_one(pool)
    .await?;

    Ok(Overview {
        total_assets: row.total_assets,
        open_ports: row.open_ports,
        detected_services: row.detected_services,
        completed_scans: row.completed_scans,
        active_scans: row.active_scans,
        failed_scans: row.failed_scans,
    })
}

/// Répartition des ports ouverts, du plus fréquent au moins fréquent.
///
/// # Erreurs
///
/// Échoue si la lecture échoue.
pub async fn top_open_ports(
    pool: &SqlitePool,
    limit: i64,
) -> Result<Vec<(i64, i64)>, StorageError> {
    let rows = sqlx::query!(
        r#"SELECT port AS "port!: i64", COUNT(DISTINCT asset_id) AS "hosts!: i64"
             FROM port_observations
            WHERE state = 'open'
            GROUP BY port
            ORDER BY COUNT(DISTINCT asset_id) DESC, port
            LIMIT ?"#,
        limit
    )
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|r| (r.port, r.hosts)).collect())
}
