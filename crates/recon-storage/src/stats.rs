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
    /// Somme des ports ouverts dans le dernier bilan de chaque actif.
    ///
    /// Une ancienne donnée sans bilan utilise ses dernières observations de
    /// ports individuelles, comme la liste des actifs.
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
    let row: (i64, i64, i64, i64, i64, i64) = sqlx::query_as(
        r#"SELECT
             (SELECT COUNT(*) FROM assets),
             (SELECT COALESCE(SUM(COALESCE(
               (SELECT o.open_count FROM asset_observations o
                 WHERE o.asset_id = a.id
                 ORDER BY o.observed_at DESC, o.id DESC LIMIT 1),
               (SELECT COUNT(*) FROM port_observations p
                 WHERE p.asset_id = a.id AND p.state = 'open'
                   AND p.id = (SELECT latest.id FROM port_observations latest
                                WHERE latest.asset_id = p.asset_id AND latest.port = p.port
                                ORDER BY latest.observed_at DESC, latest.id DESC LIMIT 1))
             )), 0) FROM assets a),
             (SELECT COUNT(DISTINCT name)
                FROM service_observations
               WHERE confidence = 'observed'),
             (SELECT COUNT(*) FROM scans WHERE state = 'completed'),
             (SELECT COUNT(*) FROM scans WHERE state IN ('pending','running')),
             (SELECT COUNT(*) FROM scans WHERE state IN ('failed','cancelled'))"#,
    )
    .fetch_one(pool)
    .await?;

    Ok(Overview {
        total_assets: row.0,
        open_ports: row.1,
        detected_services: row.2,
        completed_scans: row.3,
        active_scans: row.4,
        failed_scans: row.5,
    })
}

/// Répartition des ports ouverts dans le dernier bilan de chaque actif, du
/// plus fréquent au moins fréquent.
///
/// Les anciens actifs sans bilan utilisent leur dernière observation de port.
///
/// # Erreurs
///
/// Échoue si la lecture échoue.
pub async fn top_open_ports(
    pool: &SqlitePool,
    limit: i64,
) -> Result<Vec<(i64, i64)>, StorageError> {
    let rows: Vec<(i64, i64)> = sqlx::query_as(
        r#"WITH latest_hosts AS (
             SELECT o.asset_id, o.scan_id
               FROM asset_observations o
              WHERE o.id = (SELECT latest.id FROM asset_observations latest
                             WHERE latest.asset_id = o.asset_id
                             ORDER BY latest.observed_at DESC, latest.id DESC LIMIT 1)
           )
           SELECT p.port, COUNT(DISTINCT p.asset_id)
             FROM port_observations p
             LEFT JOIN latest_hosts h ON h.asset_id = p.asset_id
            WHERE p.state = 'open'
              AND ((h.scan_id IS NOT NULL AND p.scan_id = h.scan_id)
                OR (h.scan_id IS NULL
                    AND p.id = (SELECT latest.id FROM port_observations latest
                                 WHERE latest.asset_id = p.asset_id AND latest.port = p.port
                                 ORDER BY latest.observed_at DESC, latest.id DESC LIMIT 1)))
            GROUP BY p.port
            ORDER BY COUNT(DISTINCT p.asset_id) DESC, p.port
            LIMIT ?"#,
    )
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}
