//! Dépôt des scans et de leur journal.

use std::str::FromStr;

use recon_core::ScanState;
use sqlx::SqlitePool;
use time::OffsetDateTime;

use crate::error::StorageError;

/// Identifiant interne d'un scan.
///
/// Distinct de l'identifiant public exposé dans les URL : les jointures se
/// font sur entier, et aucun compteur séquentiel n'est publié.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ScanId(i64);

impl ScanId {
    /// Valeur brute, pour les requêtes.
    #[must_use]
    pub const fn get(self) -> i64 {
        self.0
    }
}

/// Horodatage courant, en ISO-8601 UTC à la milliseconde.
///
/// Le format est à largeur **fixe** : trois décimales, suffixe `Z`. C'est ce
/// qui permet de trier et d'indexer par simple comparaison de chaînes. Un
/// format à précision variable casserait cet ordre — `…00.5Z` se compare mal
/// à `…00.50Z`, puisque « Z » est supérieur à « 0 ».
///
/// La chaîne est composée explicitement plutôt que par une description de
/// format : l'intention est lisible, et la largeur garantie par construction.
#[must_use]
pub fn now() -> String {
    let now = OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        now.millisecond()
    )
}

#[cfg(test)]
mod timestamp_tests {
    use super::now;

    /// Le format doit être à largeur fixe : c'est ce qui garantit que le tri
    /// lexicographique coïncide avec l'ordre chronologique.
    #[test]
    fn the_timestamp_has_a_fixed_width_sortable_form() {
        let value = now();
        assert_eq!(value.len(), 24, "obtenu {value}");
        assert!(value.ends_with('Z'), "obtenu {value}");
        assert_eq!(&value[4..5], "-");
        assert_eq!(&value[10..11], "T");
        assert_eq!(&value[19..20], ".");
    }

    /// Deux horodatages successifs doivent s'ordonner correctement par
    /// comparaison de chaînes.
    #[test]
    fn successive_timestamps_sort_lexicographically() {
        let first = now();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let second = now();
        assert!(first <= second, "{first} devrait précéder {second}");
    }
}

/// Paramètres d'un scan à enregistrer.
#[derive(Debug, Clone)]
pub struct NewScan {
    /// Identifiant exposé dans les URL.
    pub public_id: String,
    /// Périmètre autorisé ayant approuvé le scan.
    pub scope_id: Option<i64>,
    /// Cible demandée.
    pub target_cidr: String,
    /// Ports demandés.
    pub port_spec: String,
    /// Concurrence retenue.
    pub concurrency: i64,
    /// Délai par connexion, en millisecondes.
    pub connect_timeout_ms: i64,
    /// Limitation de débit, ou `None` si aucune.
    pub rate_limit_cps: Option<i64>,
    /// Sondes prévues.
    pub probes_total: i64,
}

/// Un scan tel qu'il est stocké.
#[derive(Debug, Clone)]
pub struct ScanRecord {
    /// Identifiant interne.
    pub id: ScanId,
    /// Identifiant public.
    pub public_id: String,
    /// État courant.
    pub state: ScanState,
    /// Cible.
    pub target_cidr: String,
    /// Ports.
    pub port_spec: String,
    /// Date de création.
    pub created_at: String,
    /// Date de démarrage effectif.
    pub started_at: Option<String>,
    /// Date de fin.
    pub finished_at: Option<String>,
    /// Sondes prévues.
    pub probes_total: i64,
    /// Sondes effectuées.
    pub probes_done: i64,
    /// Nature de l'échec, le cas échéant.
    pub error_kind: Option<String>,
    /// Message d'échec, le cas échéant.
    pub error_message: Option<String>,
}

#[derive(sqlx::FromRow)]
struct ScanListRow {
    id: i64,
    public_id: String,
    state: String,
    target_cidr: String,
    port_spec: String,
    created_at: String,
    started_at: Option<String>,
    finished_at: Option<String>,
    probes_total: i64,
    probes_done: i64,
    error_kind: Option<String>,
    error_message: Option<String>,
}

/// Enregistre un nouveau scan, en attente d'exécution.
///
/// # Erreurs
///
/// Échoue si l'identifiant public est déjà pris, ou si l'écriture échoue.
pub async fn create(pool: &SqlitePool, scan: &NewScan) -> Result<ScanId, StorageError> {
    let created_at = now();
    let id = sqlx::query_scalar!(
        r#"INSERT INTO scans
             (public_id, state, scope_id, target_cidr, port_spec, concurrency,
              connect_timeout_ms, rate_limit_cps, created_at, probes_total)
           VALUES (?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?)
           RETURNING id"#,
        scan.public_id,
        scan.scope_id,
        scan.target_cidr,
        scan.port_spec,
        scan.concurrency,
        scan.connect_timeout_ms,
        scan.rate_limit_cps,
        created_at,
        scan.probes_total,
    )
    .fetch_one(pool)
    .await?;
    Ok(ScanId(id))
}

/// Marque le scan comme démarré.
///
/// # Erreurs
///
/// Échoue si l'écriture échoue.
pub async fn mark_running(pool: &SqlitePool, id: ScanId) -> Result<(), StorageError> {
    let at = now();
    let raw = id.get();
    sqlx::query!(
        "UPDATE scans SET state = 'running', started_at = ? WHERE id = ?",
        at,
        raw
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Marque le scan comme terminé, dans l'état indiqué.
///
/// # Erreurs
///
/// Échoue si l'écriture échoue.
pub async fn mark_finished(
    pool: &SqlitePool,
    id: ScanId,
    state: ScanState,
    error_kind: Option<&str>,
    error_message: Option<&str>,
) -> Result<(), StorageError> {
    let at = now();
    let raw = id.get();
    let state = state.as_str();
    sqlx::query!(
        r#"UPDATE scans
             SET state = ?, finished_at = ?, error_kind = ?, error_message = ?
           WHERE id = ?"#,
        state,
        at,
        error_kind,
        error_message,
        raw
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Met à jour l'avancement.
///
/// # Erreurs
///
/// Échoue si l'écriture échoue.
pub async fn set_progress(pool: &SqlitePool, id: ScanId, done: i64) -> Result<(), StorageError> {
    let raw = id.get();
    sqlx::query!("UPDATE scans SET probes_done = ? WHERE id = ?", done, raw)
        .execute(pool)
        .await?;
    Ok(())
}

/// Ajoute une entrée au journal du scan.
///
/// `seq` est croissant par scan : il permet à un client SSE reconnecté de
/// reprendre là où il s'était arrêté.
///
/// # Erreurs
///
/// Échoue si l'écriture échoue, notamment si `seq` est déjà utilisé.
pub async fn append_event(
    pool: &SqlitePool,
    id: ScanId,
    seq: i64,
    level: &str,
    kind: &str,
    message: &str,
) -> Result<(), StorageError> {
    let at = now();
    let raw = id.get();
    sqlx::query!(
        r#"INSERT INTO scan_events (scan_id, seq, at, level, kind, message)
           VALUES (?, ?, ?, ?, ?, ?)"#,
        raw,
        seq,
        at,
        level,
        kind,
        message
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Récupère un scan par son identifiant public.
///
/// # Erreurs
///
/// Échoue si le scan n'existe pas, ou si une valeur stockée est inconnue.
pub async fn find_by_public_id(
    pool: &SqlitePool,
    public_id: &str,
) -> Result<ScanRecord, StorageError> {
    let row = sqlx::query!(
        r#"SELECT id, public_id, state, target_cidr, port_spec, created_at,
                  started_at, finished_at, probes_total, probes_done,
                  error_kind, error_message
             FROM scans WHERE public_id = ?"#,
        public_id
    )
    .fetch_optional(pool)
    .await?
    .ok_or(StorageError::NotFound { entity: "scan" })?;

    Ok(ScanRecord {
        id: ScanId(row.id),
        public_id: row.public_id,
        state: parse_state(&row.state)?,
        target_cidr: row.target_cidr,
        port_spec: row.port_spec,
        created_at: row.created_at,
        started_at: row.started_at,
        finished_at: row.finished_at,
        probes_total: row.probes_total,
        probes_done: row.probes_done,
        error_kind: row.error_kind,
        error_message: row.error_message,
    })
}

/// Liste les scans, du plus récent au plus ancien.
///
/// # Erreurs
///
/// Échoue si la lecture échoue, ou si une valeur stockée est inconnue.
pub async fn list_recent(
    pool: &SqlitePool,
    limit: i64,
    offset: i64,
) -> Result<Vec<ScanRecord>, StorageError> {
    let rows = sqlx::query_as::<_, ScanListRow>(
        r#"SELECT id, public_id, state, target_cidr, port_spec, created_at,
                  started_at, finished_at, probes_total, probes_done,
                  error_kind, error_message
             FROM scans ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"#,
    )
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await?;

    rows.into_iter()
        .map(|row| {
            Ok(ScanRecord {
                id: ScanId(row.id),
                public_id: row.public_id,
                state: parse_state(&row.state)?,
                target_cidr: row.target_cidr,
                port_spec: row.port_spec,
                created_at: row.created_at,
                started_at: row.started_at,
                finished_at: row.finished_at,
                probes_total: row.probes_total,
                probes_done: row.probes_done,
                error_kind: row.error_kind,
                error_message: row.error_message,
            })
        })
        .collect()
}

/// Clôt les scans restés en cours lors d'un arrêt du serveur.
///
/// Un scan `pending` ou `running` au démarrage n'est porté par aucune tâche :
/// le laisser dans cet état afficherait indéfiniment une activité inexistante.
/// Il passe donc en `failed`, avec `error_kind = 'interrupted'` pour conserver
/// la raison exacte sans ajouter d'état hors de l'ensemble défini.
///
/// Renvoie le nombre de scans corrigés.
///
/// # Erreurs
///
/// Échoue si l'écriture échoue.
pub async fn recover_interrupted(pool: &SqlitePool) -> Result<u64, StorageError> {
    let at = now();
    let result = sqlx::query!(
        r#"UPDATE scans
             SET state = 'failed',
                 finished_at = ?,
                 error_kind = 'interrupted',
                 error_message = 'scan interrompu par un arrêt du serveur'
           WHERE state IN ('pending', 'running')"#,
        at
    )
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

/// Relit un état de scan, en signalant toute valeur inconnue.
fn parse_state(value: &str) -> Result<ScanState, StorageError> {
    ScanState::from_str(value).map_err(|_| StorageError::UnexpectedValue {
        field: "scans.state",
        value: value.to_owned(),
    })
}
