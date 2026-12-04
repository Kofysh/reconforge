//! Ouverture de la base et application des migrations.

use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Sqlite, SqlitePool, migrate::Migrator};

use crate::error::StorageError;

/// Migrations embarquées dans le binaire.
///
/// Les fichiers du dossier `migrations/` sont inclus à la compilation : un
/// exécutable autonome applique donc son schéma sans fichier annexe.
static MIGRATOR: Migrator = sqlx::migrate!("../../migrations");

/// Accès à la base SQLite de ReconForge.
#[derive(Debug, Clone)]
pub struct Database {
    pool: SqlitePool,
}

impl Database {
    /// Ouvre la base au chemin indiqué, la crée si besoin, et migre.
    ///
    /// # Erreurs
    ///
    /// Échoue si le fichier ne peut être ouvert ou si une migration échoue.
    pub async fn open(path: &Path) -> Result<Self, StorageError> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true);
        Self::from_options(options).await
    }

    /// Ouvre une base en mémoire, isolée, pour les tests.
    ///
    /// Chaque appel reçoit un nom distinct. `cache=shared` garde la base
    /// vivante tant qu'une connexion du pool existe — sans cela chaque
    /// connexion ouvrirait sa propre base vide — mais un nom partagé ferait
    /// collisionner les tests exécutés en parallèle dans le même processus.
    ///
    /// # Erreurs
    ///
    /// Échoue si une migration échoue.
    pub async fn open_in_memory() -> Result<Self, StorageError> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let url = format!("sqlite:file:reconforge-test-{id}?mode=memory&cache=shared");
        let options = SqliteConnectOptions::from_str(&url).map_err(StorageError::Database)?;
        Self::from_options(options).await
    }

    /// Applique la configuration commune puis migre.
    ///
    /// # Réglages appliqués à chaque connexion
    ///
    /// * `journal_mode = WAL` — permet aux lecteurs de travailler pendant
    ///   qu'une écriture est en cours. Indispensable ici : l'API sert des
    ///   requêtes pendant qu'un scan écrit ses observations.
    /// * `foreign_keys = ON` — **désactivé par défaut dans SQLite**. Sans ce
    ///   réglage, les contraintes déclarées dans le schéma ne sont pas
    ///   appliquées, et les suppressions en cascade ne se produisent pas.
    /// * `synchronous = NORMAL` — compromis admis en mode WAL : une perte de
    ///   courant peut coûter les dernières transactions, jamais l'intégrité
    ///   du fichier.
    /// * `busy_timeout` — laisse une écriture concurrente se terminer au lieu
    ///   d'échouer immédiatement sur `SQLITE_BUSY`.
    async fn from_options(options: SqliteConnectOptions) -> Result<Self, StorageError> {
        let options = options
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(Duration::from_secs(5));

        let pool = SqlitePoolOptions::new()
            .max_connections(8)
            .connect_with(options)
            .await?;

        MIGRATOR.run(&pool).await?;
        Ok(Self { pool })
    }

    /// Pool sous-jacent, pour les requêtes des dépôts.
    #[must_use]
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Ferme proprement le pool.
    pub async fn close(&self) {
        self.pool.close().await;
    }

    /// Mode de journalisation effectif.
    ///
    /// Les trois accesseurs qui suivent existent pour que les réglages de
    /// sécurité et de concurrence soient vérifiables par test, et non
    /// seulement déclarés. Chacun porte une requête littérale : SQLx 0.9
    /// refuse à la compilation toute chaîne SQL construite dynamiquement, ce
    /// qui interdit d'écrire un `PRAGMA` paramétré par une valeur d'entrée.
    ///
    /// # Erreurs
    ///
    /// Échoue si la requête ne peut être exécutée.
    pub async fn journal_mode(&self) -> Result<String, StorageError> {
        let value = sqlx::query_scalar::<Sqlite, String>("PRAGMA journal_mode")
            .fetch_one(&self.pool)
            .await?;
        Ok(value)
    }

    /// Indique si les clés étrangères sont appliquées.
    ///
    /// # Erreurs
    ///
    /// Échoue si la requête ne peut être exécutée.
    pub async fn foreign_keys_enabled(&self) -> Result<bool, StorageError> {
        let value = sqlx::query_scalar::<Sqlite, i64>("PRAGMA foreign_keys")
            .fetch_one(&self.pool)
            .await?;
        Ok(value == 1)
    }

    /// Délai d'attente sur verrou, en millisecondes.
    ///
    /// # Erreurs
    ///
    /// Échoue si la requête ne peut être exécutée.
    pub async fn busy_timeout_ms(&self) -> Result<i64, StorageError> {
        let value = sqlx::query_scalar::<Sqlite, i64>("PRAGMA busy_timeout")
            .fetch_one(&self.pool)
            .await?;
        Ok(value)
    }
}
