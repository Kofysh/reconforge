//! Erreurs de la couche de persistance.

/// Ce qui peut échouer en parlant à la base.
#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    /// Erreur rapportée par SQLite ou par le pilote.
    ///
    /// Jamais exposée telle quelle au client HTTP : le message peut contenir
    /// un fragment de requête ou un chemin de fichier.
    #[error("erreur de base de données")]
    Database(#[from] sqlx::Error),

    /// Les migrations n'ont pas pu être appliquées.
    #[error("échec de l'application des migrations")]
    Migration(#[from] sqlx::migrate::MigrateError),

    /// Une valeur stockée ne correspond à aucune variante connue.
    ///
    /// Signale une base écrite par une version plus récente, ou modifiée à la
    /// main. Préférable à une conversion silencieuse vers une valeur par
    /// défaut, qui fausserait les statistiques sans prévenir.
    #[error("valeur inattendue en base pour {field} : {value}")]
    UnexpectedValue {
        /// Colonne concernée.
        field: &'static str,
        /// Valeur lue.
        value: String,
    },

    /// Une ligne attendue est absente.
    #[error("{entity} introuvable")]
    NotFound {
        /// Entité recherchée.
        entity: &'static str,
    },
}
