//! État partagé par les gestionnaires de routes.

use std::sync::Arc;

use recon_storage::Database;

use crate::config::Config;
use crate::manager::ScanManager;

/// Ce que chaque gestionnaire de route reçoit.
///
/// Tous les champs sont bon marché à cloner : `Database` encapsule un pool
/// partagé, et `ScanManager` des `Arc`.
#[derive(Debug, Clone)]
pub struct AppState {
    /// Accès à la base.
    pub db: Database,
    /// Gestionnaire des scans en cours.
    pub manager: ScanManager,
    /// Configuration effective.
    pub config: Arc<Config>,
}
