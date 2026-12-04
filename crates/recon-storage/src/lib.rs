//! Couche de persistance SQLite.
//!
//! # Conception à écrivain unique
//!
//! SQLite n'accepte qu'un seul écrivain à la fois. Un scan exécuté à forte
//! concurrence produit des centaines d'observations par seconde depuis de
//! nombreuses tâches : laisser chaque tâche écrire directement provoquerait
//! une rafale d'erreurs `SQLITE_BUSY`.
//!
//! À la place, [`consumer::persist_scan`] draine le canal d'événements du
//! moteur et effectue **toutes** les écritures, par lots, dans des
//! transactions. La concurrence est gérée en amont, dans le moteur ; la base
//! ne voit qu'un flux unique et ordonné.
//!
//! # Historique préservé
//!
//! Les tables `*_observations` sont en ajout seul. Un second scan sur la même
//! cible ajoute des observations, il ne remplace jamais les précédentes. Seul
//! `assets`, qui porte le dernier état connu, est mis à jour.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod assets;
pub mod comparison;
pub mod consumer;
pub mod db;
pub mod error;
pub mod scans;
pub mod stats;

pub use consumer::persist_scan;
pub use db::Database;
pub use error::StorageError;
