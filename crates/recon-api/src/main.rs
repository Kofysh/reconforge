//! Point d'entrée du serveur ReconForge.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::sync::Arc;

use recon_api::build_router;
use recon_api::config::Config;
use recon_api::manager::ScanManager;
use recon_api::state::AppState;
use recon_storage::{Database, scans};
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

/// Attend une demande d'arrêt du processus.
async fn shutdown_signal() {
    match tokio::signal::ctrl_c().await {
        Ok(()) => tracing::info!("signal d'arrêt reçu"),
        Err(error) => tracing::error!(%error, "impossible d'écouter le signal d'arrêt"),
    }
}

/// Écrit la spécification OpenAPI sur la sortie standard.
///
/// Permet de régénérer les types TypeScript du frontend sans démarrer le
/// serveur, donc en intégration continue comme en local :
/// `cargo run -p recon-api -- --dump-openapi > openapi.json`
fn dump_openapi() -> Result<(), Box<dyn std::error::Error>> {
    use utoipa::OpenApi;
    println!("{}", recon_api::ApiDoc::openapi().to_pretty_json()?);
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().any(|arg| arg == "--dump-openapi") {
        return dump_openapi();
    }

    tracing_subscriber::registry()
        .with(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,tower_http=debug")),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    let config = Config::load(None)?;
    let listen = config.listen_addr()?;

    let db = Database::open(&config.storage.path).await?;

    // Un scan resté « en cours » après un arrêt n'est porté par aucune tâche :
    // le laisser ainsi afficherait indéfiniment une activité inexistante.
    let repaired = scans::recover_interrupted(db.pool()).await?;
    if repaired > 0 {
        tracing::warn!(count = repaired, "scans interrompus clôturés au démarrage");
    }

    if config.scopes.is_empty() {
        tracing::warn!("aucun périmètre autorisé n'est configuré : toute cible sera refusée");
    }

    let manager = ScanManager::new(db.clone(), config.scope_policy(), config.engine);
    let state = AppState {
        db,
        manager,
        config: Arc::new(config),
    };

    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!(
        address = %listener.local_addr()?,
        scopes = state.config.scopes.len(),
        "API ReconForge à l'écoute"
    );

    axum::serve(listener, build_router(state))
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}
