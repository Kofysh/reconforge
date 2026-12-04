//! Serveur d'API HTTP de ReconForge.
//!
//! # Ordre de montage
//!
//! Les routes d'API sont montées sous `/api/v1`, avec un repli propre à ce
//! préfixe. Lorsque le frontend compilé sera servi par ce même serveur, son
//! repli SPA viendra **après**, et ne pourra donc jamais intercepter un appel
//! d'API : une route d'API inconnue renverra un 404 JSON, et non une page
//! HTML avec un code 200.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod config;
pub mod error;
pub mod manager;
pub mod routes;
pub mod state;

#[cfg(feature = "embed-ui")]
mod static_files;

use axum::extract::{Request, State};
use axum::http::header::AUTHORIZATION;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use tower_http::trace::TraceLayer;
use utoipa::OpenApi;

use crate::error::{ApiError, ErrorCode};
use crate::state::AppState;

/// Description OpenAPI de l'API.
///
/// Source unique des types TypeScript du frontend : une modification de
/// l'API qui casserait le client apparaît comme un diff au moment du commit,
/// et non comme une erreur à l'exécution.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "API ReconForge",
        description = "Plateforme de reconnaissance réseau offensive",
        version = "0.1.0"
    ),
    paths(
        routes::health,
        routes::settings,
        routes::list_scopes,
        routes::overview,
        routes::create_scan,
        routes::list_scans,
        routes::get_scan,
        routes::cancel_scan,
        routes::compare_scans,
        routes::export_assets_csv,
        routes::scan_events,
        routes::list_assets,
        routes::asset_ports,
    ),
    components(schemas(
        routes::HealthResponse,
        routes::SettingsResponse,
        routes::ScopeView,
        routes::OverviewResponse,
        routes::PortFrequency,
        routes::CreateScanRequest,
        routes::ScanView,
        routes::AssetView,
        routes::PortView,
        routes::ServiceView,
        routes::CertificateView,
        routes::ComparisonView,
        routes::AssetChangeView,
        routes::PortChangeView,
        routes::ServiceChangeView,
        crate::manager::ScanUpdate,
        crate::error::ErrorResponse,
        crate::error::ErrorBody,
        crate::error::ErrorCode,
    )),
    tags(
        (name = "system", description = "État et réglages du serveur"),
        (name = "scopes", description = "Périmètres autorisés, en lecture seule"),
        (name = "stats", description = "Compteurs du tableau de bord"),
        (name = "scans", description = "Création, suivi et annulation des scans"),
        (name = "assets", description = "Inventaire des actifs découverts"),
    )
)]
pub struct ApiDoc;

/// Sert le document OpenAPI.
async fn openapi_json() -> Json<utoipa::openapi::OpenApi> {
    Json(ApiDoc::openapi())
}

/// Compare deux chaînes sans court-circuit sur la première différence.
///
/// La comparaison `==` de Rust s'arrête au premier octet différent, ce qui
/// laisse mesurer la durée pour deviner un jeton octet par octet. Ici la durée
/// ne dépend que de la longueur, qui n'est pas secrète.
fn constant_time_eq(left: &str, right: &str) -> bool {
    let (left, right) = (left.as_bytes(), right.as_bytes());
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0_u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

/// Exige le jeton configuré, s'il y en a un.
///
/// En écoute sur la boucle locale sans jeton, cette couche laisse tout
/// passer : l'accès à la boucle locale suppose déjà un accès à la machine.
async fn require_token(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let Some(expected) = state.config.token() else {
        return next.run(request).await;
    };

    let provided = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));

    match provided {
        Some(token) if constant_time_eq(token, expected) => next.run(request).await,
        _ => ApiError::new(
            ErrorCode::Unauthorized,
            "jeton d'authentification absent ou invalide",
        )
        .into_response(),
    }
}

/// Assemble le routeur de l'application.
///
/// Extrait pour que les tests d'intégration l'exercent via
/// `tower::ServiceExt::oneshot`, sans ouvrir de port.
pub fn build_router(state: AppState) -> Router {
    let api = Router::new()
        .route("/health", get(routes::health))
        .route("/settings", get(routes::settings))
        .route("/scopes", get(routes::list_scopes))
        .route("/stats/overview", get(routes::overview))
        .route("/scans", post(routes::create_scan).get(routes::list_scans))
        .route("/scans/{id}", get(routes::get_scan))
        .route("/scans/{id}/cancel", post(routes::cancel_scan))
        .route("/scans/{id}/events", get(routes::scan_events))
        .route("/scans/{id}/compare/{baseline}", get(routes::compare_scans))
        .route("/assets", get(routes::list_assets))
        .route("/assets/export.csv", get(routes::export_assets_csv))
        .route("/assets/{id}/ports", get(routes::asset_ports))
        .route("/openapi.json", get(openapi_json))
        // Repli propre au préfixe d'API : garantit un 404 JSON même une fois
        // le frontend servi par ce serveur.
        .fallback(routes::api_not_found)
        .layer(middleware::from_fn_with_state(state.clone(), require_token));

    let router = Router::new().nest("/api/v1", api);

    // Le frontend est monté APRÈS l'API : son repli ne peut donc jamais
    // intercepter un appel d'API.
    #[cfg(feature = "embed-ui")]
    let router = router.fallback(static_files::serve);

    router.layer(TraceLayer::new_for_http()).with_state(state)
}
