//! Ordre des événements diffusés pendant un scan.

// Fichier de test d'intégration : compilé comme une crate à part, sans
// `cfg(test)`. Dans un test, une panique *est* le rapport d'échec.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use recon_api::build_router;
use recon_api::config::Config;
use recon_api::manager::{ScanManager, ScanUpdate, StartScan};
use recon_api::state::AppState;
use recon_core::{AuthorizedScope, ScanState};
use recon_storage::{Database, scans};
use std::sync::Arc;
use tokio::sync::broadcast::error::RecvError;
use tower::ServiceExt;

/// Demande de scan rapide sur la boucle locale, sans étape réseau annexe.
fn quick_scan() -> StartScan {
    StartScan {
        target: "127.0.0.1/32".to_owned(),
        ports: "1-3".to_owned(),
        concurrency: None,
        connect_timeout_ms: Some(200),
        read_banners: Some(false),
        resolve_hostnames: Some(false),
        inspect_tls: Some(false),
    }
}

/// L'annonce de fin ne part qu'une fois l'état final enregistré.
///
/// C'est ce qui permet à un client de relire l'état dès l'annonce reçue — ce
/// que fait l'interface — et de le trouver à jour. Annoncée trop tôt, la fin
/// laissait l'interface relire « en cours », puis rester figée sur cet état.
///
/// La course étant intermittente, elle est provoquée sur une série de scans.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_final_state_is_stored_before_the_end_is_announced() {
    let db = Database::open_in_memory().await.unwrap();
    let config = Config {
        scopes: vec![AuthorizedScope::new("127.0.0.0/8".parse().unwrap(), None)],
        ..Config::default()
    };
    let manager = ScanManager::new(db.clone(), config.scope_policy(), config.engine);

    let mut announced = 0;
    for _ in 0..30 {
        let id = manager.start(quick_scan()).await.unwrap();
        // Un scan déjà terminé avant l'abonnement ne dit rien de l'ordre.
        let Some(mut updates) = manager.subscribe(&id).await else {
            continue;
        };
        loop {
            match updates.recv().await {
                Ok(ScanUpdate::Finished { .. }) => {
                    let record = scans::find_by_public_id(db.pool(), &id).await.unwrap();
                    assert!(
                        record.state.is_terminal(),
                        "fin annoncée alors que la base indique encore « {} »",
                        record.state
                    );
                    announced += 1;
                    break;
                }
                Ok(_) | Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => break,
            }
        }
    }
    assert!(
        announced > 0,
        "aucune annonce de fin observée : le test ne prouverait rien"
    );
}

/// Une annulation reçue entre la création en base et le premier tour du
/// moteur est immédiatement prise en compte.
#[tokio::test]
async fn a_pending_scan_can_be_cancelled_before_the_engine_starts() {
    let db = Database::open_in_memory().await.unwrap();
    let config = Config {
        scopes: vec![AuthorizedScope::new("127.0.0.0/8".parse().unwrap(), None)],
        ..Config::default()
    };
    let manager = ScanManager::new(db.clone(), config.scope_policy(), config.engine);

    let id = manager.start(quick_scan()).await.unwrap();
    manager.cancel(&id).await.unwrap();
    let mut updates = manager.subscribe(&id).await.unwrap();

    let state = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            match updates.recv().await {
                Ok(ScanUpdate::Finished { state }) => break state,
                Ok(_) | Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => panic!("flux fermé sans annonce de fin"),
            }
        }
    })
    .await
    .unwrap();

    assert_eq!(state, "cancelled");
    assert_eq!(
        scans::find_by_public_id(db.pool(), &id)
            .await
            .unwrap()
            .state,
        ScanState::Cancelled
    );
}

/// Si l'écriture du dernier événement échoue, l'ancien comportement annonçait
/// `completed` alors que le journal était incomplet. REST et SSE doivent
/// annoncer le même échec après la tentative de réparation de l'état.
#[tokio::test]
async fn a_storage_failure_is_reported_as_failed_by_rest_and_sse() {
    let db = Database::open_in_memory().await.unwrap();
    sqlx::query(
        "CREATE TRIGGER reject_finished_event BEFORE INSERT ON scan_events \
         WHEN NEW.kind = 'finished' BEGIN SELECT RAISE(ABORT, 'injected'); END",
    )
    .execute(db.pool())
    .await
    .unwrap();

    let config = Config {
        scopes: vec![AuthorizedScope::new("127.0.0.0/8".parse().unwrap(), None)],
        ..Config::default()
    };
    let manager = ScanManager::new(db.clone(), config.scope_policy(), config.engine);
    let app = build_router(AppState {
        db: db.clone(),
        manager: manager.clone(),
        config: Arc::new(config),
    });
    let id = manager.start(quick_scan()).await.unwrap();
    let mut updates = manager.subscribe(&id).await.unwrap();

    let state = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            match updates.recv().await {
                Ok(ScanUpdate::Finished { state }) => break state,
                Ok(_) | Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => panic!("flux fermé sans annonce de fin"),
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(state, "failed");

    let request = Request::builder()
        .uri(format!("/api/v1/scans/{id}"))
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let scan: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(scan["state"], "failed");
    assert_eq!(scan["error_kind"], "storage_error");
}
