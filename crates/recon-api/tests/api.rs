//! Tests d'intégration de l'API.
//!
//! Le routeur est exercé par `tower::ServiceExt::oneshot`, sans ouvrir de
//! port : les tests restent déterministes et peuvent s'exécuter en parallèle
//! sans se disputer d'adresse.

// Fichier de test d'intégration : compilé comme une crate à part, sans
// `cfg(test)`. Dans un test, une panique *est* le rapport d'échec.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use recon_api::build_router;
use recon_api::config::{Config, ServerConfig};
use recon_api::manager::ScanManager;
use recon_api::state::AppState;
use recon_core::AuthorizedScope;
use recon_storage::Database;
use serde_json::Value;
use tower::ServiceExt;

/// Construit une application de test, avec les périmètres indiqués.
async fn app_with(scopes: Vec<&str>, token: Option<&str>) -> Router {
    let db = Database::open_in_memory().await.unwrap();
    let config = Config {
        scopes: scopes
            .into_iter()
            .map(|cidr| AuthorizedScope::new(cidr.parse().unwrap(), None))
            .collect(),
        server: ServerConfig {
            listen: "127.0.0.1:0".to_owned(),
            token: token.map(str::to_owned),
        },
        ..Config::default()
    };
    let manager = ScanManager::new(db.clone(), config.scope_policy(), config.engine);
    build_router(AppState {
        db,
        manager,
        config: Arc::new(config),
    })
}

/// Application autorisant la boucle locale, sans authentification.
async fn app() -> Router {
    app_with(vec!["127.0.0.0/8"], None).await
}

/// Exécute une requête et renvoie le statut avec le corps décodé.
async fn send(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, body)
}

fn get(path: &str) -> Request<Body> {
    Request::builder().uri(path).body(Body::empty()).unwrap()
}

fn post_json(path: &str, payload: Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(payload.to_string()))
        .unwrap()
}

// ---------------------------------------------------------------------------
// Système
// ---------------------------------------------------------------------------

#[tokio::test]
async fn health_reports_the_database_state() {
    let (status, body) = send(&app().await, get("/api/v1/health")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");
    assert_eq!(body["database"], true);
}

#[tokio::test]
async fn the_openapi_document_is_served_and_valid() {
    let (status, body) = send(&app().await, get("/api/v1/openapi.json")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["openapi"], "3.1.0");
    assert!(body["paths"]["/api/v1/scans"].is_object());
    assert!(body["paths"]["/api/v1/assets"].is_object());
}

/// Les périmètres sont consultables mais ne doivent pas être modifiables :
/// changer ce que l'outil peut sonder relève de l'administration système.
#[tokio::test]
async fn scopes_are_read_only() {
    let app = app_with(vec!["192.168.50.0/24"], None).await;

    let (status, body) = send(&app, get("/api/v1/scopes")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body[0]["cidr"], "192.168.50.0/24");

    for method in ["POST", "PUT", "DELETE", "PATCH"] {
        let request = Request::builder()
            .method(method)
            .uri("/api/v1/scopes")
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_ne!(
            response.status(),
            StatusCode::OK,
            "{method} /scopes ne doit pas être accepté"
        );
    }
}

#[tokio::test]
async fn settings_expose_the_server_ceilings() {
    let (status, body) = send(&app().await, get("/api/v1/settings")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["max_concurrency"], 1024);
    assert_eq!(body["authentication_required"], false);
}

// ---------------------------------------------------------------------------
// Erreurs
// ---------------------------------------------------------------------------

/// Une route d'API inconnue doit renvoyer un 404 **JSON**, jamais du HTML :
/// sans cela, le repli SPA rendrait le débogage du frontend pénible.
#[tokio::test]
async fn an_unknown_api_route_returns_a_json_404() {
    let app = app().await;
    let response = app.oneshot(get("/api/v1/inexistant")).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.starts_with("application/json")),
        Some(true),
        "une route d'API inconnue ne doit pas renvoyer du HTML"
    );
}

#[tokio::test]
async fn an_unknown_scan_is_a_json_not_found() {
    let (status, body) = send(&app().await, get("/api/v1/scans/inexistant")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "not_found");
}

// ---------------------------------------------------------------------------
// Contrôle de périmètre
// ---------------------------------------------------------------------------

/// Point le plus important de l'API : une cible hors périmètre doit être
/// refusée par un 403, et non par un 400. C'est une interdiction, pas une
/// faute de saisie.
#[tokio::test]
async fn an_out_of_scope_target_is_forbidden() {
    let app = app_with(vec!["127.0.0.0/8"], None).await;
    let (status, body) = send(
        &app,
        post_json(
            "/api/v1/scans",
            serde_json::json!({"target": "192.168.1.0/24", "ports": "80"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "scope_violation");
}

/// Sans aucun périmètre configuré, rien ne doit passer.
#[tokio::test]
async fn a_server_without_scopes_refuses_everything() {
    let app = app_with(vec![], None).await;
    let (status, body) = send(
        &app,
        post_json(
            "/api/v1/scans",
            serde_json::json!({"target": "127.0.0.1/32", "ports": "80"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "scope_violation");
}

/// Une cible autorisée mais trop grande doit être distinguée d'un refus de
/// périmètre : les deux appellent des corrections opposées.
#[tokio::test]
async fn a_target_too_large_is_reported_as_such() {
    let app = app_with(vec!["10.0.0.0/8"], None).await;
    let (status, body) = send(
        &app,
        post_json(
            "/api/v1/scans",
            serde_json::json!({"target": "10.0.0.0/8", "ports": "80"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body["error"]["code"], "range_too_large");
}

#[tokio::test]
async fn an_invalid_target_is_a_validation_error() {
    let app = app().await;
    for payload in [
        serde_json::json!({"target": "192.168.1.42/24", "ports": "80"}),
        serde_json::json!({"target": "pas-une-ip", "ports": "80"}),
        serde_json::json!({"target": "127.0.0.1/32", "ports": "0"}),
        serde_json::json!({"target": "127.0.0.1/32", "ports": "100-50"}),
    ] {
        let (status, body) = send(&app, post_json("/api/v1/scans", payload.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "pour {payload} : {body}");
        assert_eq!(body["error"]["code"], "validation_failed");
    }
}

// ---------------------------------------------------------------------------
// Authentification
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_protected_server_refuses_requests_without_a_token() {
    let app = app_with(vec!["127.0.0.0/8"], Some("secret")).await;
    let (status, body) = send(&app, get("/api/v1/health")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "unauthorized");
}

#[tokio::test]
async fn a_protected_server_accepts_the_right_token() {
    let app = app_with(vec!["127.0.0.0/8"], Some("secret")).await;
    let request = Request::builder()
        .uri("/api/v1/health")
        .header(header::AUTHORIZATION, "Bearer secret")
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(&app, request).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_wrong_token_is_refused() {
    let app = app_with(vec!["127.0.0.0/8"], Some("secret")).await;
    for value in ["Bearer mauvais", "Bearer ", "secret", "Basic secret"] {
        let request = Request::builder()
            .uri("/api/v1/health")
            .header(header::AUTHORIZATION, value)
            .body(Body::empty())
            .unwrap();
        let (status, _) = send(&app, request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "pour {value:?}");
    }
}

// ---------------------------------------------------------------------------
// Cycle de vie d'un scan
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_scan_is_created_and_can_be_read_back() {
    let app = app().await;
    let (status, created) = send(
        &app,
        post_json(
            "/api/v1/scans",
            serde_json::json!({"target": "127.0.0.1/32", "ports": "1-4"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["target"], "127.0.0.1/32");
    assert_eq!(created["probes_total"], 4);

    let (status, fetched) = send(&app, get(&format!("/api/v1/scans/{id}"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fetched["id"], id.as_str());

    let (status, listed) = send(&app, get("/api/v1/scans")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed.as_array().unwrap().len(), 1);
}

/// Annuler un scan terminé n'a pas de sens : le signaler vaut mieux que de ne
/// rien faire en silence.
#[tokio::test]
async fn cancelling_a_finished_scan_is_a_conflict() {
    let app = app().await;
    let (_, created) = send(
        &app,
        post_json(
            "/api/v1/scans",
            serde_json::json!({"target": "127.0.0.1/32", "ports": "1"}),
        ),
    )
    .await;
    let id = created["id"].as_str().unwrap().to_owned();

    // Laisse le scan se terminer : une seule sonde sur la boucle locale.
    for _ in 0..50 {
        let (_, fetched) = send(&app, get(&format!("/api/v1/scans/{id}"))).await;
        if fetched["state"] == "completed" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let (status, body) = send(
        &app,
        post_json(&format!("/api/v1/scans/{id}/cancel"), Value::Null),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "conflict");
}

#[tokio::test]
async fn cancelling_an_unknown_scan_is_a_not_found() {
    let app = app().await;
    let (status, body) = send(
        &app,
        post_json("/api/v1/scans/inexistant/cancel", Value::Null),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "not_found");
}

// ---------------------------------------------------------------------------
// Inventaire et statistiques
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_inventory_starts_empty_and_fills_after_a_scan() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let open_port = listener.local_addr().unwrap().port();
    let app = app().await;

    let (status, body) = send(&app, get("/api/v1/assets")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.as_array().unwrap().is_empty());

    let (_, created) = send(
        &app,
        post_json(
            "/api/v1/scans",
            serde_json::json!({"target": "127.0.0.1/32", "ports": open_port.to_string()}),
        ),
    )
    .await;
    let id = created["id"].as_str().unwrap().to_owned();

    for _ in 0..100 {
        let (_, fetched) = send(&app, get(&format!("/api/v1/scans/{id}"))).await;
        if fetched["state"] == "completed" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let (_, assets) = send(&app, get("/api/v1/assets")).await;
    let assets = assets.as_array().unwrap();
    assert_eq!(assets.len(), 1, "l'actif découvert doit être inventorié");
    assert_eq!(assets[0]["address"], "127.0.0.1");
    assert_eq!(assets[0]["open_ports"], 1);

    let asset_id = assets[0]["id"].as_i64().unwrap();
    let (_, ports) = send(&app, get(&format!("/api/v1/assets/{asset_id}/ports"))).await;
    let ports = ports.as_array().unwrap();
    assert_eq!(ports.len(), 1);
    assert_eq!(ports[0]["port"], open_port);
    assert_eq!(ports[0]["state"], "open");

    let (_, stats) = send(&app, get("/api/v1/stats/overview")).await;
    assert_eq!(stats["total_assets"], 1);
    assert_eq!(stats["open_ports"], 1);
    assert_eq!(stats["completed_scans"], 1);
    assert_eq!(
        stats["detected_services"], 0,
        "l'identification de services n'est pas implémentée : le compteur \
         doit refléter cette réalité, pas une valeur inventée"
    );
}

/// Sans plafond, `per_page=1000000` suffirait à épuiser la mémoire du serveur.
#[tokio::test]
async fn the_page_size_is_capped() {
    let app = app().await;
    let (status, _) = send(&app, get("/api/v1/assets?per_page=1000000")).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send(&app, get("/api/v1/assets?page=0&per_page=-5")).await;
    assert_eq!(status, StatusCode::OK);
}

// ---------------------------------------------------------------------------
// IPv6
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_ipv6_scope_is_exposed_and_enforced() {
    let app = app_with(vec!["2001:db8::/32"], None).await;

    let (status, body) = send(&app, get("/api/v1/scopes")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body[0]["cidr"], "2001:db8::/32");

    // Une cible IPv6 dans le périmètre est acceptée.
    let (status, created) = send(
        &app,
        post_json(
            "/api/v1/scans",
            serde_json::json!({"target": "2001:db8::/126", "ports": "80"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["target"], "2001:db8::/126");
    assert_eq!(created["probes_total"], 4);

    // Une cible IPv4 ne l'est pas : un périmètre d'une famille n'autorise
    // jamais l'autre.
    let (status, body) = send(
        &app,
        post_json(
            "/api/v1/scans",
            serde_json::json!({"target": "127.0.0.1/32", "ports": "80"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "scope_violation");
}

/// Un bloc IPv6 de taille usuelle doit être refusé proprement, sans que le
/// calcul du nombre d'adresses ne déborde.
#[tokio::test]
async fn a_large_ipv6_block_is_refused_cleanly() {
    let app = app_with(vec!["2001:db8::/32"], None).await;
    let (status, body) = send(
        &app,
        post_json(
            "/api/v1/scans",
            serde_json::json!({"target": "2001:db8::/32", "ports": "80"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    assert_eq!(body["error"]["code"], "range_too_large");
}

/// Une notation IPv6 non canonique est refusée comme son équivalent IPv4.
#[tokio::test]
async fn a_non_canonical_ipv6_target_is_a_validation_error() {
    let app = app_with(vec!["2001:db8::/32"], None).await;
    let (status, body) = send(
        &app,
        post_json(
            "/api/v1/scans",
            serde_json::json!({"target": "2001:db8::1/64", "ports": "80"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "validation_failed");
}

// ---------------------------------------------------------------------------
// Comparaison et exports
// ---------------------------------------------------------------------------

/// Lance un scan et attend sa fin, puis renvoie son identifiant.
async fn run_scan_to_completion(app: &Router, ports: &str) -> String {
    let (status, created) = send(
        app,
        post_json(
            "/api/v1/scans",
            serde_json::json!({"target": "127.0.0.1/32", "ports": ports}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    for _ in 0..100 {
        let (_, fetched) = send(app, get(&format!("/api/v1/scans/{id}"))).await;
        if fetched["state"] == "completed" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    id
}

#[tokio::test]
async fn scans_endpoint_returns_distinct_pages() {
    let app = app().await;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let first = run_scan_to_completion(&app, &port).await;
    let second = run_scan_to_completion(&app, &port).await;

    let (status, page_one) = send(&app, get("/api/v1/scans?page=1&per_page=1")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page_one.as_array().unwrap().len(), 1);
    assert_eq!(page_one[0]["id"], second);

    let (status, page_two) = send(&app, get("/api/v1/scans?page=2&per_page=1")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page_two.as_array().unwrap().len(), 1);
    assert_eq!(page_two[0]["id"], first);

    let (status, empty) = send(&app, get("/api/v1/scans?page=3&per_page=1")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(empty.as_array().unwrap().is_empty());

    let (status, distant) = send(
        &app,
        get("/api/v1/scans?page=9223372036854775807&per_page=200"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(distant.as_array().unwrap().is_empty());
}

#[tokio::test]
async fn comparing_two_identical_scans_reports_no_change() {
    let app = app().await;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port().to_string();

    let first = run_scan_to_completion(&app, &port).await;
    let second = run_scan_to_completion(&app, &port).await;

    let (status, body) = send(
        &app,
        get(&format!("/api/v1/scans/{second}/compare/{first}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_changes"], 0);
}

/// Un port qui s'ouvre entre deux scans doit être signalé.
#[tokio::test]
async fn a_newly_opened_port_is_reported() {
    let app = app().await;
    let first_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let first_port = first_listener.local_addr().unwrap().port();
    let second_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let second_port = second_listener.local_addr().unwrap().port();

    let spec = format!("{first_port},{second_port}");
    let before = run_scan_to_completion(&app, &first_port.to_string()).await;
    let after = run_scan_to_completion(&app, &spec).await;

    let (status, body) = send(
        &app,
        get(&format!("/api/v1/scans/{after}/compare/{before}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let opened: Vec<i64> = body["opened_ports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["port"].as_i64().unwrap())
        .collect();
    assert_eq!(opened, vec![i64::from(second_port)], "{body}");
}

#[tokio::test]
async fn comparing_with_an_unknown_scan_is_a_not_found() {
    let app = app().await;
    let (status, body) = send(&app, get("/api/v1/scans/inconnu/compare/inconnu2")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "not_found");
}

#[tokio::test]
async fn the_inventory_exports_as_csv() {
    let app = app().await;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    run_scan_to_completion(&app, &port).await;

    let response = app
        .clone()
        .oneshot(get("/api/v1/assets/export.csv"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/csv; charset=utf-8")
    );
    assert!(
        response
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.contains("attachment")),
        "le fichier doit être proposé au téléchargement"
    );

    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let csv = String::from_utf8(bytes.to_vec()).unwrap();
    let mut lines = csv.lines();
    assert_eq!(
        lines.next(),
        Some(
            "address,hostname,mac,scope,open_ports,first_seen,last_seen,os_family,os_detail,icmp_state,cve_ids"
        )
    );
    assert!(
        lines.next().is_some_and(|line| line.contains("127.0.0.1")),
        "{csv}"
    );
}
